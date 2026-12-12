using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

/// <summary>
/// Compresses and optionally encrypts (AES-256-GCM + PBKDF2-SHA256) any installed app or folder
/// into a portable backup archive (.zip or .amenc), and restores it cleanly with rollback safety.
/// </summary>
public sealed class BackupArchiveService
{
    private static readonly byte[] MagicHeader = Encoding.ASCII.GetBytes("AMENC01\0");
    private const int Pbkdf2Iterations = 310_000;
    private const int DefaultChunkSize = 1024 * 1024; // 1 MB streaming AEAD chunks
    private const int SaltSize = 16;
    private const int BaseNonceSize = 8;
    private const int TagSize = 16;
    private const string ManifestEntryName = "appmover.manifest.json";
    private const string PayloadPrefix = "payload/";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public static bool IsEncryptedArchive(string archivePath)
    {
        if (!File.Exists(archivePath))
            return false;

        try
        {
            using var fs = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length < MagicHeader.Length)
                return false;
            Span<byte> buf = stackalloc byte[8];
            int read = fs.Read(buf);
            return read == 8 && buf.SequenceEqual(MagicHeader);
        }
        catch
        {
            return false;
        }
    }

    public async Task<BackupOperationResult> BackupFolderAsync(
        string sourcePath,
        string archiveFilePath,
        string? displayName = null,
        string? password = null,
        CompressionLevel compressionLevel = CompressionLevel.Optimal,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sourcePath) || !Directory.Exists(sourcePath))
            return new BackupOperationResult { Success = false, Message = $"Source folder does not exist: {sourcePath}" };

        if (string.IsNullOrWhiteSpace(archiveFilePath))
            return new BackupOperationResult { Success = false, Message = "Archive output file path is required." };

        string normSrc = FormatHelper.NormalizePath(sourcePath);
        string fullArchive = Path.GetFullPath(archiveFilePath.Trim().Trim('"'));
        bool encrypt = !string.IsNullOrEmpty(password);

        // Ensure sensible extension if none given
        if (string.IsNullOrEmpty(Path.GetExtension(fullArchive)))
            fullArchive += encrypt ? ".amenc" : ".zip";

        string? outDir = Path.GetDirectoryName(fullArchive);
        if (!string.IsNullOrEmpty(outDir))
            Directory.CreateDirectory(outDir);

        string label = string.IsNullOrWhiteSpace(displayName)
            ? Path.GetFileName(normSrc)
            : displayName.Trim();

        string tempZipPath = encrypt
            ? Path.Combine(Path.GetTempPath(), $"appmover_bk_{Guid.NewGuid():N}.zip")
            : fullArchive + $".{Guid.NewGuid():N}.tmp";

        string tempEncPath = fullArchive + $".{Guid.NewGuid():N}.enc.tmp";

        try
        {
            // 1. Scan source files & nested junctions
            progress?.Report(new MoveProgress { Phase = MovePhase.Scanning, Message = $"Scanning '{label}' for backup..." });
            var (files, nestedJunctions, totalBytes) = await Task.Run(() => CollectBackupEntries(normSrc, cancellationToken), cancellationToken);

            var manifest = new BackupArchiveManifest
            {
                FormatVersion = 1,
                DisplayName = label,
                OriginalPath = normSrc,
                CreatedAtUtc = DateTime.UtcNow,
                FileCount = files.Count,
                TotalBytes = totalBytes,
                IsEncrypted = encrypt,
                CompressionLevel = compressionLevel.ToString(),
                NestedJunctions = nestedJunctions
            };

            // 2. Build compressed ZIP archive
            var sw = Stopwatch.StartNew();
            long bytesProcessed = 0;
            long filesProcessed = 0;
            DateTime lastReport = DateTime.MinValue;
            byte[] buffer = new byte[81920];

            using (var zipStream = new FileStream(tempZipPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920))
            using (var zip = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: false))
            {
                // Write manifest first
                var manifestEntry = zip.CreateEntry(ManifestEntryName, CompressionLevel.Optimal);
                using (var mw = new StreamWriter(manifestEntry.Open(), Encoding.UTF8))
                {
                    await mw.WriteAsync(JsonSerializer.Serialize(manifest, JsonOptions));
                }

                foreach (var (relPath, fullPath, length) in files)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string entryPath = PayloadPrefix + relPath.Replace('\\', '/');
                    var entry = zip.CreateEntry(entryPath, compressionLevel);
                    try { entry.LastWriteTime = new DateTimeOffset(File.GetLastWriteTimeUtc(fullPath), TimeSpan.Zero); } catch { }

                    await using (var srcStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, true))
                    await using (var entryStream = entry.Open())
                    {
                        int read;
                        while ((read = await srcStream.ReadAsync(buffer, cancellationToken)) > 0)
                        {
                            await entryStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                            bytesProcessed += read;

                            if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 120)
                            {
                                lastReport = DateTime.UtcNow;
                                double bps = sw.Elapsed.TotalSeconds > 0.1 ? bytesProcessed / sw.Elapsed.TotalSeconds : 0;
                                TimeSpan? eta = bps > 1 && totalBytes > bytesProcessed
                                    ? TimeSpan.FromSeconds((totalBytes - bytesProcessed) / bps)
                                    : null;
                                progress?.Report(new MoveProgress
                                {
                                    Phase = MovePhase.Compressing,
                                    Message = $"Compressing {relPath}",
                                    CurrentFile = relPath,
                                    FilesProcessed = filesProcessed,
                                    TotalFiles = files.Count,
                                    BytesProcessed = bytesProcessed,
                                    TotalBytes = totalBytes,
                                    BytesPerSecond = bps,
                                    EstimatedRemaining = eta
                                });
                            }
                        }
                    }

                    filesProcessed++;
                }
            }

            // 3. Encrypt ZIP stream with chunked AES-256-GCM if password provided
            if (encrypt)
            {
                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.Encrypting,
                    Message = "Encrypting backup archive with AES-256-GCM..."
                });

                await EncryptFileAsync(tempZipPath, tempEncPath, password!, progress, cancellationToken);
                File.Move(tempEncPath, fullArchive, overwrite: true);
            }
            else
            {
                File.Move(tempZipPath, fullArchive, overwrite: true);
            }

            long archiveSize = new FileInfo(fullArchive).Length;
            string summary = encrypt
                ? $"Backed up & encrypted '{label}' ({FormatHelper.FormatBytes(totalBytes)} -> {FormatHelper.FormatBytes(archiveSize)}) to '{fullArchive}'."
                : $"Backed up '{label}' ({FormatHelper.FormatBytes(totalBytes)} -> {FormatHelper.FormatBytes(archiveSize)}) to '{fullArchive}'.";

            progress?.Report(new MoveProgress
            {
                Phase = MovePhase.Completed,
                Message = summary,
                FilesProcessed = files.Count,
                TotalFiles = files.Count,
                BytesProcessed = totalBytes,
                TotalBytes = totalBytes
            });

            return new BackupOperationResult
            {
                Success = true,
                Message = summary,
                ArchivePath = fullArchive,
                OriginalBytes = totalBytes,
                ArchiveBytes = archiveSize,
                Manifest = manifest
            };
        }
        catch (OperationCanceledException)
        {
            return new BackupOperationResult { Success = false, Message = "Backup cancelled by user." };
        }
        catch (Exception ex)
        {
            return new BackupOperationResult
            {
                Success = false,
                Message = $"Backup failed: {ex.Message}",
                Exception = ex
            };
        }
        finally
        {
            TryDeleteFile(tempZipPath);
            TryDeleteFile(tempEncPath);
        }
    }

    public async Task<BackupOperationResult> InspectArchiveAsync(
        string archiveFilePath,
        string? password = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(archiveFilePath) || !File.Exists(archiveFilePath))
            return new BackupOperationResult { Success = false, Message = $"Archive file not found: {archiveFilePath}" };

        bool encrypted = IsEncryptedArchive(archiveFilePath);
        if (encrypted && string.IsNullOrEmpty(password))
        {
            return new BackupOperationResult
            {
                Success = false,
                ArchivePath = archiveFilePath,
                Message = "This archive is encrypted with AES-256-GCM. Please provide the password to inspect or restore it."
            };
        }

        string? tempDecrypted = null;
        try
        {
            string zipToRead = archiveFilePath;
            if (encrypted)
            {
                tempDecrypted = Path.Combine(Path.GetTempPath(), $"appmover_inspect_{Guid.NewGuid():N}.zip");
                await DecryptFileAsync(archiveFilePath, tempDecrypted, password!, null, cancellationToken);
                zipToRead = tempDecrypted;
            }

            using var zip = ZipFile.OpenRead(zipToRead);
            var manifestEntry = zip.GetEntry(ManifestEntryName);
            BackupArchiveManifest manifest;

            if (manifestEntry != null)
            {
                using var sr = new StreamReader(manifestEntry.Open(), Encoding.UTF8);
                manifest = JsonSerializer.Deserialize<BackupArchiveManifest>(await sr.ReadToEndAsync(cancellationToken), JsonOptions)
                    ?? new BackupArchiveManifest();
                manifest.IsEncrypted = encrypted;
            }
            else
            {
                manifest = new BackupArchiveManifest
                {
                    DisplayName = Path.GetFileNameWithoutExtension(archiveFilePath),
                    FileCount = zip.Entries.Count,
                    TotalBytes = zip.Entries.Sum(e => e.Length),
                    IsEncrypted = encrypted
                };
            }

            long archiveSize = new FileInfo(archiveFilePath).Length;
            return new BackupOperationResult
            {
                Success = true,
                ArchivePath = archiveFilePath,
                ArchiveBytes = archiveSize,
                OriginalBytes = manifest.TotalBytes,
                Manifest = manifest,
                Message = $"Archive verified: '{manifest.DisplayName}' ({manifest.FileCount:N0} files, {FormatHelper.FormatBytes(manifest.TotalBytes)}, {(encrypted ? "AES-256-GCM Encrypted" : "Standard ZIP")})."
            };
        }
        catch (CryptographicException)
        {
            return new BackupOperationResult
            {
                Success = false,
                ArchivePath = archiveFilePath,
                Message = "Decryption failed: incorrect password or archive has been tampered with / corrupted."
            };
        }
        catch (Exception ex)
        {
            return new BackupOperationResult
            {
                Success = false,
                ArchivePath = archiveFilePath,
                Message = $"Failed to inspect archive: {ex.Message}",
                Exception = ex
            };
        }
        finally
        {
            TryDeleteFile(tempDecrypted);
        }
    }

    public async Task<BackupOperationResult> RestoreFromArchiveAsync(
        string archiveFilePath,
        string? destinationPath = null,
        string? password = null,
        bool overwriteExisting = false,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(archiveFilePath) || !File.Exists(archiveFilePath))
            return new BackupOperationResult { Success = false, Message = $"Archive file not found: {archiveFilePath}" };

        bool encrypted = IsEncryptedArchive(archiveFilePath);
        if (encrypted && string.IsNullOrEmpty(password))
            return new BackupOperationResult { Success = false, Message = "Password is required to restore an encrypted (.amenc) archive." };

        string? tempDecryptedZip = null;
        string? stagingDir = null;
        string? backupDir = null;
        bool movedExistingToBackup = false;

        try
        {
            string zipPath = archiveFilePath;
            if (encrypted)
            {
                progress?.Report(new MoveProgress { Phase = MovePhase.Decrypting, Message = "Decrypting AES-256-GCM archive..." });
                tempDecryptedZip = Path.Combine(Path.GetTempPath(), $"appmover_restore_{Guid.NewGuid():N}.zip");
                await DecryptFileAsync(archiveFilePath, tempDecryptedZip, password!, progress, cancellationToken);
                zipPath = tempDecryptedZip;
            }

            BackupArchiveManifest manifest;
            using (var zip = ZipFile.OpenRead(zipPath))
            {
                var manifestEntry = zip.GetEntry(ManifestEntryName);
                if (manifestEntry != null)
                {
                    using var sr = new StreamReader(manifestEntry.Open(), Encoding.UTF8);
                    manifest = JsonSerializer.Deserialize<BackupArchiveManifest>(await sr.ReadToEndAsync(cancellationToken), JsonOptions)
                        ?? new BackupArchiveManifest();
                }
                else
                {
                    manifest = new BackupArchiveManifest
                    {
                        DisplayName = Path.GetFileNameWithoutExtension(archiveFilePath),
                        FileCount = zip.Entries.Count,
                        TotalBytes = zip.Entries.Sum(e => e.Length)
                    };
                }
                manifest.IsEncrypted = encrypted;

                string targetDir = string.IsNullOrWhiteSpace(destinationPath)
                    ? manifest.OriginalPath
                    : destinationPath;

                if (string.IsNullOrWhiteSpace(targetDir))
                    return new BackupOperationResult { Success = false, Message = "No destination path specified and archive manifest has no original path." };

                string normTarget = FormatHelper.NormalizePath(targetDir);
                if (SafetyValidator.IsProtectedSystemPath(normTarget, out string reason))
                    return new BackupOperationResult { Success = false, Message = reason };

                if (Directory.Exists(normTarget) && !overwriteExisting && Directory.EnumerateFileSystemEntries(normTarget).Any())
                {
                    return new BackupOperationResult
                    {
                        Success = false,
                        Message = $"Destination folder already exists and is not empty: '{normTarget}'. Enable overwrite or pick a different destination."
                    };
                }

                // Extract into a sibling staging folder on the target volume for atomic swap
                string? targetParent = Path.GetDirectoryName(normTarget);
                if (!string.IsNullOrEmpty(targetParent))
                    Directory.CreateDirectory(targetParent);

                string opId = Guid.NewGuid().ToString("N")[..8];
                stagingDir = $"{normTarget}.__appmover_extract_{opId}";
                backupDir = $"{normTarget}.__appmover_old_{opId}";
                Directory.CreateDirectory(stagingDir);

                var payloadEntries = zip.Entries
                    .Where(e => !e.FullName.Equals(ManifestEntryName, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(e.Name))
                    .ToList();

                long totalBytes = payloadEntries.Sum(e => e.Length);
                long extractedBytes = 0;
                long extractedFiles = 0;
                byte[] buffer = new byte[81920];
                var sw = Stopwatch.StartNew();
                DateTime lastReport = DateTime.MinValue;

                foreach (var entry in payloadEntries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string rel = entry.FullName.StartsWith(PayloadPrefix, StringComparison.OrdinalIgnoreCase)
                        ? entry.FullName[PayloadPrefix.Length..]
                        : entry.FullName;

                    // Prevent zip-slip path traversal attacks
                    string outFile = Path.GetFullPath(Path.Combine(stagingDir, rel.Replace('/', Path.DirectorySeparatorChar)));
                    if (!FormatHelper.IsSubPathOf(outFile, stagingDir))
                        throw new IOException($"Archive contains unsafe path traversal entry: '{entry.FullName}'.");

                    string? parent = Path.GetDirectoryName(outFile);
                    if (!string.IsNullOrEmpty(parent))
                        Directory.CreateDirectory(parent);

                    await using (var inStream = entry.Open())
                    await using (var outStream = new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true))
                    {
                        int read;
                        while ((read = await inStream.ReadAsync(buffer, cancellationToken)) > 0)
                        {
                            await outStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                            extractedBytes += read;
                        }
                    }

                    try { File.SetLastWriteTimeUtc(outFile, entry.LastWriteTime.UtcDateTime); } catch { }
                    extractedFiles++;

                    if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 120 || extractedFiles == payloadEntries.Count)
                    {
                        lastReport = DateTime.UtcNow;
                        double bps = sw.Elapsed.TotalSeconds > 0.1 ? extractedBytes / sw.Elapsed.TotalSeconds : 0;
                        TimeSpan? eta = bps > 1 && totalBytes > extractedBytes
                            ? TimeSpan.FromSeconds((totalBytes - extractedBytes) / bps)
                            : null;
                        progress?.Report(new MoveProgress
                        {
                            Phase = MovePhase.Extracting,
                            Message = $"Extracted {extractedFiles:N0}/{payloadEntries.Count:N0} files",
                            CurrentFile = rel,
                            FilesProcessed = extractedFiles,
                            TotalFiles = payloadEntries.Count,
                            BytesProcessed = extractedBytes,
                            TotalBytes = totalBytes,
                            BytesPerSecond = bps,
                            EstimatedRemaining = eta
                        });
                    }
                }

                // Recreate recorded nested junctions
                foreach (var nj in manifest.NestedJunctions)
                {
                    string jPath = Path.GetFullPath(Path.Combine(stagingDir, nj.RelativePath));
                    if (FormatHelper.IsSubPathOf(jPath, stagingDir) && Directory.Exists(nj.TargetPath))
                    {
                        try { JunctionPoint.Create(jPath, nj.TargetPath); } catch { }
                    }
                }

                // Atomic swap into destination
                progress?.Report(new MoveProgress { Phase = MovePhase.Swapping, Message = $"Finalizing restore into '{normTarget}'..." });
                if (Directory.Exists(normTarget))
                {
                    if (JunctionPoint.IsJunction(normTarget))
                        JunctionPoint.Delete(normTarget);
                    else
                    {
                        Directory.Move(normTarget, backupDir);
                        movedExistingToBackup = true;
                    }
                }

                Directory.Move(stagingDir, normTarget);
                stagingDir = null;

                if (movedExistingToBackup && Directory.Exists(backupDir))
                {
                    try { Directory.Delete(backupDir, recursive: true); } catch { }
                }

                string msg = $"Restored '{manifest.DisplayName}' ({extractedFiles:N0} files, {FormatHelper.FormatBytes(extractedBytes)}) to '{normTarget}'.";
                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.Completed,
                    Message = msg,
                    FilesProcessed = extractedFiles,
                    TotalFiles = extractedFiles,
                    BytesProcessed = extractedBytes,
                    TotalBytes = extractedBytes
                });

                return new BackupOperationResult
                {
                    Success = true,
                    Message = msg,
                    ArchivePath = archiveFilePath,
                    OutputPath = normTarget,
                    OriginalBytes = extractedBytes,
                    ArchiveBytes = new FileInfo(archiveFilePath).Length,
                    Manifest = manifest
                };
            }
        }
        catch (CryptographicException)
        {
            return new BackupOperationResult
            {
                Success = false,
                ArchivePath = archiveFilePath,
                Message = "Restore failed: incorrect password or encrypted archive is corrupted."
            };
        }
        catch (Exception ex)
        {
            // Rollback if we moved an existing destination folder
            try
            {
                if (movedExistingToBackup && !string.IsNullOrEmpty(backupDir) && Directory.Exists(backupDir))
                {
                    string? orig = destinationPath;
                    if (!string.IsNullOrEmpty(orig) && !Directory.Exists(orig))
                        Directory.Move(backupDir, orig);
                }
            }
            catch { }

            return new BackupOperationResult
            {
                Success = false,
                ArchivePath = archiveFilePath,
                Message = $"Restore failed: {ex.Message}",
                Exception = ex
            };
        }
        finally
        {
            TryDeleteFile(tempDecryptedZip);
            if (!string.IsNullOrEmpty(stagingDir) && Directory.Exists(stagingDir))
            {
                try { Directory.Delete(stagingDir, recursive: true); } catch { }
            }
        }
    }

    private static async Task EncryptFileAsync(
        string inputPath,
        string outputPath,
        string password,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        byte[] salt = new byte[SaltSize];
        byte[] baseNonce = new byte[BaseNonceSize];
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(baseNonce);

        byte[] key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);

        try
        {
            using var aes = new AesGcm(key, TagSize);
            await using var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
            await using var outFs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);

            long totalLen = inFs.Length;
            byte[] header = new byte[8 + 4 + 4 + SaltSize + BaseNonceSize];
            MagicHeader.CopyTo(header, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8, 4), Pbkdf2Iterations);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12, 4), DefaultChunkSize);
            salt.CopyTo(header, 16);
            baseNonce.CopyTo(header, 32);
            await outFs.WriteAsync(header, ct);

            byte[] plainBuf = new byte[DefaultChunkSize];
            byte[] cipherBuf = new byte[DefaultChunkSize];
            byte[] tag = new byte[TagSize];
            byte[] nonce = new byte[12];
            byte[] aad = new byte[5];
            byte[] lenPrefix = new byte[4];

            uint chunkIndex = 0;
            long processed = 0;

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int read = await ReadFullAsync(inFs, plainBuf, ct);
                bool isFinal = read < DefaultChunkSize || inFs.Position >= totalLen;

                if (read == 0 && chunkIndex > 0)
                    break;

                baseNonce.CopyTo(nonce, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(nonce.AsSpan(8, 4), chunkIndex);

                BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(0, 4), chunkIndex);
                aad[4] = isFinal ? (byte)1 : (byte)0;

                aes.Encrypt(nonce, plainBuf.AsSpan(0, read), cipherBuf.AsSpan(0, read), tag, aad);

                BinaryPrimitives.WriteUInt32LittleEndian(lenPrefix, (uint)read);
                await outFs.WriteAsync(lenPrefix, ct);
                await outFs.WriteAsync(tag, ct);
                if (read > 0)
                    await outFs.WriteAsync(cipherBuf.AsMemory(0, read), ct);

                processed += read;
                chunkIndex++;

                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.Encrypting,
                    Message = $"Encrypting chunk {chunkIndex} ({FormatHelper.FormatBytes(processed)} / {FormatHelper.FormatBytes(totalLen)})",
                    BytesProcessed = processed,
                    TotalBytes = totalLen
                });

                if (isFinal)
                    break;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static async Task DecryptFileAsync(
        string inputPath,
        string outputPath,
        string password,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        await using var inFs = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
        long totalLen = inFs.Length;

        byte[] header = new byte[40];
        int headerRead = await ReadFullAsync(inFs, header, ct);
        if (headerRead < 40 || !header.AsSpan(0, 8).SequenceEqual(MagicHeader))
            throw new CryptographicException("Invalid encrypted archive header.");

        int iterations = (int)BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
        int chunkSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(12, 4));
        if (iterations < 10_000 || iterations > 10_000_000 || chunkSize <= 0 || chunkSize > 32 * 1024 * 1024)
            throw new CryptographicException("Unsupported archive parameters.");

        byte[] salt = header[16..32];
        byte[] baseNonce = header[32..40];
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32);

        try
        {
            using var aes = new AesGcm(key, TagSize);
            await using var outFs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);

            byte[] cipherBuf = new byte[chunkSize];
            byte[] plainBuf = new byte[chunkSize];
            byte[] tag = new byte[TagSize];
            byte[] nonce = new byte[12];
            byte[] aad = new byte[5];
            byte[] lenPrefix = new byte[4];

            uint chunkIndex = 0;

            while (inFs.Position < totalLen)
            {
                ct.ThrowIfCancellationRequested();
                if (await ReadFullAsync(inFs, lenPrefix, ct) != 4)
                    throw new CryptographicException("Unexpected end of encrypted archive.");

                int cipherLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(lenPrefix);
                if (cipherLen < 0 || cipherLen > chunkSize)
                    throw new CryptographicException("Corrupted chunk size.");

                if (await ReadFullAsync(inFs, tag, ct) != TagSize)
                    throw new CryptographicException("Unexpected end of encrypted archive tag.");

                if (cipherLen > 0 && await ReadFullAsync(inFs, cipherBuf.AsMemory(0, cipherLen), ct) != cipherLen)
                    throw new CryptographicException("Unexpected end of encrypted chunk data.");

                bool isFinal = inFs.Position >= totalLen;
                baseNonce.CopyTo(nonce, 0);
                BinaryPrimitives.WriteUInt32LittleEndian(nonce.AsSpan(8, 4), chunkIndex);

                BinaryPrimitives.WriteUInt32LittleEndian(aad.AsSpan(0, 4), chunkIndex);
                aad[4] = isFinal ? (byte)1 : (byte)0;

                aes.Decrypt(nonce, cipherBuf.AsSpan(0, cipherLen), tag, plainBuf.AsSpan(0, cipherLen), aad);

                if (cipherLen > 0)
                    await outFs.WriteAsync(plainBuf.AsMemory(0, cipherLen), ct);

                chunkIndex++;
                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.Decrypting,
                    Message = $"Decrypting ({FormatHelper.FormatBytes(inFs.Position)} / {FormatHelper.FormatBytes(totalLen)})",
                    BytesProcessed = inFs.Position,
                    TotalBytes = totalLen
                });
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static async Task<int> ReadFullAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[totalRead..], ct);
            if (n == 0)
                break;
            totalRead += n;
        }
        return totalRead;
    }

    private static (List<(string RelPath, string FullPath, long Length)> Files, List<BackupNestedJunction> Junctions, long TotalBytes)
        CollectBackupEntries(string rootDir, CancellationToken ct)
    {
        var files = new List<(string, string, long)>();
        var junctions = new List<BackupNestedJunction>();
        long totalBytes = 0;

        var stack = new Stack<string>();
        stack.Push(rootDir);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            string dir = stack.Pop();
            var info = new DirectoryInfo(dir);

            foreach (var file in info.EnumerateFiles())
            {
                ct.ThrowIfCancellationRequested();
                if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                    continue;
                string rel = Path.GetRelativePath(rootDir, file.FullName);
                files.Add((rel, file.FullName, file.Length));
                totalBytes += file.Length;
            }

            foreach (var subDir in info.EnumerateDirectories())
            {
                ct.ThrowIfCancellationRequested();
                if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    if (JunctionPoint.IsJunction(subDir.FullName))
                    {
                        string? target = JunctionPoint.GetTarget(subDir.FullName);
                        if (!string.IsNullOrWhiteSpace(target))
                        {
                            junctions.Add(new BackupNestedJunction
                            {
                                RelativePath = Path.GetRelativePath(rootDir, subDir.FullName),
                                TargetPath = target
                            });
                        }
                    }
                    continue;
                }

                stack.Push(subDir.FullName);
            }
        }

        return (files, junctions, totalBytes);
    }

    private static void TryDeleteFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return;
        try { File.Delete(path); } catch { }
    }
}
