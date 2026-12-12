# App Mover

A native Windows desktop utility (WPF GUI + CLI) built on **.NET 8** with zero external NuGet dependencies for safely relocating, backing up/encrypting, repairing, and migrating installed Windows apps, games, and folders across drives — including **offline Windows installations**.

## Features

- **Comprehensive App & Game Discovery**:
  - Windows Registry (`HKLM` 64/32-bit, `HKCU` 64/32-bit)
  - AppData (`%LocalAppData%\Programs`, `%LocalAppData%`, `%AppData%`)
  - Steam Libraries (all drives via `libraryfolders.vdf` + `appmanifest_*.acf`) & Epic Games (`*.item` manifests)
  - Unregistered `Program Files`, Scoop, Start Menu `.lnk` shortcuts, user-configured **Custom Scan Folders**, and multi-drive `Games` / `XboxGames` / `GOG Games` / `Riot Games` / `Portable` / `Tools` folders
- **Safe Transactional Moves (NTFS Junctions)**:
  - Copy → Verify (exact size + optional **SHA-256**) → Atomic Rename Backup → Create NTFS Junction → Record History → Cleanup, with **automatic rollback** on failure or cancellation.
  - **Smart Destination Naming & Collision Avoidance** (avoids generic leaf names like `Live` or `bin`, auto-suffixes on collisions).
  - **1-Click "Close Locking Processes"** via Windows Restart Manager (`rstrtmgr.dll`) + live **Transfer Speed (`MB/s`), ETA**, and **Projected Drive Free Space** preview.
- **Multi-Select, Filter Chips & Companion Data Finder**:
  - Multi-select apps to batch-queue at once, filter by Drive, Source (`Steam`, `Epic`, `AppData`, `Start Menu`, `Custom`, `Moved`), and Minimum Size.
  - Discover and queue accompanying large data/cache/model/mod folders (`%AppData%`, `%LocalAppData%`, `.ollama`, `.lmstudio`, `Vortex`, etc.).
- **Move History, 1-Click Restore & Junction Repair**:
  - Live junction health monitor & 1-click restore.
  - **Junction Scanner & Re-Link Tool**: scans any drive for all NTFS junctions, detects broken targets, re-links individually, or **bulk-remaps drive letters** (e.g., `F:` → `G:`).
- **Microsoft Store / UWP & Standard Windows User Folders**:
  - Native Windows `Move-AppxPackage` relocation for Microsoft Store / Xbox packages.
  - Native Shell `SHSetKnownFolderPath` relocation for `Downloads`, `Documents`, `Pictures`, `Videos`, `Music`, and `Desktop`.
- **Offline Windows Installations**:
  - Auto-detect or browse secondary/dual-boot/VHDX Windows drives, scan apps (including offline Registry hives when elevated), and transfer apps **FROM** or **TO** offline Windows installations (with optional boot-time junction target override).
- **Backup to File (Compression & AES-256-GCM Encryption)**:
  - Compress any app/folder into a standard `.zip` or an authenticated **AES-256-GCM** encrypted `.amenc` archive (PBKDF2-SHA256 310,000 iterations, streaming 1 MB AEAD chunks, embedded manifest + nested junctions), inspect/verify integrity, and restore cleanly with atomic rollback.

## Standalone Executables

- **Desktop GUI**: `publish\gui\AppMover.exe`
- **CLI Tool**: `publish\cli\appmover.exe`

## Build & Test

```powershell
dotnet build AppMover.sln
dotnet run --project tests/AppMover.Tests
```
