# App Mover 2.0 (Rust)

A fast, zero-runtime-dependency native Windows desktop utility (`egui`/`eframe` GUI + CLI) rewritten in **Rust** for safely relocating, backing up/encrypting, repairing, and migrating installed Windows apps, games, and folders across drives — including **offline Windows installations**.

> Looking for the legacy .NET 8 version? It remains preserved at tag [`v1.0.0`](https://github.com/78tacos/App_Mover/releases/tag/v1.0.0).

## Features

- **Comprehensive App & Game Discovery**: Registry (`HKLM`/`HKCU` 64/32-bit), AppData (`Local\Programs`, `Local`, `Roaming`), Steam (`libraryfolders.vdf` + `appmanifest_*.acf`), Epic Games (`*.item`), Scoop, Start Menu `.lnk` shortcuts, custom scan folders, and multi-drive game/portable containers.
- **Safe Transactional Moves (NTFS Junctions)**: Copy → Verify (exact size + optional **SHA-256**) → Atomic Rename Backup → Create NTFS Junction (pure Win32 `DeviceIoControl`) → Record History → Cleanup, with **automatic rollback** on failure or cancellation.
- **Smart Naming, Locking Process Detection & Space Projections**: Collision-free destination naming, Windows Restart Manager (`rstrtmgr.dll`) lock detection/close, live transfer speed & ETA, and projected drive free space deltas.
- **Companion Data Finder & Batch Queue**: Find related `%AppData%`, `%LocalAppData%`, `%ProgramData%`, `.ollama`, `.lmstudio`, etc., and queue multi-app moves.
- **Move History, 1-Click Restore & Junction Repair**: Live junction health checks, atomic re-linking, and bulk drive-letter remapping (e.g., `F:` → `G:`).
- **Microsoft Store / UWP & Standard Windows User Folders**: Native `Move-AppxPackage` and `SHSetKnownFolderPath` relocation.
- **Offline Windows Installations**: Auto-detect secondary/dual-boot Windows drives, scan apps, and transfer **FROM** or **TO** offline installs with optional boot-time junction target override.
- **Backups (`.zip` & AES-256-GCM `.amenc`)**: 100% wire-compatible with v1.0 `.amenc` archives (PBKDF2-SHA256 310,000 iterations, streaming 1 MB AEAD chunks, nested junction manifest, zip-slip protection, tamper verification).
- **Backward-Compatible History**: Existing v1.0 `history.json` files load directly.

## Workspace Layout

| Crate | Binary | Purpose |
|---|---|---|
| `crates/appmover-core` | (library) | Relocation engine, Win32 junctions, scanners, backup/encryption, offline OS, UWP |
| `crates/appmover-cli` | `appmover-cli.exe` | Scriptable CLI (all 24 commands) |
| `crates/appmover-egui` | `AppMover.exe` | Native desktop GUI built with `egui`/`eframe` |

## Build & Test

```bash
cargo test -p appmover-core
cargo build --release --workspace
```

Standalone Windows executables are published on GitHub Releases via `.github/workflows/release.yml`:
- `AppMover.exe` (desktop GUI)
- `appmover-cli.exe` (CLI)
- `AppMover-<version>-win-x64.zip`
- `SHA256SUMS.txt`
