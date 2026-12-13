# NTFS Data Recovery Studio v3.0

Zero-dependency, read-only Windows NTFS forensics & data recovery desktop application and CLI engine built on Node.js ESM (`>= 18`) with a native `.NET` WinExe UAC-elevated desktop launcher.

[**Technical Specification & Reverse Analysis (`docs/SPECIFICATION.md`)**](./docs/SPECIFICATION.md)

---

## Key Capabilities

- **Strictly Read-Only Forensics & Write-Target Safety Fence**:
  - Opens raw volumes (`\\.\C:`, `\\.\D:`) or offline disk images (`.img` / `.raw`) strictly in `'r'` mode with automatic 512-byte sector-aligned reads (eliminating Windows Raw Device `EINVAL -4071`).
  - Dual-layer `[SAFETY_FENCE]` (both UI and core engine) blocks writing any output onto the live source volume being recovered, pre-checks target free space via `fs.statfsSync`, and uses atomic `.ntfspart` staging before `renameSync`.
- **Multi-Sector USA Fixup on Both `FILE` & `INDX` Records**:
  - Restores the 2-byte Update Sequence Array (USA) words at every 512-byte sector tail (`0x1FE`, `0x3FE`, ...), eliminating the classic sector-boundary `RealSize` (`1.4 PB ~ 6.2 PB` / `+0x10000` step), Runlist, and UTF-16LE filename corruption across 100% of intact MFT records.
- **High-Throughput Chunked `$MFT` Scanner & Multi-Extent Merger**:
  - Binary-searched `MftMapper` maps virtual record numbers across arbitrarily fragmented `$MFT` runs (with automatic `$MFTMirr` fallback).
  - 4 MB sequential chunked reads + zero-`BigInt` native `Buffer.readUIntLE/readIntLE` hot loop (~284,000 MFT records/sec, scanning 700k records in ~2.4s with <200 syscalls).
  - Sequence-verified Two-Pass Extension Record (`BaseRecord != 0`) merger stitches multi-extent `$DATA` fragments sorted by `StartingVCN` (automatically padding VCN holes with sparse clusters).
- **Full NTFS Storage Matrix**:
  - **Resident `$DATA`**: Zero-seek inline extraction straight from `$MFT` (immune to data-cluster SSD TRIM).
  - **Non-Resident `$DATA`**: 2 MB batched contiguous run streaming + `InitializedSize` uninitialized tail zeroing.
  - **Sparse Runs (`offSize === 0`)**: True virtual zero-cluster handling (never re-reads previous physical LCN).
  - **Transparent Compression (`Flags & 0x0001`)**: Built-in native **LZNT1** 16-cluster compression unit decompressor.
- **Dual Directory Tree Reconstructor + `$I30` Slack + `$Recycle.Bin` + `$UsnJrnl:$J`**:
  - **Forward Parent Graph with `ParentSequenceNumber` Guard**: Isolates pre-format files whose parent MFT slot was reused by a newer OS (`ORPHAN_SEQ_MISMATCH`) so old files are never grafted onto unrelated new folders.
  - **`$I30` B-Tree & `INDX` Slack Carver**: Exact `uint8@+0x50` (`NameLength`) + `uint8@+0x51` (`Namespace`) decoding + 8-byte aligned slack scanner recovering deleted directory entries from `INDX` tail slack.
  - **`$Recycle.Bin` (`$I*` → `$R*`) Pairer**: Automatically decodes Win10/11 `$I` metadata to restore `$R` payloads under their original pre-deletion filename, path, and deletion timestamp.
  - **`$Extend\$UsnJrnl:$J` Change Timeline**: Skips leading multi-GB sparse journal regions in $O(1)$ to parse recent `FILE_DELETE` and `RENAME` events and cross-check live MFT slot survivability.
- **`$Bitmap`-Guided Free-Space Raw Signature Carver & 18+ Structural Validators**:
  - Checks MFT Record 6 (`$Bitmap`) to block cluster collisions on deleted MFT records (`inUse=false`) and carves contiguous PNG (full chunk CRC32), JPEG, PDF, DOCX/XLSX/PPTX/ZIP (EOCD + Central Directory), and SQLite3 files directly from unallocated clusters.
- **3-Pane Dark Forensic Studio Desktop Workbench**:
  - Dedicated `worker_threads` engine host + `SharedArrayBuffer` instant task cancellation + localhost `127.0.0.1` Host/Origin CSRF-hardened server + zero-write RAM previewer (Images, Text/Code/JSON/JSONC/Notebook, ZIP archive tree, 16-byte Hex + ASCII dump, SHA-256, and Runlist LCN table).

---

## Quick Start

### 1. Desktop Application (Windows)

```powershell
# Compile native UAC-elevated WinExe launcher (dist/NTFSRecoveryStudio.exe)
npm run build:launcher

# Or compile + install launcher & Desktop shortcut to parent workspace
npm run install:desktop

# Or start directly from Node.js (run in an elevated Administrator terminal for raw \\.\C: access)
npm start
```

### 2. CLI Usage

```powershell
# Inspect VBR geometry, $MFT fragments, and $Bitmap summary
node ./src/cli.mjs inspect --volume "\\.\C:"

# Run 5 read-only falsification gates on a live NTFS volume
node ./src/cli.mjs selftest --volume "\\.\C:"

# Full MFT scan with A/B/C/D provenance grading against a format/reinstall timestamp
node ./src/cli.mjs scan --volume "\\.\C:" --format-time "2026-12-07T14:34:00+08:00" --out ./scan_report.json

# Walk $I30 B-Tree + INDX slack space
node ./src/cli.mjs index-walk --volume "\\.\C:" --roots "38:Program Files" --out ./idx_report.json

# Safely extract verified files to a different drive
node ./src/cli.mjs extract --volume "\\.\C:" --out "D:\NTFS_Recovered" --format-time "2026-12-07T14:34:00+08:00" --include-deleted
```

### 3. Automated Tests & Privacy Audit

```powershell
npm test
npm run audit:privacy
```

---

## License

[MIT](./LICENSE)
