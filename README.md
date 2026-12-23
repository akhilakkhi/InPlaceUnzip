# InPlaceUnzip v2.1

A 7-Zip-style **self-shrinking ZIP / ZIP64 extractor** that eliminates the double-space problem when extracting huge archives.

**Example:** Extracting a **150 GB `.zip`** that expands to **200 GB** normally requires **350 GB** of free space (`150 GB` archive + `200 GB` extracted files). **InPlaceUnzip** extracts files from the **end of the archive toward the front**, verifies each file's CRC-32, immediately **truncates (shrinks) the archive tail**, and deletes the `.zip` and recovery journal once finished—keeping peak disk usage near **~200 GB**.

## Key Features
- **Zero required dependencies:** Python 3.8+ standard library only (`tkinter` included on Windows).
- **ZIP & ZIP64 support:** Handles `STORE (0)`, `DEFLATE (8)`, `BZIP2 (12)`, and `LZMA (14)` compression methods.
- **Reverse-order tail truncation:** Parses the Central Directory into memory and shrinks the archive after every verified file.
- **Bounded-memory streaming (`8 MiB` cap):** Prevents RAM spikes on ultra-compressible files (e.g., 1000:1 logs or zeroed VM images).
- **Async Writer + CRC-32 Pipeline:** Overlaps disk writes and CRC-32 hashing on a dedicated worker thread for files `>= 4 MiB`.
- **Crash-Recovery Journal & Resume:** Atomically saves `.inplace_journal.json` before truncating the Central Directory so interrupted runs can resume via CLI `--resume` or the GUI **Resume Interrupted** button.
- **Selective Extraction & File Browser:** Scrollable GUI file list (`File Path`, `Size`, `Packed`, `Method`, `Ratio`) with **Extract Selected** and CLI `--include` glob matching (keeps the archive intact when extracting a subset).
- **Windows NTFS Ready:** Automatic `\\?\` long-path handling (`>260` chars), `WinError 32` file-lock retries, and sparse mid-file hole punching (`FSCTL_SET_SPARSE` / `FSCTL_SET_ZERO_DATA`).
- **Linux Ready:** `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` mid-file hole punching and `POSIX_FADV_DONTNEED` page-cache hints.
- **Optional Drag-and-Drop:** Automatically enabled when `tkinterdnd2` is installed.
- **Safety Guards:** Zip Slip path-traversal blocking, CRC-32 verification before truncation, pre-flight free-space check, separate-drive detection, and metadata restoration (DOS timestamps + Unix permissions).

## Core Functions (`inplace_unzip.py`)
- `parse_zip_central_directory()` — Reads ZIP / ZIP64 EOCD and Central Directory records into memory.
- `analyze_archive()` — Simulates reverse-order extraction to forecast exact peak disk usage, extra space needed, and separate-drive warnings.
- `extract_inplace()` — Main engine coordinating journal persistence, reverse-order decompression, async CRC-32/write pipeline, metadata restoration, tail truncation, and cleanup.
- `_DecompressorAdapter` — Uniform bounded-memory streaming wrapper for `DEFLATE`, `BZIP2`, and `LZMA`.
- `_AsyncWriterCRC` — Bounded-queue worker thread overlapping writes and CRC-32 hashing.
- `punch_hole()` / `_win_punch_hole()` — Cross-platform sparse hole punching for giant single files.
- `win_long_path()` / `retry_win_io()` — Windows extended-length path and transient file-lock retry helpers.
- `save_journal()` / `load_journal()` — Atomic sidecar crash-recovery journal.
- `safe_destination_path()` — Normalizes and blocks Zip Slip traversal entries.
- `launch_gui()` — Dark-mode desktop interface with space analysis, file browser, selective extraction, live speed/ETA, and resume button.

## Quick Start (Windows)
- **Run immediately:** Double-click `Launch_InPlaceUnzip_Windows.bat` (requires Python 3.8+).
- **Build standalone `.exe` locally:** Double-click `Build_Windows_EXE.bat` to generate `dist\InPlaceUnzip.exe`.
- **Cloud `.exe` build:** After adding `inplace_unzip.py`, open the **Actions** tab to download `InPlaceUnzip.exe` from the `Build InPlaceUnzip Windows EXE` workflow artifact.

## CLI Usage
```bash
# Analyze peak space safely (read-only)
python3 inplace_unzip.py analyze archive.zip -o ./output

# Dry-run simulation (no changes)
python3 inplace_unzip.py extract archive.zip -o ./output --dry-run

# Full in-place extraction (shrinks and deletes archive)
python3 inplace_unzip.py extract archive.zip -o ./output

# Selective extraction (keeps archive untouched)
python3 inplace_unzip.py extract archive.zip -o ./output --include "logs/*"

# Resume after interruption / power loss
python3 inplace_unzip.py extract archive.zip -o ./output --resume
```

### Additional CLI Flags
`-y/--yes`, `--no-delete`, `--no-crc`, `--no-hole-punch`, `--no-journal`, `--no-pipeline`, `--fsync`, `--force`, `--json` (for `analyze`).

## License
MIT License — Copyright (c) 2026 **dedsec** (see `LICENSE`).
