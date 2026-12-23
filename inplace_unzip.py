#!/usr/bin/env python3
"""
InPlaceUnzip — 7-Zip-style in-place ZIP / ZIP64 extractor.

Solves the double-space problem:
  Example: A 150 GB .zip that extracts to 200 GB normally needs 350 GB of disk space
  (150 GB archive + 200 GB extracted files).

  InPlaceUnzip parses the ZIP Central Directory into memory, extracts entries from
  the END of the archive toward the BEGINNING, CRC-verifies each file, immediately
  truncates (shrinks) the archive tail to reclaim space, and deletes the archive
  file once extraction finishes—keeping peak disk usage near ~200 GB instead of 350 GB.

Zero external dependencies (Python 3.8+ standard library only).
License: MIT — Copyright (c) 2026 dedsec (see LICENSE file).
Supports both a desktop GUI (tkinter) and a full CLI.

Usage:
  GUI mode:     python3 inplace_unzip.py
  Analyze only: python3 inplace_unzip.py analyze archive.zip
  Extract:      python3 inplace_unzip.py extract archive.zip -o ./output
"""

from __future__ import annotations

import argparse
import bz2
import ctypes
import ctypes.util
import dataclasses
import datetime
import errno
import fnmatch
import json
import queue
import lzma
import os
import platform
import shutil
import struct
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Callable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# ZIP / ZIP64 Binary Signatures & Constants
# ---------------------------------------------------------------------------
SIG_LOCAL_FILE_HEADER = b"PK\x03\x04"
SIG_CENTRAL_DIR_HEADER = b"PK\x01\x02"
SIG_END_OF_CENTRAL_DIR = b"PK\x05\x06"
SIG_ZIP64_EOCD = b"PK\x06\x06"
SIG_ZIP64_EOCD_LOCATOR = b"PK\x06\x07"

ZIP64_EXTRA_ID = 0x0001
METHOD_STORE = 0
METHOD_DEFLATE = 8
METHOD_BZIP2 = 12
METHOD_LZMA = 14
SUPPORTED_METHODS = (METHOD_STORE, METHOD_DEFLATE, METHOD_BZIP2, METHOD_LZMA)

# Windows NTFS sparse file IOCTLs for mid-file hole punching
FSCTL_SET_SPARSE = 0x000900C4
FSCTL_SET_ZERO_DATA = 0x000980C8
WIN_MAX_PATH_THRESHOLD = 240

FLAG_ENCRYPTED = 0x0001
FLAG_DATA_DESCRIPTOR = 0x0008
FLAG_UTF8 = 0x0800

CHUNK_SIZE = 8 * 1024 * 1024  # 8 MiB streaming read buffer
OUT_CHUNK_LIMIT = 8 * 1024 * 1024  # 8 MiB bounded decompression output cap (prevents RAM spikes)
IO_BUFFER_SIZE = 8 * 1024 * 1024  # 8 MiB output file write buffer
PROGRESS_INTERVAL_SEC = 0.08  # Throttle UI/callback updates to ~12.5 Hz
PIPELINE_THRESHOLD_BYTES = 4 * 1024 * 1024  # Use async writer+CRC thread for files >= 4 MiB
PIPELINE_QUEUE_DEPTH = 4  # Bounded queue (max ~32 MiB in flight)
HOLE_PUNCH_ALIGN = 1 * 1024 * 1024  # 1 MiB alignment for optional hole punching
MAX_EOCD_SEARCH = 65535 + 22  # Max comment size + EOCD fixed header

# Linux fallocate constants (optional mid-file hole punching for giant single files)
FALLOC_FL_KEEP_SIZE = 0x01
FALLOC_FL_PUNCH_HOLE = 0x02


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class InPlaceUnzipError(Exception):
    """Base error for extraction and archive format failures."""


class CancelledError(InPlaceUnzipError):
    """Raised when the user cancels an operation."""


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------
@dataclasses.dataclass
class ZipEntry:
    filename: str
    compress_method: int
    flags: int
    crc32: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int
    external_attr: int
    is_dir: bool
    dos_time: int
    dos_date: int

    @property
    def is_encrypted(self) -> bool:
        return bool(self.flags & FLAG_ENCRYPTED)


@dataclasses.dataclass
class SpaceAnalysis:
    archive_size: int
    total_uncompressed: int
    total_compressed_entries: int
    file_count: int
    dir_count: int
    traditional_peak_bytes: int
    inplace_peak_bytes: int
    inplace_extra_needed: int
    savings_bytes: int
    free_space_bytes: Optional[int]
    fits_inplace: Optional[bool]
    largest_single_file: int
    largest_single_filename: str
    unsupported_methods: List[str]
    has_encrypted: bool
    cd_offset: int
    separate_drives: bool = False


@dataclasses.dataclass
class ProgressState:
    phase: str
    current_file: str
    files_done: int
    files_total: int
    bytes_extracted: int
    bytes_total: int
    archive_remaining: int
    archive_initial: int
    peak_total_used: int
    elapsed_sec: float
    speed_bytes_per_sec: float = 0.0
    eta_sec: Optional[float] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def format_bytes(n: int) -> str:
    """Format byte count into human-readable decimal/binary units."""
    val = float(max(0, n))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if val < 1024.0 or unit == "PB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"


def format_eta(seconds: Optional[float]) -> str:
    if seconds is None or seconds < 0 or seconds > 86400 * 30:
        return "--:--"
    s = int(seconds)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h > 0:
        return f"{h}h {m:02d}m {sec:02d}s"
    return f"{m:02d}m {sec:02d}s"


def advise_drop_cache(fd: int, offset: int, length: int) -> None:
    """Hint Linux kernel not to keep just-read/written archive blocks in page cache."""
    if length <= 0 or not hasattr(os, "posix_fadvise") or not hasattr(os, "POSIX_FADV_DONTNEED"):
        return
    try:
        os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass


def safe_destination_path(dest_root: Path, entry_name: str) -> Path:
    """
    Resolve an archive entry path safely inside dest_root.
    Prevents Zip Slip (path traversal via '..' or absolute paths).
    """
    normalized = entry_name.replace("\\", "/")
    # Strip drive letters like C: on Windows-created zips
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")

    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise InPlaceUnzipError(f"Unsafe path traversal entry blocked: {entry_name!r}")

    target = dest_root.joinpath(*parts) if parts else dest_root
    resolved_root = dest_root.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise InPlaceUnzipError(
            f"Archive entry escapes destination directory: {entry_name!r}"
        ) from exc
    return target


def _try_setup_linux_fallocate():
    """Return libc fallocate wrapper on Linux if available, else None."""
    if platform.system() != "Linux":
        return None
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return None
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        falloc = libc.fallocate
        falloc.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
        falloc.restype = ctypes.c_int
        return falloc
    except OSError:
        return None


_LINUX_FALLOCATE = _try_setup_linux_fallocate()


def win_long_path(path: Path) -> str:
    """
    Convert a Path to Windows extended-length format (\\?\) when on Windows
    and length approaches the legacy 260-character MAX_PATH limit.
    """
    s = str(path)
    if os.name != "nt":
        return s
    if s.startswith("\\\\?\\"):
        return s
    if len(s) >= WIN_MAX_PATH_THRESHOLD:
        abs_s = os.path.abspath(s)
        if abs_s.startswith("\\\\"):
            return "\\\\?\\UNC\\" + abs_s.lstrip("\\")
        return "\\\\?\\" + abs_s
    return s


def retry_win_io(func: Callable[[], object], retries: int = 6, delay: float = 0.15):
    """
    Retry transient PermissionError / sharing violations (e.g., Windows Defender
    or Explorer briefly holding a file handle after close).
    """
    last_exc = None
    for attempt in range(retries):
        try:
            return func()
        except PermissionError as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(delay * (attempt + 1))
    raise last_exc  # type: ignore[misc]


def _win_punch_hole(file_obj, offset: int, length: int) -> bool:
    """
    Attempt to release physical NTFS clusters mid-file on Windows using
    FSCTL_SET_SPARSE and FSCTL_SET_ZERO_DATA via DeviceIoControl.
    """
    if os.name != "nt" or length <= 0:
        return False
    try:
        import msvcrt

        handle = msvcrt.get_osfhandle(file_obj.fileno())
        kernel32 = ctypes.windll.kernel32
        bytes_returned = ctypes.c_ulong(0)

        # Mark file sparse (idempotent if already sparse)
        ok_sparse = kernel32.DeviceIoControl(
            ctypes.c_void_p(handle),
            FSCTL_SET_SPARSE,
            None,
            0,
            None,
            0,
            ctypes.byref(bytes_returned),
            None,
        )
        if not ok_sparse:
            return False

        # FILE_ZERO_DATA_INFORMATION: { LARGE_INTEGER FileOffset; LARGE_INTEGER BeyondFinalZero; }
        zero_info = struct.pack("<qq", offset, offset + length)
        ok_zero = kernel32.DeviceIoControl(
            ctypes.c_void_p(handle),
            FSCTL_SET_ZERO_DATA,
            zero_info,
            len(zero_info),
            None,
            0,
            ctypes.byref(bytes_returned),
            None,
        )
        return bool(ok_zero)
    except Exception:
        return False


def punch_hole(fd: int, offset: int, length: int, file_obj=None) -> bool:
    """
    Attempt to release physical disk blocks in the middle of a file:
      - Linux (ext4/xfs/btrfs): fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)
      - Windows (NTFS): DeviceIoControl(FSCTL_SET_SPARSE + FSCTL_SET_ZERO_DATA)
    Returns True if the OS accepted the hole-punch request.
    """
    if length <= 0:
        return False
    if os.name == "nt" and file_obj is not None:
        return _win_punch_hole(file_obj, offset, length)
    if _LINUX_FALLOCATE is None:
        return False
    mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE
    res = _LINUX_FALLOCATE(fd, mode, offset, length)
    return res == 0


def default_journal_path(archive_path: Path) -> Path:
    return archive_path.parent / (archive_path.name + ".inplace_journal.json")


def save_journal(
    journal_path: Path,
    archive_path: Path,
    dest_dir: Path,
    cd_offset: int,
    archive_initial: int,
    archive_remaining: int,
    entries_desc: List[ZipEntry],
    completed_offsets: List[int],
    bytes_extracted: int,
) -> None:
    """Atomically persist the Central Directory & progress state for crash resume."""
    payload = {
        "version": 1,
        "archive_path": str(archive_path),
        "dest_dir": str(dest_dir),
        "cd_offset": cd_offset,
        "archive_initial": archive_initial,
        "archive_remaining": archive_remaining,
        "bytes_extracted": bytes_extracted,
        "completed_offsets": completed_offsets,
        "entries": [dataclasses.asdict(e) for e in entries_desc],
    }
    tmp_path = journal_path.with_suffix(journal_path.suffix + ".tmp")
    with open(win_long_path(tmp_path), "w", encoding="utf-8") as jf:
        json.dump(payload, jf, separators=(",", ":"))
        jf.flush()
        fsync_fd(jf.fileno())
    retry_win_io(lambda: os.replace(win_long_path(tmp_path), win_long_path(journal_path)))


def load_journal(journal_path: Path) -> dict:
    with open(win_long_path(journal_path), "r", encoding="utf-8") as jf:
        data = json.load(jf)
    if data.get("version") != 1 or "entries" not in data:
        raise InPlaceUnzipError(f"Invalid or unsupported journal format: {journal_path}")
    return data


class _DecompressorAdapter:
    """Uniform bounded-memory streaming interface for DEFLATE, BZIP2, and LZMA ZIP entries."""

    def __init__(self, method: int, arch_f=None, max_header_bytes: int = 0):
        self.method = method
        self.consumed_header = 0
        self._deflate = None
        self._bz2 = None
        self._lzma = None
        self._eof = False

        if method == METHOD_DEFLATE:
            self._deflate = zlib.decompressobj(-zlib.MAX_WBITS)
        elif method == METHOD_BZIP2:
            self._bz2 = bz2.BZ2Decompressor()
        elif method == METHOD_LZMA:
            if arch_f is None or max_header_bytes < 4:
                raise InPlaceUnzipError("Truncated ZIP LZMA header.")
            hdr = arch_f.read(4)
            if len(hdr) < 4:
                raise InPlaceUnzipError("Truncated ZIP LZMA header.")
            _ver_maj, _ver_min, prop_size = struct.unpack_from("<BBH", hdr, 0)
            props = arch_f.read(prop_size)
            if len(props) != prop_size:
                raise InPlaceUnzipError("Truncated ZIP LZMA properties.")
            self.consumed_header = 4 + prop_size
            filt = lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)
            self._lzma = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filt])
        else:
            raise InPlaceUnzipError(f"Unsupported compression method: {method}")

    def decompress_iter(self, data: bytes, max_length: int):
        if self._deflate is not None:
            pending = data
            while pending:
                out = self._deflate.decompress(pending, max_length)
                if out:
                    yield out
                pending = self._deflate.unconsumed_tail
        elif self._bz2 is not None:
            pending = data
            while pending and not self._bz2.eof:
                out = self._bz2.decompress(pending, max_length=max_length)
                if out:
                    yield out
                if not self._bz2.needs_input:
                    pending = b""
                else:
                    break
                # Continue draining if bz2 buffered output
                if self._bz2.eof:
                    break
                pending = b""
        elif self._lzma is not None:
            pending = data
            while pending and not self._lzma.eof:
                out = self._lzma.decompress(pending, max_length=max_length)
                if out:
                    yield out
                if self._lzma.needs_input or self._lzma.eof:
                    break
                pending = b""

    def flush_iter(self, max_length: int):
        if self._deflate is not None:
            while True:
                out = self._deflate.flush(max_length)
                if not out:
                    break
                yield out


def fsync_fd(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF):
            raise


def restore_metadata(path: Path, entry: ZipEntry) -> None:
    """Restore DOS modification timestamp and Unix POSIX permissions when present."""
    # DOS date/time -> local POSIX timestamp
    if entry.dos_date:
        year = ((entry.dos_date >> 9) & 0x7F) + 1980
        month = (entry.dos_date >> 5) & 0x0F
        day = entry.dos_date & 0x1F
        hour = (entry.dos_time >> 11) & 0x1F
        minute = (entry.dos_time >> 5) & 0x3F
        second = (entry.dos_time & 0x1F) * 2
        if 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 60:
            try:
                ts = datetime.datetime(year, month, day, hour, minute, second).timestamp()
                retry_win_io(lambda: os.utime(win_long_path(path), (ts, ts)))
            except (OSError, OverflowError, ValueError):
                pass
    # Unix file permissions stored in upper 16 bits of external_attr
    unix_mode = (entry.external_attr >> 16) & 0o777
    if unix_mode and os.name == "posix":
        try:
            retry_win_io(lambda: os.chmod(win_long_path(path), unix_mode))
        except OSError:
            pass


# ---------------------------------------------------------------------------
# ZIP / ZIP64 Central Directory Parser
# ---------------------------------------------------------------------------
def _find_eocd(fh, file_size: int) -> int:
    search_len = min(file_size, MAX_EOCD_SEARCH)
    if search_len < 22:
        raise InPlaceUnzipError("File is too small to be a valid ZIP archive.")
    fh.seek(file_size - search_len)
    tail = fh.read(search_len)

    # Scan backwards for EOCD signature validating comment length matches EOF
    pos = tail.rfind(SIG_END_OF_CENTRAL_DIR)
    while pos != -1:
        if pos + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, pos + 20)[0]
            if pos + 22 + comment_len == len(tail):
                return file_size - search_len + pos
        pos = tail.rfind(SIG_END_OF_CENTRAL_DIR, 0, pos)

    raise InPlaceUnzipError(
        "Could not locate ZIP End of Central Directory (not a valid .zip file)."
    )


def parse_zip_central_directory(archive_path: Path) -> Tuple[List[ZipEntry], int, int]:
    """
    Parse all entries from the ZIP / ZIP64 Central Directory into memory.
    Returns (entries, cd_offset, archive_size).
    """
    archive_size = archive_path.stat().st_size
    with open(archive_path, "rb") as fh:
        eocd_offset = _find_eocd(fh, archive_size)
        fh.seek(eocd_offset)
        eocd = fh.read(22)
        if len(eocd) != 22 or eocd[:4] != SIG_END_OF_CENTRAL_DIR:
            raise InPlaceUnzipError("Corrupt End of Central Directory record.")

        (
            disk_no,
            cd_disk,
            entries_on_disk,
            total_entries,
            cd_size,
            cd_offset,
            _comment_len,
        ) = struct.unpack_from("<HHHHIIH", eocd, 4)

        is_zip64 = (
            total_entries == 0xFFFF
            or cd_size == 0xFFFFFFFF
            or cd_offset == 0xFFFFFFFF
            or disk_no == 0xFFFF
            or cd_disk == 0xFFFF
        )

        # Also check ZIP64 locator right before EOCD when present
        if eocd_offset >= 20:
            fh.seek(eocd_offset - 20)
            locator = fh.read(20)
            if locator[:4] == SIG_ZIP64_EOCD_LOCATOR:
                is_zip64 = True
                zip64_disk, zip64_eocd_offset, total_disks = struct.unpack_from(
                    "<IQI", locator, 4
                )
                if total_disks > 1 or zip64_disk != 0:
                    raise InPlaceUnzipError(
                        "Multi-disk / split ZIP archives are not supported for in-place extraction."
                    )
                fh.seek(zip64_eocd_offset)
                z64_hdr = fh.read(56)
                if len(z64_hdr) < 56 or z64_hdr[:4] != SIG_ZIP64_EOCD:
                    raise InPlaceUnzipError("Corrupt ZIP64 End of Central Directory.")
                (
                    _z64_size,
                    _ver_made,
                    _ver_needed,
                    disk_no,
                    cd_disk,
                    entries_on_disk,
                    total_entries,
                    cd_size,
                    cd_offset,
                ) = struct.unpack_from("<QHHIIQQQQ", z64_hdr, 4)

        if not is_zip64 and (disk_no != 0 or cd_disk != 0):
            raise InPlaceUnzipError(
                "Multi-disk / split ZIP archives are not supported for in-place extraction."
            )

        if cd_offset + cd_size > archive_size:
            raise InPlaceUnzipError(
                f"Central Directory extends past end of file ({cd_offset} + {cd_size} > {archive_size})."
            )

        fh.seek(cd_offset)
        cd_bytes = fh.read(cd_size)

    entries: List[ZipEntry] = []
    pos = 0
    for _ in range(total_entries):
        if pos + 46 > len(cd_bytes):
            raise InPlaceUnzipError("Truncated Central Directory entry.")
        if cd_bytes[pos : pos + 4] != SIG_CENTRAL_DIR_HEADER:
            raise InPlaceUnzipError("Invalid Central Directory entry signature.")

        (
            _ver_made,
            _ver_needed,
            flags,
            method,
            dos_time,
            dos_date,
            crc32,
            comp_size,
            uncomp_size,
            fname_len,
            extra_len,
            comment_len,
            _disk_start,
            _int_attr,
            ext_attr,
            local_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd_bytes, pos + 4)

        pos += 46
        if pos + fname_len + extra_len + comment_len > len(cd_bytes):
            raise InPlaceUnzipError("Truncated Central Directory variable fields.")

        raw_name = cd_bytes[pos : pos + fname_len]
        pos += fname_len
        extra = cd_bytes[pos : pos + extra_len]
        pos += extra_len
        pos += comment_len

        # Decode ZIP64 extended information extra field if any field is sentinel
        if extra and (
            uncomp_size == 0xFFFFFFFF
            or comp_size == 0xFFFFFFFF
            or local_offset == 0xFFFFFFFF
        ):
            ep = 0
            while ep + 4 <= len(extra):
                hdr_id, data_len = struct.unpack_from("<HH", extra, ep)
                ep += 4
                data = extra[ep : ep + data_len]
                ep += data_len
                if hdr_id == ZIP64_EXTRA_ID:
                    dp = 0
                    if uncomp_size == 0xFFFFFFFF and dp + 8 <= len(data):
                        uncomp_size = struct.unpack_from("<Q", data, dp)[0]
                        dp += 8
                    if comp_size == 0xFFFFFFFF and dp + 8 <= len(data):
                        comp_size = struct.unpack_from("<Q", data, dp)[0]
                        dp += 8
                    if local_offset == 0xFFFFFFFF and dp + 8 <= len(data):
                        local_offset = struct.unpack_from("<Q", data, dp)[0]
                        dp += 8
                    break

        encoding = "utf-8" if (flags & FLAG_UTF8) else "cp437"
        try:
            filename = raw_name.decode(encoding)
        except UnicodeDecodeError:
            filename = raw_name.decode("utf-8", errors="replace")

        is_dir = filename.endswith("/") or filename.endswith("\\")
        entries.append(
            ZipEntry(
                filename=filename,
                compress_method=method,
                flags=flags,
                crc32=crc32,
                compressed_size=comp_size,
                uncompressed_size=uncomp_size,
                local_header_offset=local_offset,
                external_attr=ext_attr,
                is_dir=is_dir,
                dos_time=dos_time,
                dos_date=dos_date,
            )
        )

    return entries, cd_offset, archive_size


# ---------------------------------------------------------------------------
# Peak Space Analyzer
# ---------------------------------------------------------------------------
def analyze_archive(
    archive_path: Path, dest_dir: Optional[Path] = None
) -> Tuple[SpaceAnalysis, List[ZipEntry], int]:
    """
    Simulate reverse-order tail-truncation extraction to compute exact peak disk usage.
    """
    entries, cd_offset, archive_size = parse_zip_central_directory(archive_path)

    # Sort descending by local header offset (extract from tail -> front)
    entries_desc = sorted(entries, key=lambda e: e.local_header_offset, reverse=True)

    total_uncompressed = 0
    total_compressed_entries = 0
    file_count = 0
    dir_count = 0
    largest_single = 0
    largest_name = ""
    unsupported = set()
    has_encrypted = False

    # Simulate peak total bytes on disk:
    # Step 0: archive is truncated to cd_offset after reading Central Directory.
    archive_rem = cd_offset
    extracted_so_far = 0
    peak_total = archive_size  # Start with full archive before truncation

    for entry in entries_desc:
        if entry.is_encrypted:
            has_encrypted = True
        if entry.is_dir:
            dir_count += 1
        else:
            file_count += 1
            total_uncompressed += entry.uncompressed_size
            total_compressed_entries += entry.compressed_size
            if entry.uncompressed_size > largest_single:
                largest_single = entry.uncompressed_size
                largest_name = entry.filename
            if entry.compress_method not in SUPPORTED_METHODS:
                unsupported.add(str(entry.compress_method))

        # Before this entry is truncated from the archive, BOTH its compressed slot
        # and its newly extracted output exist on disk simultaneously.
        peak_during_file = archive_rem + extracted_so_far + entry.uncompressed_size
        if peak_during_file > peak_total:
            peak_total = peak_during_file

        extracted_so_far += entry.uncompressed_size
        archive_rem = min(archive_rem, entry.local_header_offset)

    # Final peak check after all files are extracted and archive is deleted
    peak_total = max(peak_total, total_uncompressed)

    traditional_peak = archive_size + total_uncompressed
    inplace_extra_needed = max(0, peak_total - archive_size)
    savings = max(0, traditional_peak - peak_total)

    free_space: Optional[int] = None
    fits_inplace: Optional[bool] = None
    check_path = dest_dir if dest_dir is not None else archive_path.parent
    try:
        probe = check_path if check_path.exists() else check_path.parent
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        free_space = shutil.disk_usage(probe).free
        separate_drives = False
        try:
            separate_drives = os.stat(archive_path).st_dev != os.stat(probe).st_dev
        except OSError:
            pass
        if separate_drives:
            # On a different drive, shrinking Drive A does not free space on Drive B
            fits_inplace = free_space >= total_uncompressed
        else:
            fits_inplace = free_space >= inplace_extra_needed
    except OSError:
        separate_drives = False

    analysis = SpaceAnalysis(
        archive_size=archive_size,
        total_uncompressed=total_uncompressed,
        total_compressed_entries=total_compressed_entries,
        file_count=file_count,
        dir_count=dir_count,
        traditional_peak_bytes=traditional_peak,
        inplace_peak_bytes=peak_total,
        inplace_extra_needed=inplace_extra_needed,
        savings_bytes=savings,
        free_space_bytes=free_space,
        fits_inplace=fits_inplace,
        largest_single_file=largest_single,
        largest_single_filename=largest_name,
        unsupported_methods=sorted(unsupported),
        has_encrypted=has_encrypted,
        cd_offset=cd_offset,
        separate_drives=separate_drives,
    )
    return analysis, entries_desc, cd_offset


# ---------------------------------------------------------------------------
# Pipelined Async Writer + CRC-32 Worker (overlaps I/O + CRC with decompress)
# ---------------------------------------------------------------------------
class _AsyncWriterCRC:
    def __init__(self, out_f, verify_crc: bool = True):
        self._out_f = out_f
        self._verify_crc = verify_crc
        self._q: "queue.Queue[Optional[bytes]]" = queue.Queue(maxsize=PIPELINE_QUEUE_DEPTH)
        self._err: Optional[BaseException] = None
        self.crc = 0
        self.written = 0
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        crc = 0
        written = 0
        try:
            while True:
                chunk = self._q.get()
                if chunk is None:
                    break
                self._out_f.write(chunk)
                if self._verify_crc:
                    crc = zlib.crc32(chunk, crc)
                written += len(chunk)
        except BaseException as exc:
            self._err = exc
        finally:
            self.crc = crc
            self.written = written

    def submit(self, chunk: bytes) -> None:
        if self._err is not None:
            raise self._err
        self._q.put(chunk)

    def finish(self) -> Tuple[int, int]:
        self._q.put(None)
        self._thread.join()
        if self._err is not None:
            raise self._err
        return self.crc, self.written


def matches_include_patterns(filename: str, patterns: Optional[List[str]]) -> bool:
    if not patterns:
        return True
    norm = filename.replace("\\", "/")
    return any(fnmatch.fnmatch(norm, p) or norm == p for p in patterns)


# ---------------------------------------------------------------------------
# In-Place Reverse-Order Extractor
# ---------------------------------------------------------------------------
def extract_inplace(
    archive_path: Path,
    dest_dir: Path,
    *,
    delete_archive: bool = True,
    allow_hole_punch: bool = True,
    verify_crc: bool = True,
    fsync_files: bool = False,
    force: bool = False,
    use_journal: bool = True,
    resume: bool = False,
    include_patterns: Optional[List[str]] = None,
    use_pipeline: bool = True,
    dry_run: bool = False,
    log_cb: Optional[Callable[[str], None]] = None,
    progress_cb: Optional[Callable[[ProgressState], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> SpaceAnalysis:
    """
    Extract a ZIP / ZIP64 archive in-place by processing entries from the end
    toward the front and truncating the archive file after each verified entry.
    """
    def log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    archive_path = archive_path.expanduser().resolve()
    dest_dir = dest_dir.expanduser().resolve()

    if not archive_path.is_file():
        raise InPlaceUnzipError(f"Archive not found: {archive_path}")

    journal_path = default_journal_path(archive_path)
    completed_set = set()
    resumed_bytes = 0

    if resume:
        if not journal_path.is_file():
            raise InPlaceUnzipError(f"No recovery journal found at: {journal_path}")
        log(f"Resuming from recovery journal: {journal_path.name} ...")
        jdata = load_journal(journal_path)
        entries_desc = [ZipEntry(**e) for e in jdata["entries"]]
        cd_offset = int(jdata["cd_offset"])
        completed_set = set(int(o) for o in jdata.get("completed_offsets", []))
        resumed_bytes = int(jdata.get("bytes_extracted", 0))
        archive_size_now = archive_path.stat().st_size if archive_path.exists() else 0
        total_uncomp = sum(e.uncompressed_size for e in entries_desc if not e.is_dir)
        total_comp = sum(e.compressed_size for e in entries_desc if not e.is_dir)
        analysis = SpaceAnalysis(
            archive_size=int(jdata.get("archive_initial", archive_size_now)),
            total_uncompressed=total_uncomp,
            total_compressed_entries=total_comp,
            file_count=sum(1 for e in entries_desc if not e.is_dir),
            dir_count=sum(1 for e in entries_desc if e.is_dir),
            traditional_peak_bytes=int(jdata.get("archive_initial", archive_size_now)) + total_uncomp,
            inplace_peak_bytes=max(int(jdata.get("archive_initial", archive_size_now)), total_uncomp),
            inplace_extra_needed=0,
            savings_bytes=0,
            free_space_bytes=None,
            fits_inplace=True,
            largest_single_file=max((e.uncompressed_size for e in entries_desc if not e.is_dir), default=0),
            largest_single_filename="",
            unsupported_methods=[],
            has_encrypted=False,
            cd_offset=cd_offset,
        )
    else:
        log(f"Scanning Central Directory: {archive_path.name} ...")
        analysis, entries_desc, cd_offset = analyze_archive(archive_path, dest_dir)

    if analysis.has_encrypted:
        raise InPlaceUnzipError(
            "Encrypted ZIP entries are not supported yet (extract with 7-Zip instead)."
        )
    if analysis.unsupported_methods:
        raise InPlaceUnzipError(
            f"Unsupported compression method IDs: {', '.join(analysis.unsupported_methods)}. "
            "Supported methods: STORE (0), DEFLATE (8), BZIP2 (12), and LZMA (14)."
        )

    # Validate every destination path up front BEFORE modifying the archive!
    for entry in entries_desc:
        safe_destination_path(dest_dir, entry.filename)

    # Validate contiguous layout safety (no duplicate overlapping local offsets)
    seen_offsets = set()
    for entry in entries_desc:
        if entry.local_header_offset in seen_offsets:
            raise InPlaceUnzipError(
                f"Duplicate local header offset detected at {entry.local_header_offset}; "
                "aborting to avoid data loss."
            )
        seen_offsets.add(entry.local_header_offset)

    log(f"Found {analysis.file_count} files, {analysis.dir_count} folders.")
    log(f"Archive size:          {format_bytes(analysis.archive_size)}")
    log(f"Extracted size:        {format_bytes(analysis.total_uncompressed)}")
    log(f"Traditional peak need: {format_bytes(analysis.traditional_peak_bytes)}")
    log(f"In-place peak need:    {format_bytes(analysis.inplace_peak_bytes)} "
        f"(saves {format_bytes(analysis.savings_bytes)})")
    log(f"Extra free space req:  {format_bytes(analysis.inplace_extra_needed)}")
    if analysis.separate_drives:
        log("NOTE: Archive and destination are on DIFFERENT drives — destination needs full extracted size free.")
    if analysis.free_space_bytes is not None:
        log(f"Available free space:  {format_bytes(analysis.free_space_bytes)}")

    selective = bool(include_patterns)
    if selective:
        selected_count = sum(
            1 for e in entries_desc if not e.is_dir and matches_include_patterns(e.filename, include_patterns)
        )
        log(
            f"Selective mode: {selected_count} matching file(s). "
            "Archive will NOT be truncated or deleted so unselected files stay intact."
        )
        delete_archive = False
        use_journal = False

    if dry_run:
        log("[DRY RUN] No files were extracted and the archive was not modified.")
        return analysis

    if analysis.fits_inplace is False and not force:
        raise InPlaceUnzipError(
            f"Insufficient free space for safe in-place extraction: "
            f"need {format_bytes(analysis.inplace_extra_needed)} extra, "
            f"but only {format_bytes(analysis.free_space_bytes or 0)} is free. "
            "Pass --force to override."
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    total_entries = len(entries_desc)
    bytes_extracted = resumed_bytes
    peak_total_used = analysis.archive_size
    archive_remaining = archive_path.stat().st_size if archive_path.exists() else 0
    t_start = time.monotonic()

    # Persist recovery journal BEFORE truncating the original Central Directory tail
    if use_journal and not resume:
        save_journal(
            journal_path,
            archive_path,
            dest_dir,
            cd_offset,
            analysis.archive_size,
            archive_remaining,
            entries_desc,
            sorted(completed_set),
            bytes_extracted,
        )
        log(f"Saved crash-recovery journal: {journal_path.name}")

    # Open archive read+write binary without truncating
    with open(win_long_path(archive_path), "r+b") as arch_f:
        arch_fd = arch_f.fileno()

        # First truncate away the Central Directory & EOCD (already parsed into RAM + journal)
        if not selective and cd_offset < archive_remaining:
            arch_f.flush()
            arch_f.truncate(cd_offset)
            archive_remaining = cd_offset
            log(f"Shrunk tail past Central Directory -> {format_bytes(archive_remaining)} left.")

        for idx, entry in enumerate(entries_desc, start=1):
            if cancel_event and cancel_event.is_set():
                raise CancelledError("Extraction cancelled by user.")

            if entry.local_header_offset in completed_set:
                continue
            if selective and not entry.is_dir and not matches_include_patterns(entry.filename, include_patterns):
                continue

            target_path = safe_destination_path(dest_dir, entry.filename)

            if entry.is_dir:
                target_path.mkdir(parents=True, exist_ok=True)
                # Still truncate past this directory's local header
                if not selective and entry.local_header_offset < archive_remaining:
                    arch_f.truncate(entry.local_header_offset)
                    archive_remaining = entry.local_header_offset
                completed_set.add(entry.local_header_offset)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)

            # Read local file header to find exact start of compressed payload
            arch_f.seek(entry.local_header_offset)
            lhdr = arch_f.read(30)
            if len(lhdr) != 30 or lhdr[:4] != SIG_LOCAL_FILE_HEADER:
                raise InPlaceUnzipError(
                    f"Corrupt local file header for {entry.filename!r} "
                    f"at offset {entry.local_header_offset}."
                )
            lf_name_len, lf_extra_len = struct.unpack_from("<HH", lhdr, 26)
            data_offset = entry.local_header_offset + 30 + lf_name_len + lf_extra_len
            data_end = data_offset + entry.compressed_size

            if data_end > archive_remaining:
                raise InPlaceUnzipError(
                    f"Entry payload extends beyond archive end for {entry.filename!r}."
                )

            # Stream decompress & compute CRC-32
            arch_f.seek(data_offset)
            remaining_comp = entry.compressed_size
            decompressor = None
            if entry.compress_method != METHOD_STORE:
                decompressor = _DecompressorAdapter(
                    entry.compress_method, arch_f=arch_f, max_header_bytes=remaining_comp
                )
                remaining_comp -= decompressor.consumed_header

            calc_crc = 0
            out_written = 0
            punch_cursor = (
                (data_offset + HOLE_PUNCH_ALIGN - 1) // HOLE_PUNCH_ALIGN
            ) * HOLE_PUNCH_ALIGN
            holes_punched = 0

            last_prog_t = 0.0
            async_pipe = use_pipeline and entry.uncompressed_size >= PIPELINE_THRESHOLD_BYTES
            with open(win_long_path(target_path), "wb", buffering=IO_BUFFER_SIZE) as out_f:
                writer = _AsyncWriterCRC(out_f, verify_crc=verify_crc) if async_pipe else None
                try:
                    while remaining_comp > 0:
                        if cancel_event and cancel_event.is_set():
                            raise CancelledError("Extraction cancelled by user.")

                        to_read = min(CHUNK_SIZE, remaining_comp)
                        chunk_start = arch_f.tell()
                        comp_chunk = arch_f.read(to_read)
                        if not comp_chunk:
                            raise InPlaceUnzipError(
                                f"Unexpected EOF reading {entry.filename!r}."
                            )
                        remaining_comp -= len(comp_chunk)

                        if decompressor is not None:
                            for out_chunk in decompressor.decompress_iter(comp_chunk, OUT_CHUNK_LIMIT):
                                if writer is not None:
                                    writer.submit(out_chunk)
                                else:
                                    out_f.write(out_chunk)
                                    if verify_crc:
                                        calc_crc = zlib.crc32(out_chunk, calc_crc)
                                out_written += len(out_chunk)
                                bytes_extracted += len(out_chunk)
                        else:
                            if writer is not None:
                                writer.submit(comp_chunk)
                            else:
                                out_f.write(comp_chunk)
                                if verify_crc:
                                    calc_crc = zlib.crc32(comp_chunk, calc_crc)
                            out_written += len(comp_chunk)
                            bytes_extracted += len(comp_chunk)

                        # Optional mid-file hole punching (disabled in selective mode)
                        if (
                            not selective
                            and allow_hole_punch
                            and entry.compressed_size >= 64 * 1024 * 1024
                            and (_LINUX_FALLOCATE is not None or os.name == "nt")
                        ):
                            chunk_end = chunk_start + len(comp_chunk)
                            safe_end = (chunk_end // HOLE_PUNCH_ALIGN) * HOLE_PUNCH_ALIGN
                            if safe_end > punch_cursor:
                                arch_f.flush()
                                if punch_hole(arch_fd, punch_cursor, safe_end - punch_cursor, file_obj=arch_f):
                                    holes_punched += safe_end - punch_cursor
                                punch_cursor = safe_end

                        # Update live peak tracking & throttled UI callback
                        current_total = max(0, archive_remaining - holes_punched) + bytes_extracted
                        if current_total > peak_total_used:
                            peak_total_used = current_total

                        if progress_cb:
                            now = time.monotonic()
                            if now - last_prog_t >= PROGRESS_INTERVAL_SEC:
                                last_prog_t = now
                                elapsed_now = max(0.001, now - t_start)
                                session_bytes = max(0, bytes_extracted - resumed_bytes)
                                speed = session_bytes / elapsed_now
                                rem_bytes = max(0, analysis.total_uncompressed - bytes_extracted)
                                eta = (rem_bytes / speed) if speed > 1024 else None
                                progress_cb(
                                    ProgressState(
                                        phase="Extracting",
                                        current_file=entry.filename,
                                        files_done=idx - 1,
                                        files_total=total_entries,
                                        bytes_extracted=bytes_extracted,
                                        bytes_total=analysis.total_uncompressed,
                                        archive_remaining=max(0, archive_remaining - holes_punched),
                                        archive_initial=analysis.archive_size,
                                        peak_total_used=peak_total_used,
                                        elapsed_sec=elapsed_now,
                                        speed_bytes_per_sec=speed,
                                        eta_sec=eta,
                                    )
                                )

                    if decompressor is not None:
                        for tail_out in decompressor.flush_iter(OUT_CHUNK_LIMIT):
                            if writer is not None:
                                writer.submit(tail_out)
                            else:
                                out_f.write(tail_out)
                                if verify_crc:
                                    calc_crc = zlib.crc32(tail_out, calc_crc)
                            out_written += len(tail_out)
                            bytes_extracted += len(tail_out)
                finally:
                    if writer is not None:
                        w_crc, w_written = writer.finish()
                        calc_crc = w_crc
                        out_written = w_written

                if fsync_files:
                    out_f.flush()
                    fsync_fd(out_f.fileno())

            # Verify size & CRC BEFORE truncating the archive entry!
            calc_crc &= 0xFFFFFFFF
            if out_written != entry.uncompressed_size:
                raise InPlaceUnzipError(
                    f"Size mismatch for {entry.filename!r}: "
                    f"expected {entry.uncompressed_size}, got {out_written}. "
                    "Archive was NOT truncated for this entry."
                )
            if verify_crc and calc_crc != entry.crc32:
                raise InPlaceUnzipError(
                    f"CRC-32 mismatch for {entry.filename!r}: "
                    f"expected {entry.crc32:08x}, got {calc_crc:08x}. "
                    "Archive was NOT truncated for this entry."
                )

            restore_metadata(target_path, entry)

            # Truncate archive to immediately reclaim this entry's disk space!
            if not selective and entry.local_header_offset < archive_remaining:
                arch_f.flush()
                arch_f.truncate(entry.local_header_offset)
                if fsync_files:
                    fsync_fd(arch_fd)
                archive_remaining = entry.local_header_offset

            completed_set.add(entry.local_header_offset)
            if use_journal:
                save_journal(
                    journal_path,
                    archive_path,
                    dest_dir,
                    cd_offset,
                    analysis.archive_size,
                    archive_remaining,
                    entries_desc,
                    sorted(completed_set),
                    bytes_extracted,
                )

            if entry.uncompressed_size >= 16 * 1024 * 1024:
                advise_drop_cache(arch_fd, entry.local_header_offset, entry.compressed_size)

            if progress_cb:
                elapsed_now = max(0.001, time.monotonic() - t_start)
                session_bytes = max(0, bytes_extracted - resumed_bytes)
                speed = session_bytes / elapsed_now
                rem_bytes = max(0, analysis.total_uncompressed - bytes_extracted)
                eta = (rem_bytes / speed) if speed > 1024 else None
                progress_cb(
                    ProgressState(
                        phase="Extracting",
                        current_file=entry.filename,
                        files_done=idx,
                        files_total=total_entries,
                        bytes_extracted=bytes_extracted,
                        bytes_total=analysis.total_uncompressed,
                        archive_remaining=archive_remaining,
                        archive_initial=analysis.archive_size,
                        peak_total_used=peak_total_used,
                        elapsed_sec=elapsed_now,
                        speed_bytes_per_sec=speed,
                        eta_sec=eta,
                    )
                )

            log(
                f"[{idx}/{total_entries}] {entry.filename} "
                f"({format_bytes(out_written)}) -> archive now {format_bytes(archive_remaining)}"
            )

    # Delete the empty/finished archive file and recovery journal
    if delete_archive:
        retry_win_io(lambda: os.remove(win_long_path(archive_path)) if archive_path.exists() else None)
        log(f"Deleted archive file: {archive_path.name}")
    if use_journal and journal_path.exists():
        retry_win_io(lambda: os.remove(win_long_path(journal_path)) if journal_path.exists() else None)
        log(f"Removed recovery journal: {journal_path.name}")
    else:
        log(f"Kept remaining archive file ({format_bytes(archive_remaining)}): {archive_path.name}")

    elapsed = time.monotonic() - t_start
    log(
        f"Done in {elapsed:.2f}s! Extracted {format_bytes(bytes_extracted)}. "
        f"Estimated peak disk usage: {format_bytes(peak_total_used)}."
    )
    if progress_cb:
        progress_cb(
            ProgressState(
                phase="Complete",
                current_file="",
                files_done=total_entries,
                files_total=total_entries,
                bytes_extracted=bytes_extracted,
                bytes_total=analysis.total_uncompressed,
                archive_remaining=0 if delete_archive else archive_remaining,
                archive_initial=analysis.archive_size,
                peak_total_used=peak_total_used,
                elapsed_sec=elapsed,
            )
        )
    return analysis


# ---------------------------------------------------------------------------
# Desktop GUI (7-Zip style lightweight tkinter interface)
# ---------------------------------------------------------------------------
def launch_gui() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError:
        print(
            "tkinter is not available in this Python environment. "
            "Use CLI mode instead: python3 inplace_unzip.py --help",
            file=sys.stderr,
        )
        return 1

    dnd_enabled = False
    try:
        from tkinterdnd2 import DND_FILES, TkinterDnD  # optional drag-and-drop support
        root = TkinterDnD.Tk()
        dnd_enabled = True
    except ImportError:
        DND_FILES = None
        root = tk.Tk()

    root.title("InPlaceUnzip v2.1 — Self-Shrinking Archive Extractor")
    root.geometry("880x700")
    root.minsize(720, 560)
    root.configure(bg="#181c24")

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("TFrame", background="#181c24")
    style.configure("Card.TFrame", background="#222834", relief="flat")
    style.configure("TLabel", background="#181c24", foreground="#e6ebf5", font=("Segoe UI", 10))
    style.configure("Card.TLabel", background="#222834", foreground="#e6ebf5", font=("Segoe UI", 10))
    style.configure("Muted.TLabel", background="#222834", foreground="#9aa6bd", font=("Segoe UI", 9))
    style.configure("Title.TLabel", background="#181c24", foreground="#ffffff", font=("Segoe UI", 15, "bold"))
    style.configure("Metric.TLabel", background="#222834", foreground="#4fd1c5", font=("Segoe UI", 12, "bold"))
    style.configure("Horizontal.TProgressbar", thickness=18, troughcolor="#2c3342", background="#38bdf8")

    archive_var = tk.StringVar()
    dest_var = tk.StringVar()
    delete_var = tk.BooleanVar(value=True)
    hole_punch_var = tk.BooleanVar(value=True)

    metric_archive = tk.StringVar(value="—")
    metric_extracted = tk.StringVar(value="—")
    metric_trad = tk.StringVar(value="—")
    metric_inplace = tk.StringVar(value="—")
    status_var = tk.StringVar(value="Select a .zip archive to analyze disk space requirements.")

    cancel_event = threading.Event()
    worker_thread: Optional[threading.Thread] = None

    def append_log(msg: str) -> None:
        def _do():
            log_box.configure(state="normal")
            log_box.insert(tk.END, msg + "\n")
            log_box.see(tk.END)
            log_box.configure(state="disabled")
        root.after(0, _do)

    def browse_archive() -> None:
        path = filedialog.askopenfilename(
            title="Select ZIP Archive",
            filetypes=[("ZIP archives", "*.zip *.zip64"), ("All files", "*.*")],
        )
        if path:
            archive_var.set(path)
            if not dest_var.get():
                p = Path(path)
                dest_var.set(str(p.parent / p.stem))
            do_analyze()

    def browse_dest() -> None:
        path = filedialog.askdirectory(title="Select Extraction Destination")
        if path:
            dest_var.set(path)

    def _refresh_resume_state() -> None:
        apath = archive_var.get().strip()
        if apath and default_journal_path(Path(apath)).is_file():
            btn_resume.configure(state="normal")
        else:
            btn_resume.configure(state="disabled")

    def _populate_file_tree(entries: List[ZipEntry]) -> None:
        for row in file_tree.get_children():
            file_tree.delete(row)
        for e in sorted(entries, key=lambda x: x.filename.lower()):
            if e.is_dir:
                continue
            ratio = (
                f"{(1.0 - e.compressed_size / e.uncompressed_size) * 100:.0f}%"
                if e.uncompressed_size > 0
                else "0%"
            )
            method_name = {
                METHOD_STORE: "STORE",
                METHOD_DEFLATE: "DEFLATE",
                METHOD_BZIP2: "BZIP2",
                METHOD_LZMA: "LZMA",
            }.get(e.compress_method, f"M{e.compress_method}")
            file_tree.insert(
                "",
                tk.END,
                iid=e.filename,
                values=(e.filename, format_bytes(e.uncompressed_size), format_bytes(e.compressed_size), method_name, ratio),
            )

    def do_analyze() -> None:
        apath = archive_var.get().strip()
        if not apath:
            messagebox.showwarning("No Archive", "Please select a .zip archive first.")
            return
        try:
            dpath = Path(dest_var.get().strip()) if dest_var.get().strip() else None
            analysis, entries, _ = analyze_archive(Path(apath), dpath)
            _populate_file_tree(entries)
            _refresh_resume_state()
            metric_archive.set(format_bytes(analysis.archive_size))
            metric_extracted.set(format_bytes(analysis.total_uncompressed))
            metric_trad.set(format_bytes(analysis.traditional_peak_bytes))
            metric_inplace.set(format_bytes(analysis.inplace_peak_bytes))
            extra_txt = format_bytes(analysis.inplace_extra_needed)
            save_txt = format_bytes(analysis.savings_bytes)
            free_txt = format_bytes(analysis.free_space_bytes) if analysis.free_space_bytes is not None else "unknown"
            status_var.set(
                f"Saves {save_txt} peak space! Extra free space needed: {extra_txt} (Free: {free_txt})"
            )
            append_log(
                f"Analyzed {Path(apath).name}: {analysis.file_count} files, "
                f"archive={format_bytes(analysis.archive_size)}, "
                f"extracted={format_bytes(analysis.total_uncompressed)}, "
                f"in-place peak={format_bytes(analysis.inplace_peak_bytes)}."
            )
        except Exception as exc:
            messagebox.showerror("Analysis Error", str(exc))

    def on_progress(st: ProgressState) -> None:
        def _do():
            pct = (st.bytes_extracted / st.bytes_total * 100.0) if st.bytes_total else 100.0
            pbar["value"] = min(100.0, pct)
            spd = f"{format_bytes(int(st.speed_bytes_per_sec))}/s" if st.speed_bytes_per_sec > 0 else "--"
            status_var.set(
                f"{st.phase}: {pct:.1f}%  |  {spd}  |  ETA {format_eta(st.eta_sec)}  |  "
                f"{st.files_done}/{st.files_total} files  |  Zip left: {format_bytes(st.archive_remaining)}"
            )
            metric_archive.set(format_bytes(st.archive_remaining))
        root.after(0, _do)

    def start_extract(resume_mode: bool = False, selected_only: bool = False) -> None:
        nonlocal worker_thread
        if worker_thread and worker_thread.is_alive():
            return
        apath = archive_var.get().strip()
        dpath = dest_var.get().strip()
        if not apath or not dpath:
            messagebox.showwarning("Missing Path", "Select both an archive and destination folder.")
            return

        include_list: Optional[List[str]] = None
        if selected_only:
            picked = list(file_tree.selection())
            if not picked:
                messagebox.showwarning("No Selection", "Select one or more files in the list first.")
                return
            include_list = picked
        elif not resume_mode:
            ok = messagebox.askyesno(
                "Confirm In-Place Extraction",
                "WARNING: In-place extraction progressively SHRINKS and permanently deletes "
                "the original ZIP archive as each file is verified and extracted.\n\n"
                "Make sure you do not need a backup copy of the archive.\n\nProceed?",
            )
            if not ok:
                return

        cancel_event.clear()
        btn_extract.configure(state="disabled")
        btn_cancel.configure(state="normal")
        pbar["value"] = 0

        def _run():
            try:
                extract_inplace(
                    Path(apath),
                    Path(dpath),
                    delete_archive=delete_var.get() and not selected_only,
                    allow_hole_punch=hole_punch_var.get(),
                    resume=resume_mode,
                    include_patterns=include_list,
                    log_cb=append_log,
                    progress_cb=on_progress,
                    cancel_event=cancel_event,
                )
                root.after(0, lambda: messagebox.showinfo("Complete", "Extraction finished and archive cleaned up."))
            except CancelledError:
                append_log("Operation cancelled.")
            except Exception as exc:
                append_log(f"ERROR: {exc}")
                root.after(0, lambda e=exc: messagebox.showerror("Extraction Error", str(e)))
            finally:
                root.after(0, lambda: (btn_extract.configure(state="normal"), btn_cancel.configure(state="disabled")))

        worker_thread = threading.Thread(target=_run, daemon=True)
        worker_thread.start()

    # Layout
    header = ttk.Frame(root, padding=(18, 14, 18, 6))
    header.pack(fill="x")
    ttk.Label(header, text="InPlaceUnzip", style="Title.TLabel").pack(side="left")
    ttk.Label(
        header,
        text="  Reverse-order ZIP / ZIP64 extractor that shrinks the archive as it extracts",
        foreground="#9aa6bd",
    ).pack(side="left", padx=(8, 0), pady=(4, 0))

    form = ttk.Frame(root, style="Card.TFrame", padding=14)
    form.pack(fill="x", padx=18, pady=6)

    ttk.Label(form, text="Archive (.zip):", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
    tk.Entry(form, textvariable=archive_var, bg="#141820", fg="#e6ebf5", insertbackground="#fff", relief="flat").grid(
        row=0, column=1, sticky="ew", padx=8, pady=4, ipady=4
    )
    tk.Button(form, text="Browse...", command=browse_archive, bg="#334155", fg="#fff", relief="flat", padx=10).grid(
        row=0, column=2, pady=4
    )

    ttk.Label(form, text="Extract To:", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
    tk.Entry(form, textvariable=dest_var, bg="#141820", fg="#e6ebf5", insertbackground="#fff", relief="flat").grid(
        row=1, column=1, sticky="ew", padx=8, pady=4, ipady=4
    )
    tk.Button(form, text="Browse...", command=browse_dest, bg="#334155", fg="#fff", relief="flat", padx=10).grid(
        row=1, column=2, pady=4
    )

    opts = ttk.Frame(form, style="Card.TFrame")
    opts.grid(row=2, column=1, columnspan=2, sticky="w", pady=(6, 0))
    tk.Checkbutton(
        opts, text="Delete archive when finished", variable=delete_var,
        bg="#222834", fg="#e6ebf5", selectcolor="#141820", activebackground="#222834"
    ).pack(side="left", padx=(0, 14))
    tk.Checkbutton(
        opts, text="Enable Linux mid-file hole punching (for giant single files)", variable=hole_punch_var,
        bg="#222834", fg="#e6ebf5", selectcolor="#141820", activebackground="#222834"
    ).pack(side="left")
    form.columnconfigure(1, weight=1)

    metrics = ttk.Frame(root, style="Card.TFrame", padding=12)
    metrics.pack(fill="x", padx=18, pady=6)
    for col, (label, var) in enumerate([
        ("Archive Size / Remaining", metric_archive),
        ("Extracted Size", metric_extracted),
        ("Traditional Need", metric_trad),
        ("In-Place Peak Need", metric_inplace),
    ]):
        cell = ttk.Frame(metrics, style="Card.TFrame")
        cell.grid(row=0, column=col, sticky="ew", padx=6)
        ttk.Label(cell, text=label, style="Muted.TLabel").pack(anchor="w")
        ttk.Label(cell, textvariable=var, style="Metric.TLabel").pack(anchor="w")
        metrics.columnconfigure(col, weight=1)

    actions = ttk.Frame(root, padding=(18, 6))
    actions.pack(fill="x")
    tk.Button(actions, text="Analyze Space", command=do_analyze, bg="#334155", fg="#fff", relief="flat", padx=14, pady=6).pack(side="left")
    btn_extract = tk.Button(
        actions, text="Extract All In-Place", command=lambda: start_extract(False, False),
        bg="#0ea5e9", fg="#fff", font=("Segoe UI", 10, "bold"), relief="flat", padx=16, pady=6
    )
    btn_extract.pack(side="left", padx=(8, 4))
    btn_selected = tk.Button(
        actions, text="Extract Selected", command=lambda: start_extract(False, True),
        bg="#475569", fg="#fff", relief="flat", padx=12, pady=6
    )
    btn_selected.pack(side="left", padx=4)
    btn_resume = tk.Button(
        actions, text="Resume Interrupted", command=lambda: start_extract(True, False),
        state="disabled", bg="#16a34a", fg="#fff", relief="flat", padx=12, pady=6
    )
    btn_resume.pack(side="left", padx=4)
    btn_cancel = tk.Button(
        actions, text="Cancel", command=cancel_event.set, state="disabled",
        bg="#dc2626", fg="#fff", relief="flat", padx=12, pady=6
    )
    btn_cancel.pack(side="left", padx=4)

    prog_frame = ttk.Frame(root, padding=(18, 4))
    prog_frame.pack(fill="x")
    pbar = ttk.Progressbar(prog_frame, mode="determinate", maximum=100)
    pbar.pack(fill="x", pady=(0, 4))
    ttk.Label(prog_frame, textvariable=status_var, foreground="#cbd5e1").pack(anchor="w")

    tree_frame = ttk.Frame(root, padding=(18, 4, 18, 4))
    tree_frame.pack(fill="both", expand=True)
    cols = ("file", "size", "packed", "method", "saved")
    file_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=7, selectmode="extended")
    file_tree.heading("file", text="File Path")
    file_tree.heading("size", text="Size")
    file_tree.heading("packed", text="Packed")
    file_tree.heading("method", text="Method")
    file_tree.heading("saved", text="Ratio")
    file_tree.column("file", width=440, anchor="w")
    file_tree.column("size", width=95, anchor="e")
    file_tree.column("packed", width=95, anchor="e")
    file_tree.column("method", width=75, anchor="center")
    file_tree.column("saved", width=60, anchor="e")
    tree_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=file_tree.yview)
    file_tree.configure(yscrollcommand=tree_scroll.set)
    file_tree.pack(side="left", fill="both", expand=True)
    tree_scroll.pack(side="right", fill="y")

    if dnd_enabled and DND_FILES is not None:
        def _on_drop(event):
            raw = event.data.strip().strip("{}")
            if raw:
                archive_var.set(raw)
                p = Path(raw)
                if not dest_var.get():
                    dest_var.set(str(p.parent / p.stem))
                do_analyze()
        root.drop_target_register(DND_FILES)
        root.dnd_bind("<<Drop>>", _on_drop)

    log_frame = ttk.Frame(root, padding=(18, 4, 18, 12))
    log_frame.pack(fill="both", expand=True)
    log_box = tk.Text(
        log_frame, bg="#0f1218", fg="#b8c4d9", font=("Consolas", 9),
        relief="flat", state="disabled", wrap="word"
    )
    log_box.pack(fill="both", expand=True)

    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inplace_unzip",
        description=(
            "7-Zip-style in-place ZIP / ZIP64 extractor that extracts from the end "
            "of the archive, truncates as it goes, and deletes the archive when done."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="Inspect archive and calculate peak space usage.")
    p_analyze.add_argument("archive", type=Path, help="Path to the .zip / .zip64 file.")
    p_analyze.add_argument("-o", "--output", type=Path, default=None, help="Destination directory for free-space check.")
    p_analyze.add_argument("--json", action="store_true", help="Output analysis as JSON.")

    p_extract = sub.add_parser("extract", help="Extract archive in-place (shrinks and deletes archive).")
    p_extract.add_argument("archive", type=Path, help="Path to the .zip / .zip64 file.")
    p_extract.add_argument("-o", "--output", type=Path, required=True, help="Destination directory.")
    p_extract.add_argument("-y", "--yes", action="store_true", help="Skip destructive confirmation prompt.")
    p_extract.add_argument("--dry-run", action="store_true", help="Simulate extraction without modifying files.")
    p_extract.add_argument("--no-delete", action="store_true", help="Do not delete the empty archive after extraction.")
    p_extract.add_argument("--no-crc", action="store_true", help="Skip CRC-32 verification (faster, less safe).")
    p_extract.add_argument("--no-hole-punch", action="store_true", help="Disable Linux mid-file hole punching.")
    p_extract.add_argument("--fsync", action="store_true", help="fsync every extracted file and truncation (safer, slower).")
    p_extract.add_argument("--force", action="store_true", help="Proceed even if free space check fails.")
    p_extract.add_argument("--resume", action="store_true", help="Resume an interrupted extraction using its .inplace_journal.json.")
    p_extract.add_argument("--no-journal", action="store_true", help="Disable the crash-recovery sidecar journal.")
    p_extract.add_argument("--include", action="append", default=None, help="Extract only matching glob/path (repeatable; keeps archive intact).")
    p_extract.add_argument("--no-pipeline", action="store_true", help="Disable async writer+CRC thread pipeline.")

    sub.add_parser("gui", help="Launch the desktop GUI.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "gui":
        return launch_gui()

    if args.command == "analyze":
        analysis, _, _ = analyze_archive(args.archive, args.output)
        if args.json:
            print(json.dumps(dataclasses.asdict(analysis), indent=2))
        else:
            print(f"Archive:               {args.archive}")
            print(f"Files / Folders:       {analysis.file_count} / {analysis.dir_count}")
            print(f"Archive size:          {format_bytes(analysis.archive_size)}")
            print(f"Extracted size:        {format_bytes(analysis.total_uncompressed)}")
            print(f"Traditional peak need: {format_bytes(analysis.traditional_peak_bytes)}")
            print(f"In-place peak need:    {format_bytes(analysis.inplace_peak_bytes)}")
            print(f"Disk space saved:      {format_bytes(analysis.savings_bytes)}")
            print(f"Extra free space req:  {format_bytes(analysis.inplace_extra_needed)}")
            if analysis.free_space_bytes is not None:
                status = "YES" if analysis.fits_inplace else "NO (insufficient free space)"
                print(f"Free space available:  {format_bytes(analysis.free_space_bytes)} -> Fits? {status}")
            if analysis.largest_single_file:
                print(
                    f"Largest single file:   {analysis.largest_single_filename} "
                    f"({format_bytes(analysis.largest_single_file)})"
                )
        return 0

    if args.command == "extract":
        if not args.dry_run and not args.yes:
            print(
                f"WARNING: This will extract '{args.archive}' IN-PLACE and permanently "
                "shrink/delete the original archive as files are extracted."
            )
            reply = input("Type 'yes' to continue: ").strip().lower()
            if reply != "yes":
                print("Aborted.")
                return 1

        try:
            extract_inplace(
                args.archive,
                args.output,
                delete_archive=not args.no_delete,
                allow_hole_punch=not args.no_hole_punch,
                verify_crc=not args.no_crc,
                fsync_files=args.fsync,
                force=args.force,
                use_journal=not args.no_journal,
                resume=args.resume,
                include_patterns=args.include,
                use_pipeline=not args.no_pipeline,
                dry_run=args.dry_run,
                log_cb=print,
            )
            return 0
        except InPlaceUnzipError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())