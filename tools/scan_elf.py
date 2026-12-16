#!/usr/bin/env python3
"""Scan extracted Android firmware for the Triada backdoor described in this repository.

Usage: python3 scan_elf.py DIRECTORY [DIRECTORY ...]

Looks in every ELF file for an embedded JAR and for strings used by this family.
Only reads files. A clean result does not prove that firmware is safe.
"""
import os
import sys

MARKERS = [
    b"load_jm_model", b"DEXNewClassLoaderExt", b"___andver_log_println", b"jm_model_config",
    b"com@system@framework@media", b"/ext_oat", b".cofigs", b"os.config.ppgl.status",
    b"com.android.systemupdate.services", b"extplog.AppLog", b"extklog.AppLog",
    b"wo87sf", b"lzgefon", b"he2o9t", b"0gubvi", b"s6jvxl",
]
ZIP_LOCAL = b"PK\x03\x04"


def embedded_zip_entries(data):
    found = []
    i = data.find(ZIP_LOCAL)
    while i != -1:
        version = int.from_bytes(data[i + 4:i + 6], "little")
        method = int.from_bytes(data[i + 8:i + 10], "little")
        length = int.from_bytes(data[i + 26:i + 28], "little")
        name = data[i + 30:i + 30 + length]
        if version <= 63 and method in (0, 8) and 0 < length < 256 and all(32 <= c < 127 for c in name):
            found.append((hex(i), name.decode()))
        i = data.find(ZIP_LOCAL, i + 1)
    return found


def main(roots):
    scanned = suspicious = 0
    for root in roots:
        for folder, _, files in os.walk(root):
            for filename in files:
                path = os.path.join(folder, filename)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                try:
                    with open(path, "rb") as handle:
                        if handle.read(4) != b"\x7fELF":
                            continue
                        handle.seek(0)
                        data = handle.read()
                except OSError as error:
                    print("COULD NOT READ", ascii(path), error.strerror)
                    continue
                scanned += 1
                markers = [m.decode() for m in MARKERS if m in data]
                entries = embedded_zip_entries(data)
                if markers or entries:
                    suspicious += 1
                    print("SUSPICIOUS", ascii(path))
                    print("   strings:", ", ".join(markers) or "none")
                    print("   embedded files:", entries[:6] or "none")
    print("ELF files scanned: %d, suspicious: %d" % (scanned, suspicious))
    return 1 if suspicious else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
