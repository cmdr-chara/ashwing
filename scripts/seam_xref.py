#!/usr/bin/env python3
"""Cross-reference scanner for PE binaries.

Finds code and data references to a target (string VA or arbitrary VA) in a
PE image, to locate registry tables ({name, handler} pairs), vtables and
code xrefs without a full disassembler.

Usage:
  python scripts/seam_xref.py <binary> --find "conjure_chat::SendMessage"
  python scripts/seam_xref.py <binary> --target-rva 0x13533030
  python scripts/seam_xref.py <binary> --table-around 0xOFF   # dump qwords
"""

import re
import struct
import sys

PRINTABLE = rb"[\x20-\x7e]{4,}"


def parse_pe(data: bytes):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    is64 = magic == 0x20B
    image_base = struct.unpack_from("<Q" if is64 else "<I",
                                    data, pe_off + (48 if is64 else 52))[0]
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    sections = []
    for i in range(num_sections):
        base = sec_off + i * 40
        name = data[base:base + 8].rstrip(b"\x00").decode("latin1")
        vsize, vaddr, raw_size, raw_off = struct.unpack_from("<IIII", data, base + 8)
        sections.append((name, vaddr, vsize, raw_off, raw_size))
    return image_base, sections


def off_of_rva(sections, rva):
    for name, vaddr, vsize, raw_off, raw_size in sections:
        if vaddr <= rva < vaddr + max(vsize, raw_size):
            return raw_off + (rva - vaddr)
    return None


def rva_of_off(sections, off):
    for name, vaddr, vsize, raw_off, raw_size in sections:
        if raw_off <= off < raw_off + raw_size:
            return vaddr + (off - raw_off)
    return None


def find_string(data, needle: bytes):
    hits = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    return hits


def read_cstring(data, off, limit=200):
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        return None
    try:
        s = data[off:end].decode("ascii")
    except Exception:
        return None
    return s if s and all(0x20 <= c < 0x7F for c in s.encode()) else None


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    path = args[0]
    data = open(path, "rb").read()
    image_base, sections = parse_pe(data)
    print(f"image_base=0x{image_base:x}")
    for s in sections:
        print(f"  {s[0]:8} rva 0x{s[1]:08x} raw 0x{s[3]:08x} size 0x{s[4]:x}")

    target_rva = None
    i = 1
    table_around = None
    needle = None
    while i < len(args):
        if args[i] == "--find":
            needle = args[i + 1].encode()
            i += 2
        elif args[i] == "--target-rva":
            target_rva = int(args[i + 1], 16)
            i += 2
        elif args[i] == "--table-around":
            table_around = int(args[i + 1], 16)
            i += 2
        else:
            i += 1

    if needle is not None:
        for off in find_string(data, needle):
            rva = rva_of_off(sections, off)
            print(f"string @{off:#x} -> rva {rva:#x}" if rva else f"string @{off:#x} (no rva)")
            target_rva = rva

    if table_around is not None:
        center = off_of_rva(sections, table_around)
        print(f"qwords around rva 0x{table_around:x} (file off {center:#x}):")
        for d in range(-8, 9):
            off = center + d * 8
            q = struct.unpack_from("<Q", data, off)[0]
            rva = q - image_base
            mark = ""
            s_off = off_of_rva(sections, rva)
            if s_off is not None:
                st = read_cstring(data, s_off)
                in_text = any(n == ".text" and v <= rva < v + vs for n, v, vs, _, _ in sections)
                if st:
                    mark = f'  -> "{st[:80]}"'
                elif in_text:
                    mark = "  -> .text code ptr?"
            arrow = " <==" if d == 0 else ""
            print(f"  {rva_of_off(sections, off):#010x}: 0x{q:016x}{mark}{arrow}")

    if target_rva is not None:
        va = image_base + target_rva
        needle8 = struct.pack("<Q", va)
        # data xrefs: absolute pointers to the target
        print(f"\nabsolute qword refs to VA 0x{va:x}:")
        start = 0
        while True:
            i = data.find(needle8, start)
            if i < 0:
                break
            rva = rva_of_off(sections, i)
            sec = next((n for n, v, vs, ro, rs in sections
                        if ro <= i < ro + rs), "?")
            print(f"  data ref file {i:#x} rva {rva:#x} in {sec}")
            # check neighbors for fn-ptr table shape
            for d in (-2, -1, 1, 2):
                off = i + d * 8
                if 0 <= off <= len(data) - 8:
                    q = struct.unpack_from("<Q", data, off)[0]
                    nrva = q - image_base
                    soff = off_of_rva(sections, nrva)
                    if soff is not None:
                        st = read_cstring(data, soff)
                        in_text = any(n == ".text" and v <= nrva < v + vs
                                      for n, v, vs, _, _ in sections)
                        if st:
                            print(f"      q{d:+d}: ptr->\"{st[:70]}\"")
                        elif in_text:
                            print(f"      q{d:+d}: ptr->.text 0x{nrva:x}")
            start = i + 1

        # code xrefs: rip-relative disp32 whose target is our VA.
        # For a disp32 at file offset rel, the instruction end is rel+4; a
        # rip-relative reference targets rva(rel)+4 + disp32. Vectorized:
        # positions p ≡ shift (mod 4); arr[i]+4*i == target_rva-tva-shift-4.
        print("\nrip-relative code refs (candidates; verify with disasm):")
        text = next((s for s in sections if s[0] == ".text"), None)
        if text:
            import numpy as np

            _, tva, _, troff, trsize = text
            hits = 0
            tbuf = data[troff:troff + trsize]
            for shift in range(4):
                usable = (len(tbuf) - shift) // 4 * 4
                arr = np.frombuffer(tbuf, dtype="<i4", count=usable // 4,
                                    offset=shift).astype(np.int64)
                idx = np.arange(len(arr), dtype=np.int64)
                want = target_rva - tva - shift - 4
                m = np.nonzero((arr + 4 * idx) == want)[0]
                for i in m[:60]:
                    p = troff + shift + 4 * int(i)
                    ctx = data[max(p - 6, troff):p].hex()
                    print(f"  code ref file {p:#x} rva {p - troff + tva:#x} "
                          f"ctx ..{ctx}")
                    hits += 1
                if hits > 60:
                    print("  ...truncated")
                    break
            if hits == 0:
                print("  none found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
