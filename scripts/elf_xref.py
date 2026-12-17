#!/usr/bin/env python3
"""ELF cross-reference scanner: find code/data references to target VAs.
Pure stdlib. Usage: python elf_xref.py <binary> --string "<substr>" | --target 0xVA
"""
import re, struct, sys

def parse_elf(data):
    assert data[:4] == b'\x7fELF'
    is64 = data[4] == 2
    assert is64
    e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
    e_phentsize = struct.unpack_from('<H', data, 0x36)[0]
    e_phnum = struct.unpack_from('<H', data, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        base = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', data, base)[0]
        if p_type != 1: continue  # PT_LOAD
        p_flags = struct.unpack_from('<I', data, base + 4)[0]
        p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from('<QQQQQ', data, base + 8)
        segs.append({'off': p_offset, 'va': p_vaddr, 'size': p_filesz, 'exec': bool(p_flags & 1), 'write': bool(p_flags & 2)})
    return segs

def off_to_va(segs, off):
    for s in segs:
        if s['off'] <= off < s['off'] + s['size']:
            return s['va'] + (off - s['off'])
    return None

def va_to_off(segs, va):
    for s in segs:
        if s['va'] <= va < s['va'] + s['size']:
            return s['off'] + (va - s['va'])
    return None

def main():
    path = sys.argv[1]
    data = open(path, 'rb').read()
    segs = parse_elf(data)
    if '--string' in sys.argv:
        needle = sys.argv[sys.argv.index('--string')+1].encode()
        idx = 0; hits = []
        while True:
            i = data.find(needle, idx)
            if i < 0: break
            hits.append((i, off_to_va(segs, i)))
            idx = i + 1
        for off, va in hits:
            print(f'string at file off {off:#x} va {va:#x}')
        return
    target = int(sys.argv[sys.argv.index('--target')+1], 16)
    needle = struct.pack('<Q', target)
    idx = 0; count = 0
    while True:
        i = data.find(needle, idx)
        if i < 0: break
        va = off_to_va(segs, i)
        seg = next((s for s in segs if s['off'] <= i < s['off']+s['size']), None)
        kind = 'exec' if seg and seg['exec'] else 'data'
        print(f'xref at file off {i:#x} va {va:#x} [{kind}]')
        idx = i + 1; count += 1
        if count > 60: print('...truncated'); break

main()
