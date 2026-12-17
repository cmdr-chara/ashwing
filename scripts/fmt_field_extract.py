import struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PATH = r'C:\Users\Administrator\discord-phoenix-win\DiscordDevelopment.exe'
data = open(PATH, 'rb').read()
pe_off = struct.unpack_from('<I', data, 0x3c)[0]
num_sec = struct.unpack_from('<H', data, pe_off+6)[0]
opt_size = struct.unpack_from('<H', data, pe_off+20)[0]
image_base = struct.unpack_from('<Q', data, pe_off+24+16)[0]
sections = []
soff = pe_off + 24 + opt_size
for i in range(num_sec):
    s = data[soff+i*40: soff+(i+1)*40]
    vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', s, 8)
    sections.append((vaddr, vsize, raddr, rsize))

def rva_to_off(rva):
    for vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return raddr + (rva - vaddr)
    return None

def read_len(rva, ln):
    off = rva_to_off(rva)
    if off is None: return None
    try: return data[off:off+ln].decode('utf-8')
    except: return None

def extract_events(func_rva, selfreg='rsi', size=0x8000, count=2000):
    off = rva_to_off(func_rva)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    va = image_base + func_rva
    insns = list(md.disasm(data[off:off+size], va, count=count))
    events = []
    for insn in insns:
        if insn.mnemonic == 'lea' and '[rip +' in insn.op_str:
            m = re.search(r'\[rip \+ (0x[0-9a-f]+)\]', insn.op_str)
            if m:
                target = insn.address + insn.size + int(m.group(1), 16)
                trva = target - image_base
                events.append(('lea_rip', trva, insn.address))
        elif re.search(r'\[' + selfreg + r' \+ 0x[0-9a-f]+\]', insn.op_str) and insn.mnemonic == 'lea':
            mm = re.search(r'\[' + selfreg + r' \+ (0x[0-9a-f]+)\]', insn.op_str)
            events.append(('ref', int(mm.group(1), 16), insn.address))
    return events, insns

def strs_for(events, insns):
    # resolve lea_rip targets to (string,len) using mov imm after each lea in insn order
    out = []
    idx = 0
    for typ, val, addr in events:
        if typ != 'lea_rip':
            continue
    return out

# simpler: redo linear scan tracking len immediates
def extract(func_rva):
    off = rva_to_off(func_rva)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    va = image_base + func_rva
    insns = list(md.disasm(data[off:off+0x8000], va, count=2000))
    seq = []
    i = 0
    while i < len(insns):
        insn = insns[i]
        full = insn.mnemonic + ' ' + insn.op_str
        if insn.mnemonic == 'lea' and '[rip +' in insn.op_str:
            m = re.search(r'\[rip \+ (0x[0-9a-f]+)\]', insn.op_str)
            target = insn.address + insn.size + int(m.group(1), 16)
            trva = target - image_base
            ln = None
            for j in range(i+1, min(i+6, len(insns))):
                f = insns[j]
                if f.mnemonic == 'mov' and re.search(r', (0x[0-9a-f]+|\d+)$', f.op_str):
                    v = int(re.search(r', (0x[0-9a-f]+|\d+)$', f.op_str).group(1), 0)
                    if 2 <= v <= 40:
                        ln = v; break
            if ln:
                s = read_len(trva, ln)
                if s and re.match(r'^[a-zA-Z_][a-zA-Z0-9_.<>]*$', s):
                    seq.append(('name', s))
                    i += 1
                    continue
        mm = re.match(r'lea \w+, \[rsi \+ (0x[0-9a-f]+)\]$', full)
        if mm:
            seq.append(('ref', int(mm.group(1), 16)))
        i += 1
    # pairing rule: ref precedes its field's name
    table = {}
    for k in range(len(seq)-1):
        if seq[k][0] == 'ref' and seq[k+1][0] == 'name':
            nm = seq[k+1][1]
            if nm not in table and nm != 'StyleRefinement':
                table[nm] = seq[k][1]
    return table

table = extract(0xa979050)
VERIFIED = {
 'opacity': 0x100, 'border_widths': 0x110, 'corner_radii': 0x130, 'background': 0x150,
 'padding': 0x198, 'gap': 0x1b8, 'size': 0x1e8, 'min_size': 0x1f8, 'max_size': 0x208,
 'margin': 0x218, 'border_color': 0x250, 'visibility': 0x272, 'display': 0x277, 'mouse_cursor': 0x27d,
}
print(f'{"field":28s} {"extracted":>10s} {"verified":>10s}')
mismatch = 0
for nm, vv in VERIFIED.items():
    ev = table.get(nm)
    flag = 'OK' if ev == vv else 'MISMATCH'
    if ev != vv: mismatch += 1
    print(f'{nm:28s} {hex(ev) if ev is not None else "—":>10s} {hex(vv):>10s} {flag}')
print()
for nm in sorted(table, key=lambda n: table[n]):
    if nm not in VERIFIED:
        print(f'{nm:28s} {hex(table[nm])}')
print('mismatches:', mismatch)
