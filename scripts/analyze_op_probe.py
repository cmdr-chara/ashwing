"""Analyze op-probe.log hits: group by kind, decode candidate text, and vote
for the object offsets that consistently carry natural-language text.
Usage: python scripts/analyze_op_probe.py [path-to-op-probe.log]"""
import re
import sys

def parse(path):
    hits = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"ophit(\d+) tick=(\d+) op=(0x[0-9a-f]+) kind=(\d+) len=(\d+) dump=([0-9a-f]*) cands=(.*)", line.strip())
        if not m:
            continue
        cands = []
        for cm in re.finditer(r"\[(0x[0-9a-f]+)\+(\d+)\]=([0-9a-f]*)", m.group(7)):
            cands.append((int(cm.group(1), 16), int(cm.group(2)), bytes.fromhex(cm.group(3))))
        hits.append({
            "n": int(m.group(1)), "tick": int(m.group(2)), "op": int(m.group(3), 16),
            "kind": int(m.group(4)), "len": int(m.group(5)),
            "dump": bytes.fromhex(m.group(6)), "cands": cands,
        })
    return hits

def printable(bs):
    try:
        s = bs.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not s or sum(1 for c in s if c.isprintable() or c in "\n\t") < len(s) * 0.9:
        return None
    return s.rstrip("\x00")

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\Administrator\AppData\Roaming\phoenix-patcher\op-probe.log"
    hits = parse(path)
    print(f"{len(hits)} hits")
    by_kind = {}
    for h in hits:
        by_kind.setdefault(h["kind"], []).append(h)
    for kind in sorted(by_kind):
        group = by_kind[kind]
        print(f"\n== kind {kind} ({len(group)} hits) ==")
        # votes: offset -> (count, sample texts)
        votes = {}
        for h in group:
            for off, ln, raw in h["cands"]:
                s = printable(raw)
                if s is None:
                    continue
                votes.setdefault(off, []).append(s)
        for off in sorted(votes):
            samples = votes[off]
            distinct = len(set(samples))
            print(f"  off {off:#x}: {len(samples)}/{len(group)} hits, {distinct} distinct")
            for s in list(dict.fromkeys(samples))[:3]:
                print(f"    {s[:90]!r}")
    # correlate with op-logger plugin events fetched over IPC
    try:
        import socket, time as _time
        s2 = socket.create_connection(("127.0.0.1", 43910), timeout=3)
        s2.sendall(b'{"cmd":"logs"}\n')
        _time.sleep(0.8)
        raw = s2.recv(400000).decode(errors="replace")
        events = {}
        for m in re.finditer(r"(messages:send|commands:invoke) op=(0x[0-9a-f]+) kind=(\d+) kindByte=(\d+) cands=(\[[^\]]*\])", raw):
            events[int(m.group(2), 16)] = m
        if events:
            print("\n== correlation with op-logger events ==")
            for h in hits:
                ev = events.get(h["op"])
                if ev:
                    print(f"  ophit{h['n']} kind={h['kind']} MATCHES plugin event kind={ev.group(3)} cands={ev.group(5)[:160]}")
            unmatched = [op for op in events if op not in {h['op'] for h in hits}]
            if unmatched:
                print(f"  {len(unmatched)} plugin events without probe hit")
    except OSError:
        pass
    # cross-kind: offsets only present in send/command families
    print("\n== offset presence matrix (offset -> kinds) ==")
    matrix = {}
    for kind, group in by_kind.items():
        for h in group:
            for off, ln, raw in h["cands"]:
                matrix.setdefault(off, set()).add(kind)
    for off in sorted(matrix):
        print(f"  {off:#x}: kinds {sorted(matrix[off])}")

if __name__ == "__main__":
    main()
