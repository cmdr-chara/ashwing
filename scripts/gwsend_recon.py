#!/usr/bin/env python3
"""Empirical recon for the Linux outbound-gateway enqueue seam (gateway.onSend).

Passive observation only: heartbeats flow on their own, no account actions.

Phase 1 (strace):  find the gateway TCP fd by TLS-record traffic at heartbeat
                   cadence (~41 s apart).
Phase 2 (gdb):     freeze the client at a heartbeat send() on that fd.
Phase 3 (memscan): while frozen, scan writable memory for the outbound record
                   queue: 72-byte records {tag@0 small, cap@+8 in 0x40/0x80..,
                   ptr@+0x10 heap, len@+0x18 small} clustered at stride 9 qwords.
                   Prints backing-store candidates; the live record is still in
                   the queue at write time if the drain pops after the write.

Usage: sudo python3 scripts/gwsend_recon.py <pid> [--scan-only]
Run with a logged-in client. Requires gdb, strace, numpy, root.
"""
import re, subprocess, sys, time

import numpy as np

def find_gateway_fd(pid, seconds=95):
    out = f'/tmp/gwsend-strace-{pid}.txt'
    subprocess.run(['strace','-f','-tt','-yy','-e','trace=sendto,sendmsg','-p',str(pid),
                    '-o',out,'-q'], timeout=seconds, capture_output=True)
    tls = {}
    for line in open(out, errors='replace'):
        m = re.match(r'(\d+) (\d\d):(\d\d):(\d\d)\.\d+ sendto\((\d+)<TCP:.*?443\]>', line)
        if not m: continue
        tid, hh, mm, ss, fd = m.groups()
        t = int(hh)*3600 + int(mm)*60 + int(ss)
        tls.setdefault(int(fd), []).append(t)
    best = None
    for fd, ts in tls.items():
        if len(ts) < 2: continue
        gaps = [b-a for a,b in zip(ts,ts[1:])]
        if any(35 <= g <= 50 for g in gaps):
            best = fd
    return best, tls

def freeze_at_heartbeat(pid, fd, wait=70):
    """gdb: break send() when fd matches, leave the process stopped."""
    cmd = ['gdb','-p',str(pid),'-batch','-ex','set pagination off',
           '-ex',f'break send if $rdi=={fd}','-ex','continue',
           '-ex','shell touch /tmp/gwsend-frozen','-ex','shell sleep 120',
           '-ex','detach','-ex','quit']
    subprocess.Popen(['gdb','-p',str(pid),'-batch','-ex','set pagination off',
           '-ex',f'break send if $rdi=={fd}','-ex','continue',
           '-ex','shell touch /tmp/gwsend-frozen','-ex','shell sleep 120',
           '-ex','detach','-ex','quit'],
           stdout=open('/tmp/gwsend-gdb.txt','w'), stderr=subprocess.STDOUT)
    for _ in range(wait):
        time.sleep(1)
        try:
            open('/tmp/gwsend-frozen'); return True
        except FileNotFoundError: pass
    return False

def scan_records(pid):
    regions = []
    for line in open(f'/proc/{pid}/maps'):
        parts = line.split()
        if len(parts) < 6 or 'rw' not in parts[1]: continue
        s,e = (int(x,16) for x in parts[0].split('-'))
        regions.append((s,e))
    mem = open(f'/proc/{pid}/mem','rb',buffering=0)
    found = []
    for start,end in regions:
        size = end-start
        if size > 600*1048576 or size < 4096: continue
        try:
            mem.seek(start); buf = mem.read(size)
        except (OSError,OverflowError): continue
        if len(buf) < 72*4: continue
        arr = np.frombuffer(buf[:(len(buf)//8)*8], dtype=np.uint64)
        tag = (arr >= 1) & (arr <= 6)
        cap = (arr==0x40)|(arr==0x80)|(arr==0x100)|(arr==0x200)
        ln  = (arr >= 0x10) & (arr <= 0x400)
        n = len(arr) - 4
        match = tag[:n] & cap[1:n+1] & ln[3:n+3]
        idx = np.nonzero(match)[0]
        if len(idx) == 0: continue
        s_idx = set(idx.tolist())
        clustered = [i for i in idx if (i+9) in s_idx or (i+18) in s_idx or (i-9) in s_idx]
        for i in clustered[:6]:
            rec = arr[i:i+9].tolist()
            found.append((start + i*8, rec))
    return found

def main():
    pid = int(sys.argv[1])
    if '--scan-only' in sys.argv:
        for addr, rec in scan_records(pid)[:12]:
            print(f'{addr:#x} tag={rec[0]} cap={rec[1]:#x} ptr={rec[2]:#x} len={rec[3]:#x}')
        return
    print('[1] strace: identifying gateway fd (95s)...')
    fd, tls = find_gateway_fd(pid)
    if fd is None:
        print('no TLS fd with heartbeat cadence; fds seen:', {k:len(v) for k,v in tls.items()})
        return
    print(f'[2] gateway fd = {fd}; arming gdb heartbeat freeze...')
    import os
    try: os.unlink('/tmp/gwsend-frozen')
    except FileNotFoundError: pass
    if not freeze_at_heartbeat(pid, fd):
        print('heartbeat did not fire in time'); return
    print('[3] frozen at heartbeat send; scanning memory...')
    hits = scan_records(pid)
    print(f'record-cluster candidates: {len(hits)}')
    for addr, rec in hits[:12]:
        print(f'{addr:#x} tag={rec[0]} cap={rec[1]:#x} ptr={rec[2]:#x} len={rec[3]:#x}')
    print()
    print('next steps (client still frozen ~2min):')
    print('  - validate a candidate: read ptr memory, expect {"op":...} JSON')
    print('  - find vec header: scan memory for qword == backing store address')
    print('  - gdb watchpoint on vec len field -> next change is the PUSH')
    print('    backtrace at that moment = the enqueue push function')

main()
