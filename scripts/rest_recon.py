#!/usr/bin/env python3
"""Dynamic recon for the Linux REST/HTTP outbound seam (messages.onSend path).

Passive observation only: the owner interacts with a logged-in client; this
script never performs account actions itself.

Phase 1 (strace):  classify TCP:443 fds — the gateway fires TLS records at
                   ~41 s heartbeat cadence; REST traffic is bursty and goes
                   over the remaining 443 sockets.
Phase 2 (gdb):     break `send`/`sendmsg` on each non-gateway 443 fd and dump
                   the backtrace of every hit. The frames map the client's
                   REST write path — the same technique that mapped the
                   heartbeat write path for gwsend recon. Payloads are TLS
                   ciphertext here; the value is the call chain, which we
                   later xref to find the plaintext enqueue point.

Usage: sudo python3 scripts/rest_recon.py <pid> [--observe 120]
Run with a logged-in client while the owner uses it normally.
Requires gdb, strace, root (ptrace_scope=1).
"""
import argparse, re, subprocess, sys, time


def strace_fds(pid, seconds):
    out = f'/tmp/rest-strace-{pid}.txt'
    subprocess.run(
        ['strace', '-f', '-tt', '-yy', '-e', 'trace=sendto,sendmsg', '-p',
         str(pid), '-o', out, '-q'],
        timeout=seconds + 10, capture_output=True)
    tls = {}
    for line in open(out, errors='replace'):
        m = re.match(
            r'(\d+) (\d\d):(\d\d):(\d\d)\.\d+ (?:sendto|sendmsg)\((\d+)'
            r'<TCP:.*?443\]>', line)
        if not m:
            continue
        tid, hh, mm, ss, fd = m.groups()
        t = int(hh) * 3600 + int(mm) * 60 + int(ss)
        tls.setdefault(int(fd), []).append(t)
    return tls


def classify(tls):
    gateway, rest = None, []
    for fd, ts in tls.items():
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        if len(ts) >= 2 and any(35 <= g <= 50 for g in gaps):
            gateway = fd
        else:
            rest.append(fd)
    return gateway, rest


def capture_backtraces(pid, fds, seconds):
    log = f'/tmp/rest-bt-{pid}.txt'
    script = ['set pagination off', 'set confirm off', 'set logging overwrite on',
              f'set logging file {log}', 'set logging enabled on']
    for fd in fds:
        script += [f'break send if $rdi=={fd}',
                   'commands', 'silent', 'printf "=== hit ===\\n"', 'bt',
                   'continue', 'end']
    script += ['continue']
    path = f'/tmp/rest-gdb-{pid}.txt'
    open(path, 'w').write('\n'.join(script) + '\n')
    proc = subprocess.Popen(['gdb', '-p', str(pid), '-batch', '-x', path],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    time.sleep(seconds)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pid', type=int)
    ap.add_argument('--strace', type=int, default=95)
    ap.add_argument('--observe', type=int, default=120)
    args = ap.parse_args()

    print(f'[recon] stracing pid {args.pid} for {args.strace}s …')
    tls = strace_fds(args.pid, args.strace)
    gateway, rest = classify(tls)
    print(f'[recon] gateway fd={gateway} rest fds={rest}')
    if not rest:
        print('[recon] no non-gateway 443 traffic seen; widen --strace or '
              'generate activity first')
        return 1
    print(f'[recon] capturing backtraces for {args.observe}s — interact with '
          'the client now (send a message etc.)')
    log = capture_backtraces(args.pid, rest, args.observe)
    hits = open(log, errors='replace').read().count('=== hit ===')
    print(f'[recon] {hits} send hits captured in {log}')
    print('[recon] next: map frame VAs (slide = map_lo - fileoff) to code, '
          'pick the lowest common ancestor before TLS write, xref for the '
          'plaintext enqueue point')
    return 0


if __name__ == '__main__':
    sys.exit(main())
