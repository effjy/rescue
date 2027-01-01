#!/usr/bin/env python3
"""Deterministically verify hardening properties of final Rescue ELF executables."""
from __future__ import annotations
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

class Failure(RuntimeError): pass

def tool(name: str) -> str:
    p=shutil.which(name)
    if not p: raise Failure(f"required tool is unavailable: {name}")
    return p

def run(argv: list[str]) -> str:
    cp=subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if cp.returncode != 0:
        raise Failure(f"command failed ({' '.join(argv)}): {cp.stderr.strip()}")
    return cp.stdout

def verify(path: Path, require_fortify: bool, require_cf: bool) -> list[str]:
    if not path.is_file(): raise Failure(f"missing binary: {path}")
    readelf=tool('readelf'); objdump=tool('objdump')
    header=run([readelf,'-h',str(path)])
    ph=run([readelf,'-lW',str(path)])
    dyn=run([readelf,'-dW',str(path)])
    syms=run([readelf,'-sW',str(path)])
    if not re.search(r'^\s*Type:\s+DYN\s+\(Position-Independent Executable file\)', header, re.M):
        raise Failure(f"{path}: ELF type is not PIE/DYN")
    if not re.search(r'FLAGS_1\).*\bPIE\b', dyn):
        raise Failure(f"{path}: dynamic FLAGS_1 does not advertise PIE")
    stack_lines=[x for x in ph.splitlines() if 'GNU_STACK' in x]
    if len(stack_lines)!=1: raise Failure(f"{path}: expected one GNU_STACK program header")
    # readelf wide output ends in a compact flag field such as RW or RWE before alignment.
    if re.search(r'\bR?W?E\b', stack_lines[0]) and 'E' in stack_lines[0].split()[-2]:
        raise Failure(f"{path}: GNU_STACK is executable: {stack_lines[0].strip()}")
    if 'GNU_RELRO' not in ph: raise Failure(f"{path}: GNU_RELRO is absent")
    if not ('BIND_NOW' in dyn or re.search(r'FLAGS\).*\bNOW\b', dyn)):
        raise Failure(f"{path}: immediate binding/BIND_NOW is absent")
    for line in ph.splitlines():
        if line.lstrip().startswith('LOAD'):
            fields=line.split()
            # On readelf -lW, flags are near the end; reject any LOAD line with both W and E flags.
            tail=' '.join(fields[-3:])
            if re.search(r'\b(?:R?WE|W E|E W)\b', tail):
                raise Failure(f"{path}: writable+executable PT_LOAD segment: {line.strip()}")
    if '__stack_chk_fail' not in syms:
        raise Failure(f"{path}: stack-canary linkage (__stack_chk_fail) is absent")
    fortify=sorted(set(re.findall(r'\b(__[A-Za-z0-9_]+_chk)@', syms)))
    if require_fortify and not fortify:
        raise Failure(f"{path}: expected observable FORTIFY *_chk linkage but none was found")
    if require_cf:
        disasm=run([objdump,'-d',str(path)])
        if not re.search(r'\bendbr(?:64|32)\b', disasm):
            raise Failure(f"{path}: compiler accepted control-flow protection but no ENDBR instruction is observable")
    return fortify

def main() -> int:
    ap=argparse.ArgumentParser()
    ap.add_argument('--require-fortify-on', action='append', default=[], metavar='BASENAME')
    ap.add_argument('--require-cf-protection', action='store_true')
    ap.add_argument('binaries', nargs='+')
    args=ap.parse_args()
    required=set(args.require_fortify_on)
    for raw in args.binaries:
        p=Path(raw)
        fortify=verify(p, p.name in required, args.require_cf_protection)
        fortify_text=', '.join(fortify) if fortify else 'none observable (no artificial marker required)'
        print(f"ELF hardening PASS: {p}: PIE; NX stack; GNU RELRO+BIND_NOW; no W+X LOAD; stack canary; FORTIFY={fortify_text}; cf={'required/PASS' if args.require_cf_protection else 'not required by compiler capability'}")
    unknown=required-{Path(x).name for x in args.binaries}
    if unknown: raise Failure(f"--require-fortify-on names not supplied as binaries: {sorted(unknown)}")
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except Failure as exc:
        print(f"ELF hardening FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
