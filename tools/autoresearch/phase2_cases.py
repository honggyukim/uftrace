#!/usr/bin/env python3
"""Targeted Python tracing regressions; independent of the fixed pilot."""
import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


def run(command, cwd, timeout=30):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace",
                          start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise AssertionError(f"timed out: {command}")
        if proc.returncode:
            raise AssertionError(f"exit {proc.returncode}: {output}")
        return output


def script(cwd, source):
    path = cwd / "workload.py"
    path.write_text(f"#!{sys.executable}\n" + source)
    path.chmod(0o755)
    return str(path)


def duplicate_symbols(uftrace, cwd):
    workload = script(cwd, """def work(): return 1
first = work

def work(): return 2
assert first() + work() == 3
""")
    run([uftrace, "record", "--no-pager", "-d", "trace", workload], cwd)
    replay = run([uftrace, "replay", "--no-pager", "--srcline",
                  "-d", "trace"], cwd)
    locations = [line.rsplit(":", 1)[-1].split()[0]
                 for line in replay.splitlines() if "work();" in line]
    assert locations == ["2", "5"], f"wrong source locations: {locations}"
    symbols = (cwd / "trace/python.fake.sym").read_text().splitlines()
    addresses = {line.split()[0] for line in symbols if line.endswith(" T work")}
    assert len(addresses) == 2, f"wrong symbol addresses: {addresses}"
    print("PASS duplicate_symbols")


CASES = {"duplicate_symbols": duplicate_symbols}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uftrace", required=True, type=Path)
    parser.add_argument("--case", choices=CASES)
    args = parser.parse_args()
    uftrace = str(args.uftrace.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="uftrace-phase2-") as tmp:
        for name, test in CASES.items():
            if args.case and name != args.case:
                continue
            cwd = Path(tmp) / name
            cwd.mkdir()
            test(uftrace, cwd)


if __name__ == "__main__":
    main()
