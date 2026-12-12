#!/usr/bin/env python3
"""Targeted Python tracing regressions, independent of the frozen pilot score."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

CASES = {
    "surrogate_module": (
        b'def work():\n    return 42\n__name__ = "\\ud800"\nprint("RESULT", work())\n',
        r"\ud800.work", None,
    ),
    "surrogate_filename": (
        b'func = compile("def work(): return 42\\n", "/tmp/bad\\udcff.py", "exec")\n'
        b'exec(func)\nprint("RESULT", work())\n',
        "work", r"/tmp/bad\udcff.py",
    ),
    "encoding_cookie": (
        '# coding: latin-1\ndef work():\n    return len("caf\xe9") + 38\nprint("RESULT", work())\n'.encode("latin-1"),
        "work", None,
    ),
    "wrapper_globals": (
        b'def work(): return 42\n'
        b'assert __spec__ is None and __package__ is None\n'
        b'sys = None\nthreading = None\nprint("RESULT", work())\n',
        "work", None,
    ),
}


def run(command, cwd, env):
    p = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                       text=True, timeout=30, errors="replace")
    if p.returncode:
        raise AssertionError(f"{command} returned {p.returncode}: {p.stderr}")
    if "unpaired cygprof" in p.stdout + p.stderr:
        raise AssertionError(f"{command}: unpaired cygprof exit")
    return p.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uftrace", required=True, type=Path)
    args = parser.parse_args()
    uftrace = str(args.uftrace.resolve(strict=True))
    env = {k: v for k, v in os.environ.items() if not k.startswith("UFTRACE_")}
    env.update(LC_ALL="C", PYTHONHASHSEED="0", PYTHONNOUSERSITE="1")
    with tempfile.TemporaryDirectory(prefix="uftrace-python-regression-") as tmp:
        for name, (source, symbol, filename) in CASES.items():
            cwd = Path(tmp) / name
            cwd.mkdir()
            script = cwd / "workload.py"
            script.write_bytes(f"#!{sys.executable}\n".encode() + source)
            script.chmod(0o755)
            assert run([sys.executable, str(script)], cwd, env).strip() == "RESULT 42"
            assert run([uftrace, "record", "--no-pager", "-d", "trace", str(script)], cwd, env).strip() == "RESULT 42"
            report = run([uftrace, "report", "--no-pager", "-d", "trace"], cwd, env)
            assert any(line.split()[-2:] == ["1", symbol] for line in report.splitlines()), report
            if filename:
                replay = run([uftrace, "replay", "--srcline", "--no-pager", "-d", "trace"], cwd, env)
                assert filename in replay, replay
            print(f"PASS {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
