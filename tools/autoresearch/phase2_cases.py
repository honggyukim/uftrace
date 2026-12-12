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


def fork_growth(uftrace, cwd):
    workload = script(cwd, """import os

def worker(n):
    for i in range(6000):
        name = "worker_%d_%d_" % (n, i) + "x" * 180
        exec("def " + name + "(): return 1\\n" + name + "()")

children = []
for n in range(3):
    pid = os.fork()
    if pid == 0:
        worker(n)
        os._exit(0)
    children.append(pid)
for pid in children:
    assert os.waitpid(pid, 0)[1] == 0
print("RESULT OK")
""")
    output = run([uftrace, "record", "--no-pager", "-d", "trace", workload],
                 cwd)
    assert "RESULT OK" in output, output
    symtab = (cwd / "trace/python.fake.sym").read_bytes()
    dbginfo = (cwd / "trace/python.fake.dbg").read_bytes()
    assert b"\0" not in symtab and b"\0" not in dbginfo
    symbols = {}
    for line in symtab.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].startswith(b"worker_"):
            symbols[fields[2]] = int(fields[0], 16)
    expected = {f"worker_{n}_{i}_".encode() + b"x" * 180
                for n in range(3) for i in range(6000)}
    assert symbols.keys() == expected, f"missing symbols: {len(expected - symbols.keys())}"
    assert len(set(symbols.values())) == 18000
    debug = {}
    for line in dbginfo.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == b"F:" and fields[2].startswith(b"worker_"):
            debug[fields[2]] = int(fields[1], 16)
    assert debug == symbols, "wrong debug addresses"
    run([uftrace, "report", "--no-pager", "-d", "trace"], cwd)
    print("PASS fork_growth (18000 symbols, 18000 debug addresses)")


def write_failure(uftrace, cwd):
    # /dev/full fails writes without exhausting the host filesystem.
    for suffix, kind in (("sym", "symbol"), ("dbg", "debug")):
        case = cwd / suffix
        case.mkdir()
        workload = script(case, f"""import os
for i in range(600):
    name = "func_%04d" % i
    exec("def " + name + "(): return 1\\n" + name + "()")
os.symlink("/dev/full", os.path.join(os.environ["UFTRACE_DIR"],
                                    "python.fake.{suffix}"))
print("RESULT OK", flush=True)
""")
        output = run([uftrace, "record", "--no-pager", "-d", "trace", workload],
                     case)
        assert "RESULT OK" in output, output
        assert (f"failed to write Python {kind} file" in output or
                f"failed to close Python {kind} file" in output), (
                    f"missing {kind} write warning")
    print("PASS write_failure (symbol and debug warnings)")


def python_command(uftrace, cwd):
    # Direct scripts need neither a shebang nor the executable bit.
    direct = cwd / "direct.py"
    direct.write_text("""import sys

def ar_direct(): return 42

assert __spec__ is None
assert sys.argv[1:] == ["arg"]
print("RESULT", ar_direct())
""")
    package = cwd / "ar_pkg"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "helper.py").write_text("def ar_helper(): return 42\n")
    (package / "__main__.py").write_text("""import sys
from .helper import ar_helper
assert __spec__.name == "ar_pkg.__main__"
assert __package__ == "ar_pkg"
assert sys.argv[1:] == ["arg"]
print("RESULT", ar_helper())
""")
    for name, args, suffix in (
        ("direct", [sys.executable, str(direct), "arg"], "ar_direct"),
        ("module", [sys.executable, "-m", "ar_pkg", "arg"], "ar_helper"),
    ):
        plain = run(args, cwd)
        output = run([uftrace, "record", "--no-pager", "-d", name] + args,
                     cwd)
        assert plain.strip() == output.strip() == "RESULT 42", output
        report = run([uftrace, "report", "--no-pager", "-d", name], cwd)
        assert any(line.split()[-2] == "1" and
                   line.split()[-1].endswith(suffix)
                   for line in report.splitlines() if len(line.split()) > 2), report
    print("PASS python_command (script and package module)")


CASES = {
    "duplicate_symbols": duplicate_symbols,
    "fork_growth": fork_growth,
    "write_failure": write_failure,
    "python_command": python_command,
}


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
