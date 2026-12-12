#!/usr/bin/env python3

code = compile("def work(): return 42\n", "/tmp/bad\udcff.py", "exec")
exec(code)
assert work() == 42
print("RESULT 42")
