#!/usr/bin/env python3
import os

class Index:
    def __index__(self):
        return 0

for status in ("invalid", 2**100):
    try:
        os._exit(status)
    except (TypeError, OverflowError):
        pass
    else:
        raise AssertionError("invalid exit status accepted")

def before_exit():
    print("RESULT 42", flush=True)

before_exit()
uftrace_python = None
os._exit(Index())
