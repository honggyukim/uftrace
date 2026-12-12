#!/usr/bin/env python3
import __main__
import pickle

assert __main__.__dict__ is globals()
assert __spec__ is None and __package__ is None
assert not {"uftrace_python", "run_script", "pathname", "threading"} & globals().keys()

def work():
    return 42

assert pickle.loads(pickle.dumps(work)) is work
assert work() == 42
sys = None
threading = None
print("RESULT 42")
