#!/usr/bin/env python3

import multiprocessing
import os
import signal
import sys


def child_work():
    return 42


def worker(crash):
    for _ in range(5):
        child_work()
    if crash:
        os.kill(os.getpid(), signal.SIGKILL)
    os._exit(0)


def parent_work():
    return 42


if __name__ == "__main__":
    ctx = multiprocessing.get_context(sys.argv[1])
    children = [ctx.Process(target=worker, args=(crash,))
                for crash in (False, True)]
    for child in children:
        child.start()
    for child, expected in zip(children, (0, -signal.SIGKILL)):
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join()
            raise RuntimeError("child timeout")
        assert child.exitcode == expected
    assert parent_work() == 42
    print("RESULT 42", flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
