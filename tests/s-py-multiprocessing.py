#!/usr/bin/env python3
import multiprocessing
import os
import sys

def leaf(n):
    return n + 1

def child():
    assert sum(leaf(i) for i in range(5)) == 15

def worker():
    process = multiprocessing.get_context("spawn").Process(target=child)
    process.start()
    process.join(5)
    if process.is_alive():
        process.terminate()
        process.join()
        raise RuntimeError("child timeout")
    assert process.exitcode == 0

if __name__ == "__main__":
    method = sys.argv[1]
    ctx = multiprocessing.get_context(method)
    target = worker if method == "spawn" else child
    if method == "spawn":
        os.environ.pop("PYTHONPATH", None)
        os.chdir("/")
    children = [ctx.Process(target=target) for _ in range(2)]
    for process in children:
        process.start()
    for process in children:
        process.join(10)
        if process.is_alive():
            process.terminate()
            process.join()
            raise RuntimeError("worker timeout")
        assert process.exitcode == 0
    print("RESULT 30")
