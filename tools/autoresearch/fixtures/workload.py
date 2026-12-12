#!/usr/bin/env python3
"""Deterministic application oracle; no third-party packages."""
import asyncio
import concurrent.futures
import multiprocessing
import os
import sys
import threading

def ar_leaf(x):
    return x + 1

def ar_parent():
    return sum(ar_leaf(x) for x in range(10))

def ar_recursive(n):
    return 1 if n == 0 else ar_recursive(n-1) + 1

def ar_raise():
    raise ValueError("expected")

def ar_exception():
    total = 0
    for i in range(5):
        try:
            ar_raise()
        except ValueError:
            total += ar_leaf(i)
    return total

def ar_worker(n):
    return sum(ar_leaf(i) for i in range(n))

async def ar_coro(n):
    total = 0
    for i in range(n):
        await asyncio.sleep(0)
        total += ar_leaf(i)
    return total

async def ar_async():
    return sum(await asyncio.gather(*(ar_coro(5) for _ in range(4))))

def ar_child():
    assert ar_worker(5) == 15

def ar_multiprocess(method):
    ctx = multiprocessing.get_context(method)
    children = [ctx.Process(target=ar_child) for _ in range(2)]
    for p in children:
        p.start()
    for p in children:
        p.join(8)
        if p.is_alive():
            p.terminate()
            p.join()
            raise RuntimeError("child timeout")
        assert p.exitcode == 0, p.exitcode
    return 30

def ar_thread():
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return sum(pool.map(ar_worker, [5]*4))

def ar_native():
    total = 0
    for i in range(10):
        total += len(str(i))
        try:
            int("not-a-number")
        except ValueError:
            total += ar_leaf(i)
    return total

def ar_stress():
    return sum(ar_leaf(i) for i in range(20000))

def ar_filter_target(barrier):
    barrier.wait()
    return ar_leaf(1)

def ar_filter_other(barrier):
    barrier.wait()
    return ar_leaf(2)

def ar_filter():
    barrier = threading.Barrier(2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(ar_filter_target, barrier)
        b = pool.submit(ar_filter_other, barrier)
        return a.result() + b.result()

def main():
    case = sys.argv[1]
    actions = {
        "basic": ar_parent, "recursion": lambda: ar_recursive(9),
        "exception": ar_exception, "threads": ar_thread,
        "async": lambda: asyncio.run(ar_async()),
        "fork": lambda: ar_multiprocess("fork"),
        "spawn": lambda: ar_multiprocess("spawn"),
        "native": ar_native, "stress": ar_stress, "filter": ar_filter,
    }
    print("AR_RESULT=" + str(actions[case]()), flush=True)

if __name__ == "__main__":
    main()
