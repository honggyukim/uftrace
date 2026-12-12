#!/usr/bin/env python3
import concurrent.futures
import threading

def leaf(n):
    return n + 1

def included(barrier):
    barrier.wait()
    return leaf(1)

def excluded(barrier):
    barrier.wait()
    return leaf(2)

barrier = threading.Barrier(2)
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    a = pool.submit(included, barrier)
    b = pool.submit(excluded, barrier)
    assert a.result() + b.result() == 5
print("RESULT 5")
