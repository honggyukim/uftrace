#!/usr/bin/env python3
import threading

def leaf(n):
    return n + 1

results = []

def worker():
    results.append(sum(leaf(i) for i in range(5)))

threads = [threading.Thread(target=worker) for _ in range(4)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
assert results == [15] * 4
print("RESULT", sum(results))
