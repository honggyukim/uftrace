#!/usr/bin/env python3
def hot(n):
    return n + 1

assert sum(hot(i) for i in range(20000)) == 200010000
print("RESULT 200010000")
