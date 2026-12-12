#!/usr/bin/env python3
def leaf(n):
    return n + 1

def fail():
    raise ValueError("expected")

def native():
    total = 0
    for i in range(5):
        try:
            fail()
        except ValueError:
            total += leaf(i)
        try:
            [].index(i)
        except ValueError:
            total += leaf(i)
    return total

assert native() == 30
print("RESULT 30")
