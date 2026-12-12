#!/usr/bin/env python3
def work():
    return 1

first = work

def work():
    return 2

assert first() + work() == 3
print("RESULT 3")
