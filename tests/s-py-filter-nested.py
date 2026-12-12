#!/usr/bin/env python3
def leaf():
    return 1

def excluded():
    return leaf()

def included():
    return excluded() + leaf()

assert included() == 2
print("RESULT 2")
