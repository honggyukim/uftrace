#!/usr/bin/env python3
def recursive(n):
    return 1 if n == 1 else recursive(n - 1) + 1

assert recursive(96) == 96
print("RESULT 96")
