#!/usr/bin/env python3
def inside():
    return 1

def outside():
    return 2

def outer():
    global __name__
    inside()
    __name__ = "renamed"

outer()
__name__ = "__main__"
assert outside() == 2
print("RESULT 2")
