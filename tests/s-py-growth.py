#!/usr/bin/env python3

import multiprocessing
import sys


def worker(n):
    for i in range(2500):
        name = "ar_dynamic_%d_%d_" % (n, i) + "x" * 180
        exec("def " + name + "(): return 1\n" + name + "()")


if __name__ == "__main__":
    ctx = multiprocessing.get_context(sys.argv[1])
    children = [ctx.Process(target=worker, args=(n,)) for n in range(3)]
    for child in children:
        child.start()
    for child in children:
        child.join(15)
        if child.is_alive():
            child.terminate()
            child.join()
            raise RuntimeError("child timeout")
        assert child.exitcode == 0
    print("RESULT 7500")
