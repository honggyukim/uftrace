#!/usr/bin/env python3

import os
import sys

for i in range(600):
    name = "func_%04d" % i
    exec("def " + name + "(): return 1\n" + name + "()")

os.symlink("/dev/full", os.path.join(os.environ["UFTRACE_DIR"],
                                   "python.fake." + sys.argv[1]))
print("RESULT OK", flush=True)
