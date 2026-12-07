import os
import sys
import threading

sys.argv = sys.argv[1:len(sys.argv)]

filename = sys.argv[0]
if os.path.exists(filename) or filename[0] == '/':
    os.environ["UFTRACE_PYMAIN"] = filename
    if filename[0] == '/':
        pathname = filename
    else:
        pathname = os.getcwd() + '/' + filename
else:
    for dir in os.environ["PATH"].split(":"):
        pathname = dir + '/' + filename
        try:
            f = open(pathname)
            sys.argv[0] = pathname
            os.environ["UFTRACE_PYMAIN"] = pathname
            f.close()
            break
        except OSError:
            continue

# UFTRACE_PYMAIN must be set before importing uftrace_python
import uftrace_python

# Symbol and debug files are finally written at uftrace_trace_python_finish()
# when program exits, but os._exit() terminates the program immediately so there
# is no chance to write symbol and debug files at the destructor.
# The os._exit() is hooked here to prevent this problem.
def os_exit(n):
    uftrace_python.exit(n)
os._exit = os_exit

new_globals = globals()
new_globals["__file__"] = pathname
# This is a script execution, not a module execution of the uftrace wrapper.
# multiprocessing.spawn uses __spec__ to reconstruct the main module.
new_globals["__spec__"] = None
new_globals["__package__"] = None
new_globals["__cached__"] = None
sys.path.insert(0, os.path.dirname(pathname))

with open(pathname, "rb") as source:
    code = compile(source.read(), pathname, "exec")
def run_script(code, script_globals):
    # The script executes in __main__ and may rebind globals such as sys.
    setprofile = sys.setprofile
    set_thread_profile = threading.setprofile
    trace = uftrace_python.trace
    set_thread_profile(trace)
    setprofile(trace)
    try:
        exec(code, script_globals)
    finally:
        setprofile(None)
        set_thread_profile(None)

run_script(code, new_globals)
