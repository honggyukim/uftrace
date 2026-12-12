import os
import sys
import threading

sys.argv = sys.argv[1:len(sys.argv)]

module_name = None
if sys.argv[0] == "-m":
    import importlib.util
    import runpy

    module_name = sys.argv[1]
    sys.argv = sys.argv[1:]
    spec = importlib.util.find_spec(module_name)
    if spec and spec.submodule_search_locations is not None:
        spec = importlib.util.find_spec(module_name + ".__main__")
    if spec is None or spec.origin is None:
        raise ImportError("No executable module named " + module_name)
    pathname = os.path.abspath(spec.origin)
    os.environ["UFTRACE_PYMAIN"] = pathname
else:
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
os._exit = uftrace_python.exit

def run_script(code, script_globals, module=None):
    # The script executes in __main__ and may rebind globals such as sys.
    setprofile = sys.setprofile
    set_thread_profile = threading.setprofile
    trace = uftrace_python.trace
    set_thread_profile(trace)
    setprofile(trace)
    try:
        if module is None:
            exec(code, script_globals)
        else:
            runpy.run_module(module, run_name="__main__", alter_sys=True)
    finally:
        setprofile(None)
        set_thread_profile(None)

if module_name is None:
    import types

    # Give the target the same independent __main__ namespace as a direct
    # script execution.  Pickle and multiprocessing look up this module.
    main = types.ModuleType("__main__")
    new_globals = main.__dict__
    new_globals["__file__"] = pathname
    new_globals["__spec__"] = None
    new_globals["__package__"] = None
    new_globals["__cached__"] = None
    new_globals["__builtins__"] = __builtins__
    if sys.version_info >= (3, 3):
        from importlib.machinery import SourceFileLoader
        new_globals["__loader__"] = SourceFileLoader("__main__", pathname)
    sys.modules["__main__"] = main
    sys.path.insert(0, os.path.dirname(pathname))

    with open(pathname, "rb") as source:
        code = compile(source.read(), pathname, "exec")

    run_script(code, new_globals)
else:
    run_script(None, None, module_name)
