import os
import sys
import threading


def install_spawn_hook():
    # CPython starts a fresh interpreter with -c for multiprocessing spawn.
    # Preserve the original executable, interpreter flags and spawn arguments.
    from functools import wraps
    from multiprocessing import spawn

    original = spawn.get_command_line
    if getattr(original, "_uftrace_hook", False):
        return

    # The application may change cwd or PYTHONPATH before spawning a worker.
    # Resolve the bootstrap by its installed path, not by the module name.
    bootstrap = os.path.abspath(__file__)
    directory = os.path.dirname(bootstrap)
    prefix = (
        "import sys as _uftrace_sys, runpy as _uftrace_runpy\n"
        "try:\n"
        "    _uftrace_sys.path.insert(0, %r)\n"
        "    _uftrace_runpy.run_path(%r, run_name='_uftrace_bootstrap')"
        "['start_tracing']()\n"
        "except Exception as _uftrace_error:\n"
        "    _uftrace_sys.stderr.write('uftrace: spawn setup failed: ' + "
        "str(_uftrace_error) + '\\n')\n"
        "finally:\n"
        "    del _uftrace_sys.path[0]\n"
        "    del _uftrace_sys, _uftrace_runpy\n"
    ) % (directory, bootstrap)

    @wraps(original)
    def get_command_line(**kwargs):
        command = original(**kwargs)
        if (len(command) >= 4 and command[-3] == "-c" and
                command[-1] == "--multiprocessing-fork"):
            command[-2] = prefix + command[-2]
        return command

    get_command_line._uftrace_hook = True
    spawn.get_command_line = get_command_line


def prepare_tracing():
    # UFTRACE_PYMAIN and the shared table owner are inherited by spawn.
    import uftrace_python

    # os._exit bypasses the extension destructor.
    os._exit = uftrace_python.exit
    if sys.version_info[0] >= 3:
        install_spawn_hook()
    return uftrace_python.trace


def start_tracing():
    trace = prepare_tracing()
    threading.setprofile(trace)
    sys.setprofile(trace)


def run_script(code, script_globals, module=None):
    setprofile = sys.setprofile
    set_thread_profile = threading.setprofile
    trace = prepare_tracing()
    if module is not None:
        import runpy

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


def main():
    sys.argv = sys.argv[1:len(sys.argv)]

    module_name = None
    if sys.argv[0] == "-m":
        import importlib.util

        module_name = sys.argv[1]
        sys.argv = sys.argv[1:]
        spec = importlib.util.find_spec(module_name)
        if spec and spec.submodule_search_locations is not None:
            spec = importlib.util.find_spec(module_name + ".__main__")
        if spec is None or spec.origin is None:
            raise ImportError("No executable module named " + module_name)
        pathname = os.path.abspath(spec.origin)
    else:
        filename = sys.argv[0]
        if os.path.exists(filename) or filename[0] == '/':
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
                    f.close()
                    break
                except OSError:
                    continue

    os.environ["UFTRACE_PYMAIN"] = os.path.abspath(pathname)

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


if __name__ == "__main__":
    main()
