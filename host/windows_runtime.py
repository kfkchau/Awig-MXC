"""Windows locations, diagnostics, and process lifetime for the fixed trials."""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryFile
from time import monotonic, sleep


def kernel_call(name, result, *arguments):
    function = getattr(c.WinDLL("kernel32", use_last_error=True), name)
    function.restype = result
    function.argtypes = arguments
    return function


def windows_directory(function_name):
    read = kernel_call(function_name, w.UINT, w.LPWSTR, w.UINT)
    path = c.create_unicode_buffer(32768)
    size = read(path, len(path))
    if size == 0:
        raise c.WinError(c.get_last_error())
    if size >= len(path) or not Path(path.value).is_absolute():
        raise ValueError("Invalid Windows directory")
    return Path(path.value)


def system_directory():
    return windows_directory("GetSystemDirectoryW")


def windows_root():
    return windows_directory("GetSystemWindowsDirectoryW")


def access_denied_line():
    # Redirected cmd diagnostics use the OEM code page by default.
    return c.FormatError(5).rstrip("\r\n").encode("oem", errors="replace")


class JobLimits(c.Structure):
    _fields_ = [("process_time", c.c_int64), ("job_time", c.c_int64),
                ("flags", w.DWORD), ("min_working", c.c_size_t), ("max_working", c.c_size_t),
                ("active_limit", w.DWORD), ("affinity", c.c_size_t),
                ("priority", w.DWORD), ("scheduling", w.DWORD)]


class JobExtendedLimits(c.Structure):
    _fields_ = [("limits", JobLimits), ("io", c.c_uint64 * 6),
                ("process_memory", c.c_size_t), ("job_memory", c.c_size_t),
                ("peak_process", c.c_size_t), ("peak_job", c.c_size_t)]


class JobAccounting(c.Structure):
    _fields_ = [("times", c.c_int64 * 4), ("page_faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("terminated", w.DWORD)]


def check_windows(result):
    if not result:
        raise c.WinError(c.get_last_error())
    return result


def close_handle(handle):
    check_windows(kernel_call("CloseHandle", w.BOOL, w.HANDLE)(handle))


class WorkerJob:
    def __enter__(self):
        create_job = kernel_call("CreateJobObjectW", w.HANDLE, w.LPVOID, w.LPCWSTR)
        self.handle = check_windows(create_job(None, None))
        try:
            set_limits = kernel_call("SetInformationJobObject", w.BOOL, w.HANDLE, c.c_int,
                                     w.LPVOID, w.DWORD)
            limits = JobExtendedLimits()
            limits.limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            check_windows(set_limits(self.handle, 9, c.byref(limits), c.sizeof(limits)))
        except BaseException:
            close_handle(self.handle)
            raise
        return self

    def assign(self, process):
        attach = kernel_call("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
        check_windows(attach(self.handle, int(process._handle)))

    def active(self):
        query = kernel_call("QueryInformationJobObject", w.BOOL, w.HANDLE, c.c_int,
                            w.LPVOID, w.DWORD, w.LPVOID)
        accounting = JobAccounting()
        check_windows(query(self.handle, 1, c.byref(accounting), c.sizeof(accounting), None))
        return accounting.active

    def wait_empty(self, timeout):
        end = monotonic() + timeout
        while self.active():
            if monotonic() >= end:
                return False
            sleep(.02)
        return True

    def stop(self):
        if self.active():
            terminate = kernel_call("TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
            check_windows(terminate(self.handle, 1))
            if not self.wait_empty(5):
                raise TimeoutError("Trial processes did not exit after termination")

    def __exit__(self, kind, error, traceback):
        try:
            close_handle(self.handle)
        except OSError as cleanup_error:
            if error is None:
                raise
            error.add_note(f"Failed to close trial job: {cleanup_error}")


# The coordinator cannot start descendants until it receives this byte, issued only after assignment.
BOOTSTRAP = (
    "import runpy,sys\n"
    "if sys.stdin.buffer.read(1) != b'R': raise SystemExit('Trial was not assigned to its job')\n"
    "sys.argv = sys.argv[1:]\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)


def stop_process(process):
    if process.poll() is None:
        process.kill()
        process.wait(timeout=5)


def close_process(process):
    try:
        stop_process(process)
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()


@contextmanager
def trial_process(command, **options):
    """Own one launch within the coordinator job without Popen's unbounded exit wait."""
    process = subprocess.Popen(command, **options)
    try:
        yield process
    except BaseException as error:
        try:
            close_process(process)
        except Exception as cleanup_error:
            error.add_note(f"Trial process cleanup: {cleanup_error}")
        raise
    else:
        close_process(process)


@contextmanager
def captured_trial(command, **options):
    # A regular file reaches EOF without waiting for other inherited writers.
    with TemporaryFile() as output, TemporaryFile() as diagnostics:
        with trial_process(command, stdout=output, stderr=diagnostics, **options) as process:
            yield process, output, diagnostics


def read_capture(stream):
    stream.seek(0)
    return stream.read()


def run_worker(script, args=(), *, cwd, timeout, payload=b""):
    """Start and reap the trial and its descendants before the workspace is removed."""
    if len(payload) >= 4096:
        raise ValueError("Trial bootstrap payload exceeds the fixed pipe budget")
    command = [sys.executable, "-I", "-B", "-c", BOOTSTRAP, str(script), *args]
    # A regular temporary file captures output without a potentially inherited pipe.
    with TemporaryFile() as output, WorkerJob() as job:
        with trial_process(command, cwd=cwd, stdin=subprocess.PIPE, stdout=output, bufsize=0) as process:
            try:
                job.assign(process)
                if process.stdin.write(b"R" + payload) != len(payload) + 1:
                    raise OSError("Trial bootstrap write was incomplete")
                process.stdin.close()
                if process.wait(timeout=timeout):
                    raise subprocess.CalledProcessError(process.returncode, command)
                if not job.wait_empty(.5):
                    raise RuntimeError("Trial worker exited with live descendants")
            except BaseException as error:
                try:
                    job.stop()
                except Exception as cleanup_error:
                    error.add_note(f"Trial job cleanup: {cleanup_error}")
                raise
        return read_capture(output)
