import subprocess, time, os, signal, threading, pytest
from tracer.ptrace_engine import SyscallTracer
from tracer.syscall_table import get_syscall_name, get_syscall_category


def test_syscall_table_lookup():
    assert get_syscall_name(0)    == "read"
    assert get_syscall_name(1)    == "write"
    assert get_syscall_name(59)   == "execve"
    assert get_syscall_name(41)   == "socket"
    assert get_syscall_name(9999) == "syscall_9999"


def test_syscall_category():
    assert get_syscall_category(41) == "network"
    assert get_syscall_category(59) == "process"
    assert get_syscall_category(0)  == "file"


def _run_tracer(tracer, results):
    tracer.run()
    while not tracer.event_queue.empty():
        results.append(tracer.event_queue.get())


def test_trace_open_file():
    proc = subprocess.Popen(
        ["python3", "-c",
         "import time; time.sleep(2); open('/dev/null'); time.sleep(30)"]
    )
    time.sleep(0.3)
    tracer  = SyscallTracer(filter_syscalls={"openat", "open"})
    results = []
    tracer.attach(proc.pid)
    t = threading.Thread(target=_run_tracer, args=(tracer, results))
    t.start()
    time.sleep(3.5)
    proc.terminate()
    t.join(timeout=3)
    names = [e.syscall_name for e in results]
    assert any(n in ("open", "openat") for n in names), \
        f"Expected open/openat, got: {names}"


def test_trace_socket_call():
    proc = subprocess.Popen(
        ["python3", "-c",
         "import socket, time; time.sleep(2); socket.socket(); time.sleep(30)"]
    )
    time.sleep(0.3)
    tracer  = SyscallTracer(filter_syscalls={"socket"})
    results = []
    tracer.attach(proc.pid)
    t = threading.Thread(target=_run_tracer, args=(tracer, results))
    t.start()
    time.sleep(3.5)
    proc.terminate()
    t.join(timeout=3)
    assert any(e.syscall_name == "socket" for e in results), \
        f"Expected socket, got: {[e.syscall_name for e in results]}"
