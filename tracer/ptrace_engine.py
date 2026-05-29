# tracer/ptrace_engine.py
import ctypes
import ctypes.util
import os
import signal
import struct
import logging
import queue
import time
from datetime import datetime

from tracer.syscall_table import get_syscall_name
from tracer.syscall_event import SyscallEvent

logger = logging.getLogger(__name__)

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)

PTRACE_TRACEME     = 0
PTRACE_PEEKDATA    = 2
PTRACE_GETREGS     = 12
PTRACE_ATTACH      = 16
PTRACE_DETACH      = 17
PTRACE_SYSCALL     = 24
PTRACE_SETOPTIONS  = 0x4200
PTRACE_GETEVENTMSG = 0x4201

PTRACE_O_TRACESYSGOOD = 0x00000001
PTRACE_O_TRACEFORK    = 0x00000002
PTRACE_O_TRACEVFORK   = 0x00000004
PTRACE_O_TRACECLONE   = 0x00000008
PTRACE_O_TRACEEXEC    = 0x00000010
PTRACE_O_TRACEEXIT    = 0x00000040

PTRACE_EVENT_FORK  = 1
PTRACE_EVENT_VFORK = 2
PTRACE_EVENT_CLONE = 3
PTRACE_EVENT_EXEC  = 4
PTRACE_EVENT_EXIT  = 6


class UserRegsStruct(ctypes.Structure):
    _fields_ = [
        ("r15",      ctypes.c_ulonglong),
        ("r14",      ctypes.c_ulonglong),
        ("r13",      ctypes.c_ulonglong),
        ("r12",      ctypes.c_ulonglong),
        ("rbp",      ctypes.c_ulonglong),
        ("rbx",      ctypes.c_ulonglong),
        ("r11",      ctypes.c_ulonglong),
        ("r10",      ctypes.c_ulonglong),
        ("r9",       ctypes.c_ulonglong),
        ("r8",       ctypes.c_ulonglong),
        ("rax",      ctypes.c_ulonglong),
        ("rcx",      ctypes.c_ulonglong),
        ("rdx",      ctypes.c_ulonglong),
        ("rsi",      ctypes.c_ulonglong),
        ("rdi",      ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip",      ctypes.c_ulonglong),
        ("cs",       ctypes.c_ulonglong),
        ("eflags",   ctypes.c_ulonglong),
        ("rsp",      ctypes.c_ulonglong),
        ("ss",       ctypes.c_ulonglong),
        ("fs_base",  ctypes.c_ulonglong),
        ("gs_base",  ctypes.c_ulonglong),
        ("ds",       ctypes.c_ulonglong),
        ("es",       ctypes.c_ulonglong),
        ("fs",       ctypes.c_ulonglong),
        ("gs",       ctypes.c_ulonglong),
    ]


def _ptrace(request, pid, addr=0, data=0):
    _libc.ptrace.restype  = ctypes.c_long
    _libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int,
                              ctypes.c_void_p, ctypes.c_void_p]
    ret = _libc.ptrace(request, pid, addr, data)
    if ret == -1:
        err = ctypes.get_errno()
        if err:
            raise OSError(err, os.strerror(err))
    return ret


def _read_string(pid, addr, max_len=256):
    result = bytearray()
    offset = 0
    while len(result) < max_len:
        try:
            word = _ptrace(PTRACE_PEEKDATA, pid, addr + offset)
        except OSError:
            break
        raw = struct.pack("<q", ctypes.c_long(word).value)
        for byte in raw:
            if byte == 0:
                return result.decode("utf-8", errors="replace")
            result.append(byte)
        offset += 8
    return result.decode("utf-8", errors="replace")


_SOCK_DOMAIN = {0: "AF_UNSPEC", 1: "AF_UNIX", 2: "AF_INET",
                10: "AF_INET6", 16: "AF_NETLINK", 17: "AF_PACKET"}
_PROT = {1: "PROT_READ", 2: "PROT_WRITE", 4: "PROT_EXEC"}


def _decode_prot(flags):
    parts = [name for bit, name in _PROT.items() if flags & bit]
    return "|".join(parts) if parts else "PROT_NONE"


def _decode_args(pid, syscall_num, regs):
    name = get_syscall_name(syscall_num)
    rdi, rsi, rdx = regs.rdi, regs.rsi, regs.rdx
    try:
        if name in ("open", "unlink", "chmod", "chown", "mkdir",
                    "rmdir", "creat", "access", "readlink"):
            return f'"{_read_string(pid, rdi)}"'
        elif name in ("openat", "unlinkat", "mkdirat", "renameat",
                      "fchmodat", "faccessat"):
            return f'AT_FDCWD, "{_read_string(pid, rsi)}"'
        elif name == "read":
            return f"fd={rdi}, count={rdx}"
        elif name == "write":
            return f"fd={rdi}, count={rdx}"
        elif name == "close":
            return f"fd={rdi}"
        elif name == "dup2":
            return f"oldfd={rdi}, newfd={rsi}"
        elif name == "execve":
            return f'"{_read_string(pid, rdi)}"'
        elif name == "socket":
            return f"{_SOCK_DOMAIN.get(rdi, str(rdi))}, type={rsi}, proto={rdx}"
        elif name in ("connect", "bind", "accept", "accept4"):
            return f"fd={rdi}, addr=0x{rsi:x}, addrlen={rdx}"
        elif name in ("mmap", "mprotect"):
            return f"addr=0x{rdi:x}, len={rsi}, prot={_decode_prot(rdx)}"
        elif name in ("setuid", "setgid"):
            return f"uid={rdi}"
        elif name == "kill":
            return f"pid={rdi}, sig={rsi}"
        elif name in ("rename", "link", "symlink"):
            return f'"{_read_string(pid, rdi)}", "{_read_string(pid, rsi)}"'
        else:
            return f"{rdi}, {rsi}, {rdx}"
    except Exception:
        return f"{rdi}, {rsi}, {rdx}"


class SyscallTracer:

    def __init__(self, filter_syscalls=None):
        self.event_queue     = queue.Queue(maxsize=50_000)
        self.filter_syscalls = filter_syscalls
        self._traced_pids    = set()
        self._in_syscall     = {}
        self._running        = False

    def attach(self, pid):
        _ptrace(PTRACE_ATTACH, pid)
        os.waitpid(pid, 0)
        opts = (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                PTRACE_O_TRACEVFORK   | PTRACE_O_TRACECLONE |
                PTRACE_O_TRACEEXEC    | PTRACE_O_TRACEEXIT)
        try:
            _ptrace(PTRACE_SETOPTIONS, pid, 0, opts)
        except OSError as e:
            logger.warning("SETOPTIONS failed: %s", e)
        self._traced_pids.add(pid)
        self._in_syscall[pid] = False
        logger.info("Attached to PID %d", pid)

    def detach(self, pid):
        try:
            _ptrace(PTRACE_DETACH, pid)
        except OSError:
            pass
        self._traced_pids.discard(pid)

    def detach_all(self):
        for pid in list(self._traced_pids):
            self.detach(pid)

    def stop(self):
        self._running = False

    def run(self):
        if not self._traced_pids:
            return

        self._running = True

        for pid in list(self._traced_pids):
            try:
                _ptrace(PTRACE_SYSCALL, pid, 0, 0)
            except OSError:
                pass

        while self._traced_pids:
            try:
                pid, status = os.waitpid(-1, 0)
            except ChildProcessError:
                break
            except OSError:
                break

            # Process fully exited
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                self._traced_pids.discard(pid)
                if not self._running:
                    break
                continue

            if not os.WIFSTOPPED(status):
                try:
                    _ptrace(PTRACE_SYSCALL, pid, 0, 0)
                except OSError:
                    self._traced_pids.discard(pid)
                continue

            stop_sig     = os.WSTOPSIG(status)
            ptrace_event = status >> 16

            if ptrace_event in (PTRACE_EVENT_FORK,
                                PTRACE_EVENT_VFORK,
                                PTRACE_EVENT_CLONE):
                try:
                    new_pid = _ptrace(PTRACE_GETEVENTMSG, pid)
                    self._traced_pids.add(new_pid)
                    self._in_syscall[new_pid] = False
                except OSError:
                    pass

            elif ptrace_event == PTRACE_EVENT_EXIT:
                self._traced_pids.discard(pid)
                continue

            elif (stop_sig == signal.SIGTRAP or
                  stop_sig == (signal.SIGTRAP | 0x80)):
                self._handle_syscall_stop(pid)

            try:
                _ptrace(PTRACE_SYSCALL, pid, 0, 0)
            except OSError as e:
                if e.errno == 3:
                    self._traced_pids.discard(pid)

        self._running = False

    def _handle_syscall_stop(self, pid):
        regs = UserRegsStruct()
        try:
            _ptrace(PTRACE_GETREGS, pid, 0, ctypes.addressof(regs))
        except OSError:
            return

        syscall_num  = regs.orig_rax
        syscall_name = get_syscall_name(syscall_num)

        if self.filter_syscalls and syscall_name not in self.filter_syscalls:
            return

        entering = not self._in_syscall.get(pid, False)
        self._in_syscall[pid] = not entering

        if entering:
            evt = SyscallEvent(
                pid=pid, tid=pid,
                syscall_num=syscall_num,
                syscall_name=syscall_name,
                args_raw=[regs.rdi, regs.rsi, regs.rdx,
                          regs.r10, regs.r8, regs.r9],
                args_decoded=_decode_args(pid, syscall_num, regs),
                return_value=None,
                direction="ENTER",
            )
        else:
            evt = SyscallEvent(
                pid=pid, tid=pid,
                syscall_num=syscall_num,
                syscall_name=syscall_name,
                args_raw=[],
                args_decoded="",
                return_value=ctypes.c_long(regs.rax).value,
                direction="EXIT",
            )

        if self.event_queue.full():
            try:
                self.event_queue.get_nowait()
            except queue.Empty:
                pass
        try:
            self.event_queue.put_nowait(evt)
        except queue.Full:
            pass
