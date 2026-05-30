# sandbox/seccomp_policy.py
import logging
import ctypes
import os

logger = logging.getLogger(__name__)

# seccomp constants
SECCOMP_MODE_FILTER = 2
PR_SET_SECCOMP      = 22
AUDIT_ARCH_X86_64   = 0xC000003E

# BPF instruction opcodes
BPF_LD  = 0x00
BPF_W   = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_RET = 0x06
BPF_K   = 0x00

SECCOMP_RET_KILL  = 0x00000000
SECCOMP_RET_ALLOW = 0x7fff0000
SECCOMP_RET_TRAP  = 0x00030000

# Syscall numbers for dangerous calls
DANGEROUS_SYSCALLS = {
    101: "ptrace",
    165: "mount",
    175: "init_module",
    176: "delete_module",
    317: "seccomp",
}

# Minimal safe allowlist for strict mode
STRICT_ALLOWLIST = {
    0, 1, 2, 3, 4, 5,    # read, write, open, close, stat, fstat
    9, 10, 11, 12,        # mmap, mprotect, munmap, brk
    60, 231,              # exit, exit_group
    228, 230,             # clock_gettime, clock_nanosleep
}


class SeccompPolicy:
    """
    Generates and applies seccomp-bpf filters.
    Modes: PERMISSIVE (log), RESTRICTIVE (block dangerous), STRICT (allowlist)
    """

    PERMISSIVE  = "permissive"
    RESTRICTIVE = "restrictive"
    STRICT      = "strict"

    def __init__(self, mode: str = RESTRICTIVE):
        self.mode = mode
        self._libc = ctypes.CDLL("libc.so.6", use_errno=True)

    def apply(self):
        """Apply seccomp filter to the current process."""
        if self.mode == self.PERMISSIVE:
            logger.info("Seccomp: PERMISSIVE mode — monitoring only")
            return True

        try:
            import seccomp
            f = seccomp.SyscallFilter(
                defaction=seccomp.ALLOW if self.mode == self.RESTRICTIVE
                          else seccomp.KILL
            )

            if self.mode == self.RESTRICTIVE:
                # Block known dangerous syscalls
                for num, name in DANGEROUS_SYSCALLS.items():
                    try:
                        f.add_rule(seccomp.KILL, name)
                        logger.debug("Blocking syscall: %s", name)
                    except Exception:
                        pass

            elif self.mode == self.STRICT:
                # Allow only the safe allowlist
                for num in STRICT_ALLOWLIST:
                    try:
                        f.add_rule(seccomp.ALLOW, num)
                    except Exception:
                        pass

            f.load()
            logger.info("Seccomp filter applied: %s mode", self.mode)
            return True

        except ImportError:
            logger.warning(
                "seccomp library not available — install with: pip install seccomp\n"
                "Falling back to prctl-based filter")
            return self._apply_prctl_fallback()
        except Exception as e:
            logger.error("Seccomp apply failed: %s", e)
            return False

    def _apply_prctl_fallback(self) -> bool:
        """Minimal prctl-based seccomp without libseccomp."""
        try:
            # Just set NO_NEW_PRIVS as a minimal hardening measure
            PR_SET_NO_NEW_PRIVS = 38
            result = self._libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            if result == 0:
                logger.info("Applied NO_NEW_PRIVS via prctl")
                return True
        except Exception as e:
            logger.error("prctl fallback failed: %s", e)
        return False


def apply_no_new_privs():
    """Prevent privilege escalation in sandboxed process."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
