# sandbox/namespace.py
import os
import ctypes
import logging

logger = logging.getLogger(__name__)

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# clone flags
CLONE_NEWPID  = 0x20000000
CLONE_NEWNET  = 0x40000000
CLONE_NEWNS   = 0x00020000
CLONE_NEWUTS  = 0x04000000
CLONE_NEWIPC  = 0x08000000
CLONE_NEWUSER = 0x10000000


def unshare(flags: int) -> bool:
    """Call unshare() to create new namespaces for current process."""
    ret = libc.unshare(flags)
    if ret != 0:
        err = ctypes.get_errno()
        logger.error("unshare failed: %s", os.strerror(err))
        return False
    return True


def create_pid_namespace() -> bool:
    logger.info("Creating PID namespace")
    return unshare(CLONE_NEWPID)


def create_network_namespace() -> bool:
    logger.info("Creating network namespace — no network access")
    return unshare(CLONE_NEWNET)


def create_mount_namespace() -> bool:
    logger.info("Creating mount namespace")
    return unshare(CLONE_NEWNS)


def isolate_all() -> dict:
    """Apply all namespace isolations. Returns {ns: success}."""
    results = {
        "pid":     create_pid_namespace(),
        "network": create_network_namespace(),
        "mount":   create_mount_namespace(),
    }
    succeeded = [k for k, v in results.items() if v]
    failed    = [k for k, v in results.items() if not v]
    if succeeded:
        logger.info("Namespace isolation applied: %s", succeeded)
    if failed:
        logger.warning("Namespace isolation failed: %s", failed)
    return results
