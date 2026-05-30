# sandbox/launcher.py
import os
import subprocess
import logging
import resource
from sandbox.seccomp_policy import SeccompPolicy, apply_no_new_privs
from sandbox.namespace import isolate_all

logger = logging.getLogger(__name__)


class SandboxLauncher:
    """
    Launches a process inside a sandbox combining:
    - seccomp-bpf syscall filtering
    - Linux namespace isolation
    - Resource limits
    """

    def __init__(self,
                 policy_mode:  str  = SeccompPolicy.RESTRICTIVE,
                 use_namespaces: bool = True,
                 max_mem_mb:   int  = 256,
                 max_cpu_secs: int  = 30,
                 max_files:    int  = 64):
        self.policy_mode    = policy_mode
        self.use_namespaces = use_namespaces
        self.max_mem_mb     = max_mem_mb
        self.max_cpu_secs   = max_cpu_secs
        self.max_files      = max_files

    def _preexec(self):
        """Called in child process before exec — applies sandbox."""
        # Resource limits
        mem_bytes = self.max_mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS,   (mem_bytes, mem_bytes))
        resource.setrlimit(resource.RLIMIT_CPU,  (self.max_cpu_secs, self.max_cpu_secs))
        resource.setrlimit(resource.RLIMIT_NOFILE, (self.max_files, self.max_files))
        resource.setrlimit(resource.RLIMIT_NPROC,  (32, 32))

        # Namespace isolation
        if self.use_namespaces:
            isolate_all()

        # No new privileges
        apply_no_new_privs()

        # Seccomp filter
        policy = SeccompPolicy(mode=self.policy_mode)
        policy.apply()

    def run(self, command: list[str]) -> subprocess.Popen:
        """Launch command in sandbox. Returns Popen handle."""
        logger.info("Launching sandboxed: %s [policy=%s]",
                    command, self.policy_mode)
        try:
            proc = subprocess.Popen(
                command,
                preexec_fn=self._preexec,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            logger.info("Sandboxed process started: PID %d", proc.pid)
            return proc
        except Exception as e:
            logger.error("Sandbox launch failed: %s", e)
            raise

    def run_and_wait(self, command: list[str], timeout: int = 30):
        """Launch, wait for completion, return (stdout, stderr, returncode)."""
        proc = self.run(command)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            return stdout.decode(errors="replace"), \
                   stderr.decode(errors="replace"), \
                   proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            logger.warning("Sandboxed process timed out: %s", command)
            return "", "TIMEOUT", -1
