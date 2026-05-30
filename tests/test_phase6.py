# tests/test_phase6.py
import pytest
from sandbox.seccomp_policy import SeccompPolicy, apply_no_new_privs
from sandbox.launcher import SandboxLauncher
from analyzer.rule_loader import load_rules_from_directory


def test_seccomp_policy_creates():
    p = SeccompPolicy(mode=SeccompPolicy.RESTRICTIVE)
    assert p.mode == "restrictive"


def test_seccomp_permissive_applies():
    p = SeccompPolicy(mode=SeccompPolicy.PERMISSIVE)
    result = p.apply()
    assert result is True


def test_no_new_privs():
    # Should not raise
    apply_no_new_privs()


def test_sandbox_runs_echo():
    launcher = SandboxLauncher(
        policy_mode="permissive",
        use_namespaces=False,
        max_mem_mb=256,
        max_cpu_secs=10,
    )
    stdout, stderr, code = launcher.run_and_wait(["echo", "hello sandbox"])
    assert "hello sandbox" in stdout
    assert code == 0


def test_sandbox_resource_limits():
    launcher = SandboxLauncher(
        policy_mode="permissive",
        use_namespaces=False,
        max_mem_mb=64,
        max_cpu_secs=5,
    )
    stdout, stderr, code = launcher.run_and_wait(["python3", "-c", "print('ok')"])
    assert "ok" in stdout


def test_yaml_rules_load():
    rules = load_rules_from_directory("rules")
    assert len(rules) >= 1
    names = [r.name for r in rules]
    assert any("ReverseShell" in n or "Crypto" in n or "Exfil" in n
               for n in names)


def test_yaml_rule_matches():
    from collections import deque
    from tracer.syscall_event import SyscallEvent
    from datetime import datetime

    rules = load_rules_from_directory("rules")
    rs_rule = next((r for r in rules if "ReverseShell" in r.name), None)
    assert rs_rule is not None

    window = deque(maxlen=100)
    for name in ["socket", "connect", "dup2", "execve"]:
        window.append(SyscallEvent(
            pid=1, tid=1, syscall_num=41,
            syscall_name=name, args_raw=[],
            args_decoded="", return_value=0, direction="ENTER"
        ))
    assert rs_rule.match(window) is True
