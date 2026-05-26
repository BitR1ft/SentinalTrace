# core/procfs_reader.py
import os


def read_status(pid: int) -> dict:
    """Parse /proc/[pid]/status into a key→value dict."""
    result = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if ":" in line:
                    k, _, v = line.partition(":")
                    result[k.strip()] = v.strip()
    except (FileNotFoundError, PermissionError):
        pass
    return result


def read_cmdline(pid: int) -> list[str]:
    """Return argv list for a process."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            data = f.read()
        return [p.decode(errors="replace") for p in data.split(b"\x00") if p]
    except (FileNotFoundError, PermissionError):
        return []


def read_fd_count(pid: int) -> int:
    """Count open file descriptors."""
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except (FileNotFoundError, PermissionError, NotADirectoryError):
        return 0


def read_maps(pid: int) -> int:
    """Count executable memory segments."""
    count = 0
    try:
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                if "r-xp" in line:
                    count += 1
    except (FileNotFoundError, PermissionError):
        pass
    return count


def read_io(pid: int) -> dict:
    """Return read_bytes and write_bytes from /proc/[pid]/io."""
    result = {"read_bytes": 0, "write_bytes": 0}
    try:
        with open(f"/proc/{pid}/io") as f:
            for line in f:
                for key in result:
                    if line.startswith(key):
                        result[key] = int(line.split(":")[1].strip())
    except (FileNotFoundError, PermissionError):
        pass
    return result
