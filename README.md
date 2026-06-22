# SentinelTrace
Linux Behavioral Monitoring & Syscall Analysis Framework  

By: Muhammad Adeel Haider (BitR1ft)  
Air University · National Centre for Cyber Security (NCSA)  

## What it does

SentinelTrace monitors Linux processes at the kernel level by intercepting
system calls via ptrace. It detects attack patterns in real time and displays
everything in a live PyQt6 dashboard.

## Features

- Live process monitor (CPU, memory, file descriptors)
- Syscall tracing via ptrace — intercepts every kernel call
- Behavioral detection engine — reverse shell, ransomware, privilege escalation
- Real-time PyQt6 dashboard with process table, event stream, process tree, alerts
- SQLite event storage for forensic replay
- Configurable via YAML

## Installation

Ubuntu 22.04+:

    sudo apt install python3.11 python3.11-venv build-essential strace -y
    git clone <repo> && cd sentineltrace
    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope

## Usage

    python main.py --gui       # Launch dashboard
    python main.py --demo      # Demo mode with simulated attack
    python main.py --list      # CLI process list
    python main.py --tree      # CLI process tree
    python main.py --monitor   # Live terminal monitor

## Detection Rules

| Rule | Syscall Sequence | Severity | Score |
|------|-----------------|----------|-------|
| ReverseShell | socket->connect->dup2->execve | CRITICAL | 85 |
| RansomwarePattern | open/write/rename/unlink x20 | HIGH | 75 |
| PrivilegeEscalation | setuid->execve | HIGH | 70 |
| MassFileDeletion | unlink x10 | HIGH | 50 |
| ShellSpawn | execve | MEDIUM | 40 |
| ExecutableMemory | mmap(PROT_EXEC) | MEDIUM | 30 |
| OutboundConnection | socket->connect | LOW | 15 |

## Architecture

SentinelTrace is structured as a four-layer pipeline:

Layer 1 - Data Collection
  Process Monitor (psutil + procfs)
  - Polls /proc every 1 second
  - Detects process start/exit events
  - Reads CPU, memory, file descriptor counts

Layer 2 - Kernel Tracing
  Syscall Tracer (ptrace)
  - Attaches to target process via PTRACE_ATTACH
  - Intercepts every syscall at entry and exit
  - Decodes arguments from CPU registers (RDI, RSI, RDX)
  - Emits SyscallEvent objects into thread-safe queue

Layer 3 - Intelligence
  Behavioral Engine (rule matching + threat scoring)
  - Maintains sliding window of last 100 syscalls per process
  - Evaluates SequenceRules and FrequencyRules
  - Accumulates threat score (0-100) with time decay
  - Emits ThreatAlert on rule match

Layer 4 - Presentation
  PyQt6 Dashboard
  - Process table with live CPU/memory/threat scores
  - Real-time syscall event stream
  - Process tree with risk overlays
  - Alerts panel with severity colours

Persistence (all layers)
  SQLite Storage
  - All events, snapshots, and alerts logged to disk
  - Supports forensic replay and report generation

## Troubleshooting

Qt platform plugin error when running with sudo:
    xhost +local:
    sudo DISPLAY=$DISPLAY XAUTHORITY=$XAUTHORITY venv/bin/python main.py --gui

Cannot attach to process (EPERM):
    echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope

## Project Structure

    sentineltrace/
    core/        Process monitor, config, events, logging
    tracer/      ptrace engine, syscall table, events
    analyzer/    Behavioral detection engine, rules
    gui/         PyQt6 dashboard, widgets, workers
    db/          SQLite database manager
    tests/       Test suite
    config/      YAML configuration
    logs/        Rotating log files
