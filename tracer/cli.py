# tracer/cli.py
import argparse
import signal
import sys
import threading
import logging

from tracer.ptrace_engine import SyscallTracer

logging.basicConfig(level=logging.WARNING)


def main():
    parser = argparse.ArgumentParser(description="SentinelTrace — syscall tracer")
    parser.add_argument("--attach", type=int, metavar="PID",
                        help="Attach to a running process by PID")
    parser.add_argument("--filter", type=str, metavar="SYSCALLS",
                        help="Comma-separated syscall names to trace (default: all)")
    args = parser.parse_args()

    if not args.attach:
        parser.print_help()
        sys.exit(1)

    filters = set(args.filter.split(",")) if args.filter else None
    tracer  = SyscallTracer(filter_syscalls=filters)

    # Detach cleanly on Ctrl+C
    def _sig_handler(sig, frame):
        print("\nDetaching...")
        tracer.stop()
        tracer.detach_all()
        sys.exit(0)
    signal.signal(signal.SIGINT, _sig_handler)

    tracer.attach(args.attach)

    # Consumer thread: print events from queue
    def _consumer():
        while True:
            evt = tracer.event_queue.get()
            if evt.direction == "ENTER":
                print(evt)

    t = threading.Thread(target=_consumer, daemon=True)
    t.start()

    print(f"Tracing PID {args.attach} — press Ctrl+C to stop\n")
    tracer.run()


if __name__ == "__main__":
    main()
