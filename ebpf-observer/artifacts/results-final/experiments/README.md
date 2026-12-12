# Experiments

Extra runs used as evidence in `REPORT.md`. Each started the producer, then the
consumer behind a short delay so the observer could attach to its PID first.

## E1: what the io-intensive consumer waits for

`e1-io-net-alerts.json`: io-intensive / net consumer, observed with

```bash
sudo ./bazel-bin/observer/observer -t 1000 -o e1-io-net-alerts.json <consumer PID>
```

Interval samples plus one `"event":"syscall_alert"` line for every syscall
of at least 1 ms. All 10,000 alerts are `fsync` (syscall 74): 10,000 of the
10,001 calls took over 1 ms (median 4.25 ms, p99 5.30 ms, max 11.10 ms), each
about 99% blocked, together 42.88 s of the consumer's 42.89 s of blocked time.

## E3: cross-check with bpftrace and strace

`e3-observer.json` and `e3-bpftrace.txt` count the **same** cpu-intensive / net
consumer run; bpftrace ran next to the observer:

```bash
sudo bpftrace -q -e 'tracepoint:raw_syscalls:sys_exit /pid == <PID>/ { @total = count(); @by_nr[args.id] = count(); }'
```

Both give 10,048 syscall exits (observer: 10,047 matched + 1 unmatched exit) and
10,001 `recvfrom`. The only per-syscall differences are the unmatched `wait4`
(the observer attached during it) and one exit the kernel reports with number
-1 (`rt_sigreturn`), which the per-syscall breakdown leaves out.

`e3-strace.txt` is `strace -f -c` on a separate run of the same consumer
(10,039 calls, 10,001 `recvfrom`; the observer runs also include the `bash`
wrapper's calls before `exec`). `e3-strace-time.txt`: the consumer took
11.90 s under strace, against 10.56 s with the observer attached in the same
session (single runs; durations vary between sessions).
