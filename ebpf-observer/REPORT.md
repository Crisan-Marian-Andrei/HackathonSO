# Tracing Linux system calls with eBPF

One result from the CPU tests looks odd at first. The UNIX socket consumer made just 56 system calls, while the TCP consumer made 10,047. Both were given 10,000 integers. Why such a large difference?

The answer is in the receive loop. The UNIX version reads the values in batches before starting the calculations. The TCP version reads one value on each pass through the loop. If we only looked at the totals, it would be easy to give the socket type all the credit.

We used eBPF to see what happens inside these calls. In particular, we wanted to know how much time a process spends running in the kernel and how much time it spends waiting. The distinction turns out to matter most when the consumer writes to disk.

## The workloads

All three programs follow the same pattern. One process supplies data and a second process handles it. What changes is the work the consumer does between reads.

| Directory | Producer | Consumer |
| --- | --- | --- |
| `market-data/` | Reads symbol and price pairs from `updates.txt` | Inserts or replaces the latest price for each symbol in an in-memory hash map |
| `cpu-intensive/` | Supplies integers | Runs batches of Collatz computations, spending much of its time in user space |
| `io-intensive/` | Reads `updates__10k.txt` and timestamps updates | Looks up the previous price, updates the map, and writes an addition or price change with latency to a log |

The two price workloads keep their hash table helpers in their respective `shared-libs/helper.h` files. The I/O consumer calls `fsync` after every record because `SYNC_INTERVAL` is 1, then synchronizes once more at the end. The latency in a log entry is calculated before that entry is written. It excludes the time needed to persist that entry, although earlier writes can delay later records.

### How the transport changes the work

- **Shared memory** (`shm`) maps a named POSIX object into both processes. The price workloads coordinate access to a bounded buffer with a process-shared mutex and condition variable. Once mapped, ordinary memory accesses need no syscall. Contended synchronization can still enter the kernel.
- **UNIX domain sockets** (`unix-sock`, selected as `unix`) use a local stream socket. The producer listens and the consumer connects. Stream reads can return partial records, so receive helpers collect the remaining bytes.
- **TCP** (`net-sock`, selected as `net`) uses an IPv4 stream socket and the TCP stack. The CPU variant converts integer values between host and network byte order.
- **Vectored TCP** (`io-intensive/net-sock-iovec`) groups buffers with `writev` and `readv`. This variant explores batching and is outside the three choices accepted by `run.sh`.

The CPU shared-memory variant uses a separate array and counters. It polls under a mutex initialized with default attributes in `cpu-intensive/shm/producer.c`. The default mutex is process-private, so synchronization across these processes is unreliable. The price workloads explicitly configure process sharing.

## How the observer works

The introductory program in `example/` counts syscall entries for a PID and reports calls per second. The main implementation in `observer/` pairs entries with exits and tracks scheduling events.

### Build and attachment

Bazel uses `observer/BUILD.bazel` to generate `vmlinux.h` from the running kernel's BTF type information at `/sys/kernel/btf/vmlinux`. Clang compiles `observer.bpf.c` for the BPF target. Then bpftool generates `observer.skel.h`, a C interface that lets `main.c` configure the target, load the programs through libbpf, attach them and read their maps. The kernel and user-space code share the statistics layout in `observer.h`.

### What happens during a blocking read?

Suppose the consumer calls `read` on an empty socket. At `sys_enter`, the observer checks the thread group ID against the PID we selected. It saves a monotonic timestamp in `syscall_start`, keyed by process and thread ID. Two threads can enter the same syscall without overwriting each other's timestamps.

At first the consumer is running on a CPU. If it has to sleep until data arrives, `sched_switch` marks the beginning of its **blocked** time. Once the producer sends data and the kernel wakes the consumer, `sched_wakeup` starts the **runnable** timer. The data is ready, but another task may still be using the CPU.

When the scheduler picks the consumer again, we resume counting **on-CPU** time. A thread that gets preempted while it can still run goes straight to the runnable state. We keep track of these transitions in `st_threads`.

At `sys_exit`, we close the last interval, update the duration histogram and count the syscall and any negative return value. Thread exit handlers clean up unfinished entries.

Each CPU has its own counters in `stats`. Once per sampling interval, the reader adds them up and subtracts the previous totals. A read that blocks for three seconds appears in full in the sample where it finishes. That explains how a one-second sample can contain several seconds of blocked time.

### Reading a sample

Each line is an independent JSON object, even though the files use the `.json` extension.

| Field | Meaning |
| --- | --- |
| `timestamp`, `timestamp_ms` | Wall-clock sample time in Unix seconds and milliseconds |
| `pid`, `interval_ms` | Target and requested sampling interval, default 1,000 ms |
| `cpu_time_ms` | CPU time of the whole process since the observer attached, user and kernel mode, cumulative |
| `cpu_percent` | Change in `cpu_time_ms` divided by the wall-clock time since the previous sample, times 100. 100 means one full CPU, so a multithreaded process can go above 100 |
| `syscall_count` | Sum of the five duration buckets for matched calls |
| `syscall_duration_histogram` | Counts below 10 µs, 10–100 µs, 100 µs–1 ms, 1–10 ms and at least 10 ms. Each upper bound is exclusive |
| `syscalls` | Counts keyed by syscall number from 0 through 511. Number assignments depend on architecture |
| `syscall_time_ns` | Aggregate nanoseconds spent on CPU, runnable and blocked within calls |
| `syscall_errors` | Matched calls with negative return values, including recoverable conditions |
| `unmatched_exits` | Exits without a stored entry, possible when attaching during an ongoing call |
| `start_failures` | Failed attempts to store entry timestamps |
| `alerts_dropped` | Failed reservations for alert records during this interval |
| `context_switches` | Times a thread of the target left a CPU during this interval |
| `involuntary_switches` | Of those, switches where the thread was still runnable (preempted), as the kernel's `nivcsw` |
| `cpu_migrations` | Times a thread of the target was moved to another CPU |

A histogram describes frequency. A few long calls can dominate total time even when most calls finish within microseconds. The state totals combine all syscall types, so attributing blocked time specifically to `fsync` would require additional evidence.

### Slow syscall alerts

Alerts are disabled by default. To capture calls lasting **at least 10 ms**, set `-t` to 10,000 microseconds and replace 12345 with the target PID.

```bash
sudo ./bazel-bin/observer/observer -t 10000 -i 1000 -o trace.json 12345
```

The loader converts the threshold to nanoseconds. At syscall exit, `send_alert` compares the sum of on-CPU, runnable and blocked time with that threshold. For each qualifying call it reserves a record in a 256 KiB BPF ring buffer. If reservation fails, `alerts_dropped` increases and the call still contributes to the periodic summary.

The reader drains the buffer during sampling. Lines marked `"event":"syscall_alert"` contain the PID, thread ID (`tid`), syscall number (`syscall`), return value (`ret`), total duration (`duration_ns`) and breakdown (`syscall_time_ns`). The JSON timestamps reflect when user space handled the alert, which can be later than syscall completion.

For example, a slow `fsync` alert can show how much of that individual call was spent blocked. Adding alert durations to the periodic totals would double-count those calls. The plotting script expects `syscall_count` on every line. For mixed traces, extract the summaries with jq before plotting.

```bash
mkdir -p summaries
jq -c 'select(has("syscall_count"))' trace.json > summaries/trace.json
python3 plot_results.py summaries plots/trace
```

## Recorded measurements

These tables summarize the final set of 18 traces, recorded on 2026-12-12 with the final observer. **The submitted set is `artifacts/results-final/`.** No script writes there, while `run.sh` overwrites `results/`, which held the same files at submission time. Each row sums all periodic samples from one file. State times are cumulative milliseconds rounded to two decimals. Sample counts include startup and idle intervals. The runner observes one role per execution, so the two tables represent separate captures. The controlled comparison under CPU load is in [Noisy neighbours](#noisy-neighbours-and-how-to-get-rid-of-them).

The charts generated from this set are in `artifacts/plots-final/`: [syscall states](artifacts/plots-final/syscall_states.png), [duration histogram](artifacts/plots-final/duration_hist.png), [top syscalls](artifacts/plots-final/top_syscalls.png), [CPU usage](artifacts/plots-final/cpu_usage.png), [scheduling](artifacts/plots-final/scheduling.png), [syscall rate](artifacts/plots-final/syscall_rate.png), [total syscalls](artifacts/plots-final/syscall_total.png), [time per state over time](artifacts/plots-final/syscall_time_over_time.png) and [errors](artifacts/plots-final/errors.png). The noisy-neighbour runs are charted in `artifacts/plots-final/isolation/`.

### Consumers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 48 | 0.35 | 0.00 | 0.00 |
| market-data | unix | 6 | 147 | 0.39 | 0.00 | 0.20 |
| market-data | net | 6 | 147 | 0.49 | 0.01 | 0.06 |
| cpu-intensive | shm | 80 | 48 | 0.41 | 0.00 | 0.00 |
| cpu-intensive | unix | 23 | 56 | 0.61 | 0.00 | 7,781.40 |
| cpu-intensive | net | 15 | 10,047 | 4.83 | 0.01 | 0.96 |
| io-intensive | shm | 21 | 30,024 | 256.10 | 34.36 | 14,776.18 |
| io-intensive | unix | 24 | 30,115 | 305.50 | 38.90 | 17,716.51 |
| io-intensive | net | 35 | 30,117 | 416.27 | 57.88 | 28,094.07 |

### Producers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 53 | 0.32 | 0.00 | 0.00 |
| market-data | unix | 6 | 157 | 0.50 | 0.01 | 501.42 |
| market-data | net | 6 | 156 | 0.44 | 0.01 | 501.85 |
| cpu-intensive | shm | 79 | 48 | 0.33 | 0.00 | 0.00 |
| cpu-intensive | unix | 22 | 62 | 0.63 | 0.00 | 502.05 |
| cpu-intensive | net | 15 | 10,051 | 5.72 | 0.00 | 501.13 |
| io-intensive | shm | 21 | 19,941 | 53.01 | 26.11 | 15,571.49 |
| io-intensive | unix | 35 | 10,145 | 8.90 | 0.06 | 28,846.25 |
| io-intensive | net | 34 | 10,144 | 4.19 | 0.00 | 501.06 |

## The three questions, in short

The numbers come from the consumer files in `results/`; the sections below explain them.

**Which IPC mechanism makes the most system calls, and why?** The socket variants. Every message crosses the kernel: the consumer calls `recvfrom` once per record and the producer `sendto`. The market-data consumers made 147 calls over UNIX and TCP sockets against 48 over shared memory, and the CPU-intensive TCP consumer made 10,047 calls for 10,000 values (10,001 of them `recvfrom`). The UNIX CPU variant is the exception that proves the rule: it reads the values in batches with `readv`, so it needs only 56 calls. In io-intensive every IPC lands near 30,000 calls, because each record also costs a `write` and an `fsync` to the log, whatever the transport.

**Why does `shm` behave differently?** Once the region is mapped, records move through ordinary memory reads and writes, with no system call per message. The 48 calls of the shared-memory consumers are all start-up work (`mmap`, `rt_sigaction`, `openat`...). The kernel only appears again when a process has to wait for the other, through `futex` on the process-shared mutex and condition variable.

**How does the histogram change between cpu-intensive and io-intensive?** In cpu-intensive almost every call is in the first bucket: 10,035 of the TCP consumer's 10,047 calls finish below 10 µs, because the data is already in the socket buffer when `recvfrom` runs and the time goes to Collatz in user space. The io-intensive consumers add a second peak: 10,000 calls (9,999 for TCP) in the 1–10 ms bucket, one per record. Those are the `fsync` calls (E1 below), and they are why about 98% of the consumer's syscall time is spent blocked, waiting for the disk.

## Discussion

### Where did the I/O consumer's time go?

Changing the transport made little difference to the I/O consumer's work: about 30,000 calls in every run and less than half a second on a CPU inside them (256 to 416 ms). Its blocked time varied much more, from 14.8 s (shm) to 28.1 s (net). That spread does not show that the transport matters. In the noisy-neighbour sessions, the idle TCP consumer with an identical setup was blocked 14.5 s in one session and 28.3 s in another. Only the last session's trace is kept, in `results/isolation/`. Blocked time follows the disk's `fsync` latency at the moment of the run, not the IPC mechanism.

The first place we would look is the log writer. With `SYNC_INTERVAL` set to 1, every log entry triggers an `fsync`. All three versions pay that cost. To find out how much of the wait belongs to `fsync`, we could enable alerts and inspect the syscall numbers on the slowest calls. The summary files group all blocked time together.

The producer tells a different story. With TCP it spent about half a second blocked (501 ms). With shared memory and UNIX sockets it spent 15.6 s and 28.8 s blocked, waiting for the slow consumer for most of the run. One possible explanation is that the TCP buffers held enough data for the producer to finish sending while the consumer was still writing its log. To check that explanation, we would need to see which calls stalled on the producer side.

### Why the CPU results are hard to compare

The batching difference from the opening example is visible in `cpu-intensive/unix-sock/consumer.c`. The call to `recv_all_iov` comes before the Collatz loop. In `cpu-intensive/net-sock/consumer.c`, the call to `recv_all` is inside it. This also changes when the consumer can start computing.

The shared-memory version changes the amount of work as well. It uses 50,000 values and a Collatz batch size of 5,000. Both socket versions use 10,000 values and a batch size of 3,000. Most of that computation happens in user space, outside the intervals we measure. This explains how the shared-memory capture can span 80 samples and still show less than a millisecond of on-CPU syscall time (0.41 ms). The process-wide CPU time confirms it: the same consumer used 73.7 s of CPU (`cpu_time_ms`), almost all of it outside system calls.

### How do the histograms differ between cpu-intensive and io-intensive?

For the cpu-intensive consumers, almost every call finishes in under 10 µs. That holds for 10,035 of the TCP consumer's 10,047 calls and 45 of the shared-memory consumer's 48. The UNIX consumer is the exception, with 43 of 56 calls under 10 µs, 11 between 10 and 100 µs, and one call that stayed blocked for most of the run (7.8 s of blocked time in 56 calls). The cost of these consumers is computation, not the kernel.

The io-intensive consumers have a second peak: about one third of their calls take 1–10 ms. That is 10,000 calls for shm and unix, and for net 9,999 plus 2 calls of at least 10 ms. These are the 10,001 `fsync` calls, one per record. The other calls stay fast: 52–62% under 10 µs and 5–15% between 10 and 100 µs. In the histogram, then, the I/O workload is mostly fast calls plus a third of calls that each cost milliseconds, and those dominate its time.

### Why does shared memory behave differently?

Where the consumer keeps up, shared memory saves system calls: 48 calls for the market-data and cpu-intensive consumers, against 56 to 10,047 with sockets. Records are read from mapped memory, so only setup and shutdown enter the kernel.

The io-intensive workload shows the opposite. The shared-memory consumer still makes 30,024 calls. Instead of about 10,000 `recvfrom` calls it makes 9,908 `futex` calls. They are all short, since apart from the `fsync` calls almost nothing takes over 100 µs, so they wake a waiting producer rather than wait themselves. Its producer makes 19,941 calls, twice as many as the socket producers (10,145 and 10,144), including 19,800 `futex` calls. Half of its calls (9,898) take 1–10 ms: while the consumer waits for `fsync`, the bounded buffer fills up and the producer sleeps on the process-shared condition variable until there is room. Almost all the rest are short `futex` calls. A socket producer instead hands its data to the kernel's socket buffer with one `sendto` per record. With a slow consumer, shared memory moves the waiting into explicit synchronization, and synchronization costs system calls.

### What can we conclude from the market feed?

The shared-memory consumer made 48 calls, compared with 147 for each socket consumer. Reading records directly from mapped memory saves trips into the kernel. Whether that improved throughput is harder to tell. Each capture has only six samples, and the launch script spends five seconds waiting before it starts each binary. Even the half-second wait on the socket producer side matches the delay between launching the two processes.

For a follow-up experiment, we would use a longer feed and time the interval from the first record to the last. We would also give all three CPU variants the same number of values, batch size and receive strategy. That would make it easier to separate the cost of IPC from the work done by the application.

### Noisy neighbours and how to get rid of them

A trading process rarely has the machine to itself. When other processes keep the CPUs busy, a consumer whose data is ready may still have to wait for a CPU. The observer reports this wait as **runnable** time. The standard remedy is to give the latency-sensitive process a core of its own. We wanted the tool to do more than find the problem: it should also show whether the remedy works.

We ran the `io-intensive` TCP consumer four times on an 8-CPU machine with `./run_isolation_bench.sh`. The workloads were not modified. Only the way they were started changed.

| Run | Setup | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) | Runnable share of non-blocked time |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| idle | nothing else running | 30,117 | 407.46 | 42.21 | 28,269.83 | 9.4% |
| stress | 8 `yes` processes on any CPU | 30,117 | 230.64 | 547.73 | 24,960.32 | 70.4% |
| pinned | `yes`, producer and observer limited to CPUs 0–6 with `taskset`, consumer on CPU 7 | 30,245 | 248.12 | 522.44 | 24,712.57 | 67.8% |
| isolated | CPU 7 as an isolated cgroup v2 cpuset partition holding only the consumer, `yes` unpinned | 30,117 | 167.36 | 15.65 | 23,799.35 | 8.5% |

All four runs come from one session. The consumer spends 97–99% of its syscall time blocked, mostly waiting for `fsync` and the disk. The blocked totals vary between sessions with the disk, so we compare the runnable column. The pinned run has 128 more calls because `taskset` makes its own syscalls before it execs the consumer under the same PID.

**Stress.** Runnable time grew about thirteen times, from 42 ms to 548 ms. When the consumer wakes up after a write, the CPUs are busy, so it waits in the run queue.

**Pinned.** This is the remedy most people try first, and it barely helped (522 ms). `taskset` only restricts the processes we start. Everything else on the desktop can still run anywhere. We sampled `/proc` while the `yes` processes were pinned to CPUs 0–6, without the consumer. CPU 7 went from 1.2% busy to 16.1% busy: editor, browser and D-Bus threads moved onto the only core with spare capacity. Pinning did not remove the neighbours. It gathered them on the consumer's core.

**Isolated.** An isolated cpuset partition removes CPU 7 from every other cgroup on the system, and the kernel stops load balancing onto it. Runnable time fell to 15.65 ms, below even the idle run, probably because in the idle run the consumer still shared its CPU with the rest of the desktop. The `yes` processes ran unpinned here, exactly as in the stress run. The kernel kept them off CPU 7 without being asked.

We also tested a wrong explanation along the way. A lone core falls into deep idle states (C2 and C3 have exit latencies of 253 µs and 1,048 µs on this machine), and waking it is counted as runnable time. In an earlier session we disabled those states on CPU 7 for a pinned run. Runnable time went up, from 984 ms to 1,372 ms, so C-states were not the cause. That trace is kept as `results/isolation/io-intensive-net-pinned-nocstate.json` and appears in `plots/isolation/`.

Isolation is not complete. Per-CPU kernel threads, interrupts and the ext4 journal thread can still run on an isolated CPU. Production systems usually combine a cpuset partition with `isolcpus=`, `nohz_full=` and interrupt affinity. For this workload the cpuset partition alone was enough to bring the wait for a CPU back to the idle level.

## Additional tasks

### 1. Invariant checks (`test.sh`)

#### What it does

`test.sh` checks that every observer trace is internally consistent. On each interval sample it requires that (a) the five histogram buckets add up to `syscall_count` and (b) `start_failures` is 0. It also requires (d) that every non-empty line is a valid JSON object. Any of these makes the file FAIL and the script exit with code 1. Rule (c), `unmatched_exits > 0` after the first active sample, is only a WARN: new threads and child processes can also exit syscalls they never entered under the observer. Alert lines only need to be valid JSON.

#### How it was measured

`./test.sh` with no arguments reads `results/*.json`, and a file without interval samples fails there. Paths given as arguments are searched recursively, and files in another format are skipped. We ran it on the 18 top-level files and on `results/isolation/` and `results/experiments/`. To check that it really catches errors, we also ran it on synthetic files, one per rule.

#### Example output

```text
$ ./test.sh
PASS results/cpu-intensive-net-consumer.json (15 samples)
...
PASS results/market-data-unix-producer.json (6 samples)

18 passed, 0 warnings, 0 failed, 0 skipped

$ ./test.sh results/isolation results/experiments
...
PASS results/experiments/e1-io-net-alerts.json (47 samples, 10000 alerts)
PASS results/experiments/e3-observer.json (18 samples)

7 passed, 0 warnings, 0 failed, 0 skipped
```

The synthetic files produced one line per rule:

```text
FAIL a-hist.json (2 samples)
     line 2: (a) histogram sum 3 != syscall_count 4
FAIL b-start.json (1 samples)
     line 1: (b) start_failures = 2
WARN c-late-unmatched.json (3 samples)
     line 3: (c) unmatched_exits = 1 after the first active sample
FAIL d-invalid.json (1 samples)
     line 2: (d) invalid JSON: Expecting property name enclosed in double quotes
```

#### What it shows

All 25 recorded traces (666 interval samples and 10,000 alerts) pass, and none produces a warning. The observer never lost an entry timestamp, since `start_failures` is 0 everywhere. Every completed call landed in exactly one histogram bucket. Each trace has exactly one unmatched exit (25 in total), always in the first active sample: the call that was already running when the observer attached.

### 2. Comparison with existing tools

#### What it does

`run_tool_compare.sh` counts the syscalls of one consumer with four tools: our observer, `strace -c -f`, `perf trace -s` and `bpftrace`. All of them attach to the consumer's PID while the wrapper sleeps, before it execs the consumer binary. The scenarios are market-data/unix and cpu-intensive/net, the latter being the same scenario as Bogdan's E3.

E3 (`results/experiments/e3-*`, described in `results/experiments/README.md`) ran the observer and `bpftrace` (exits only) on the same run and `strace -f -c` on a separate run that launched the consumer itself. We added `perf trace`, attached `strace` to the same PID as the other tools so the counts describe the same run, counted `sys_enter` as well as `sys_exit` in `bpftrace`, and added the market-data/unix scenario.

#### How it was measured

`perf trace` records no events while our observer is loaded. We checked this with one tool next to `perf trace` at a time: alone, with `strace` and with `bpftrace` it counted 195 calls of a test process, but with the observer it counted 0. We have not found which observer program causes this. Each scenario therefore runs twice, with `bpftrace` in both runs as the common reference:

- run A: observer, `strace` and `bpftrace`;
- run B: `perf trace` and `bpftrace`.

The script saves the output in `results/tools/` and prints the totals. The runs quoted here are kept in `artifacts/tool-compare/`, which no script writes to, so rerunning the comparison or `run.sh` cannot overwrite them. We then compared the counts per syscall.

#### Example output

```text
$ ./run_tool_compare.sh
--- cpu-intensive-net
  observer              10047  run A, + 1 unmatched exit(s)
  strace -c -f          10048  run A
  perf trace -s         10047  run B
  bpftrace, run A       10048  exits (10048 enters)
  bpftrace, run B       10048  exits (10048 enters)
--- market-data-unix
  observer                147  run A, + 1 unmatched exit(s)
  strace -c -f            148  run A
  perf trace -s           147  run B
  bpftrace, run A         148  exits (148 enters)
  bpftrace, run B         148  exits (148 enters)
```

| Tool | market-data/unix | cpu-intensive/net | Why it differs from 148 / 10,048 exits |
| --- | ---: | ---: | --- |
| `bpftrace` (exits, both runs) | 148 | 10,048 | Reference: every `sys_exit` of the process |
| `strace -c -f` | 148 | 10,048 | Same as the reference. It names `rt_sigreturn`, which the kernel reports with number -1 at exit |
| observer | 147 + 1 unmatched | 10,047 + 1 unmatched | The first `wait4` of the wrapper started before the observer attached, so it has no entry timestamp and counts as `unmatched_exits` |
| `perf trace -s` | 147 | 10,047 | Leaves out the exit numbered -1 (`rt_sigreturn`) |

Only three syscalls differ between the tools, and the differences are identical in both scenarios:

| Syscall | observer | `strace` | `bpftrace` A / B | `perf trace` |
| --- | ---: | ---: | ---: | ---: |
| `wait4` | 1 | 2 | 2 / 2 | 2 |
| `rt_sigreturn` | – | 1 | – | 0 |
| number -1 | – | – | 1 / 1 | – |

#### What it shows

On an identical run, the observer's count matches the established tools exactly once its one unmatched exit is added back. The two runs give exactly the same `bpftrace` totals, so the deterministic workloads also make separate runs comparable. The remaining differences come from what each tool can attribute, not from lost events:

- **The call in progress at attach.** The wrapper's `wait4` started before the observer attached. The observer counts it separately as an unmatched exit instead of guessing its duration.
- **`rt_sigreturn`.** The kernel reports it with number -1 at exit. Only `strace`, which decodes the call at entry, can name it. The observer counts it in `syscall_count` (10,047, while the per-syscall breakdown sums to 10,046) but leaves it out of `syscalls`. `perf trace` drops it completely.
- **`exit_group`.** It never returns, so it has an enter and no exit. That is why `bpftrace` sees as many enters as exits: the missing enter of the first `wait4` and the extra enter of `exit_group` cancel out.

The second `wait4` of the wrapper returns `ECHILD` (1 error in both `strace` and `perf trace`). It is part of the workload, not an effect of attaching `strace`. E3's separate `strace` run counted 10,039 calls because `strace` launched the consumer directly, without the `bash` wrapper.

### 3. Per-syscall breakdown and command-line options

**What it does.** Each sample has a `syscalls` object with the number of completed calls per syscall number in the interval (only non-zero entries). The observer takes `-i <ms>` (sampling interval, default 1,000), `-o <file>` (write JSON to a file instead of stdout), `-t <µs>` (alert threshold, off by default) and `-h`. With only a PID it behaves as before, so `run.sh` is unchanged.

**How it was measured.** On every sample the sum of `syscalls` must equal `syscall_count`; `test.sh` checks this for all traces. With `-i 100` a cpu-intensive run gave samples 100–101 ms apart. Invalid arguments (`-i abc`, `-i 0`, `-t -5`, a missing PID, an unwritable `-o` path) exit with status 1 and a usage message.

**Example and what it shows.** `"syscall_count":989, ..., "syscalls":{"45":989}`: the CPU-intensive TCP consumer only calls `recvfrom`. On the last sample of a run the breakdown also explains the error that every trace has at exit: one `ioctl` (16) fails because stdout is `/dev/null`, not a terminal.

### 4. Latency alerts through a ring buffer

**What it does.** With `-t`, every syscall that lasts at least the threshold is sent to user space through a `BPF_MAP_TYPE_RINGBUF` (256 KiB) and printed as its own line, with its on-CPU / runnable / blocked split (see *Slow syscall alerts* above). Lost reservations are counted in `alerts_dropped`.

**How it was measured.** E1 (`results/experiments/e1-io-net-alerts.json`) ran the io-intensive TCP consumer with `-t 1000`.

**Example and what it shows.**

```json
{"event":"syscall_alert","syscall":74,"ret":0,"duration_ns":11099064,"syscall_time_ns":{"on_cpu":38604,"runnable":8369,"blocked":11052091}}
```

All 10,000 alerts are `fsync`: 10,000 of the 10,001 calls took over 1 ms (median 4.25 ms, p99 5.30 ms, maximum 11.10 ms), each about 99% blocked. Together they account for 42.88 s of the consumer's 42.89 s of blocked time, so the 1–10 ms peak in the io-intensive histogram is `fsync` and nothing else. No alert was dropped.

### 5. Context switches and CPU migrations

**What it does.** The `sched_switch` program counts every time a thread of the target leaves a CPU, and marks the switch involuntary when the thread was still runnable (preempted), the same rule the kernel uses for `nivcsw`. A `tp_btf/sched_migrate_task` program counts moves to another CPU.

**How it was measured.** The CPU-intensive TCP consumer ran once on an idle machine and once with two `yes` processes per CPU. For comparison only, a test script copied the kernel's own counters from `/proc/<pid>/sched` every 50 ms until the process exited; the observer itself does not read `/proc`.

| Run | Observer: voluntary / involuntary / migrations | Kernel: voluntary / involuntary / migrations |
| --- | ---: | ---: |
| idle | 471 / 36 / 31 | 471 / 37 / 32 |
| all CPUs busy | 3 / 8,807 / 74 | 3 / 8,803 / 74 |

The small differences come from the last `/proc` read happening up to 50 ms before exit. These runs used the observer just before the CPU-time change was merged into the same `sched_switch` program; the counting code is unchanged.

**What it shows.** On an idle machine the consumer gives up the CPU voluntarily, waiting in `recvfrom`. Under load almost every switch is a preemption, which matches the rise of runnable time in the noisy-neighbour experiment. In the final results the io-intensive consumers switch about 20,100 times, two per record (waiting for data and for `fsync`).

### 6. Latency Radar: a web dashboard

**What it does.** `dashboard/` holds a single HTML page (no external libraries) and a Python server that uses only the standard library. It replays any file in `results/` or follows the observer's `-o` file live. It shows syscalls per second, the latest on-CPU / runnable / blocked split, a heatmap of duration buckets over time, the alerts with the verdict of each slow call, time inside syscalls by state, and the most frequent syscalls, with a table view. The server only reads files under `results/` and the one `--live` file.

```bash
sudo ./bazel-bin/observer/observer -i 200 -t 1000 -o /tmp/live.json <PID>
python3 dashboard/server.py --live /tmp/live.json     # then open http://127.0.0.1:8000/
```

**How it was tested.** Replay of all 18 results and of E1; live mode on a recorded busy-CPU run written line by line, and on the main Chromium process (about 1,450 syscalls/s, nearly all of the time blocked in `ppoll` and `epoll_wait`, as expected for a mostly idle browser). A request for `../../../etc/passwd` returns 404.

**What it shows.** The io-intensive replay makes the `fsync` row of the heatmap stand out next to a 96–98% blocked split; in the busy-CPU run, alerts arrive marked "mostly runnable".

## Reproducing an experiment

Use Linux with kernel BTF and eBPF tracing support, a C toolchain, Clang with BPF support, bpftool, libbpf development files and Bazel (version 9.3.3 in `.bazelversion`). Plotting requires Python 3 and Matplotlib. Run these commands from the repository root. Preserve previous results before repeating a scenario because the script overwrites its output.

`./build_and_run.sh` does everything in one step. It checks the toolchain, builds, runs all 18 scenarios with `run.sh`, checks the traces with `test.sh` and draws `plots/`. `--quick` runs only the six market-data scenarios. `--compare` adds the tool comparison, written to `results/tools/`. `--build-only` builds and checks the existing results without sudo. It exits with a non-zero code if any step fails. No script writes to `artifacts/`: the submitted traces are in `artifacts/results-final/`, their charts in `artifacts/plots-final/` and the tool comparison in `artifacts/tool-compare/`. The committed `results/*.json` can be restored after a run with `git checkout -- results/`.

Plots are optional. The charts for the submitted set are already committed in `artifacts/plots-final/`, and the numbers in this report come from the traces in `artifacts/`, so nothing has to be plotted to check them. To regenerate the charts in `plots/`, run `sudo apt install -y python3-matplotlib`, or let `build_and_run.sh` create a local `.venv` automatically (needs internet and `python3-venv`).

```bash
bazel build //...
sudo -v
./run.sh market-data unix
./run.sh io-intensive net producer
python3 plot_results.py results plots
```

The arguments are workload, transport and optional role. The role defaults to `consumer`. The script builds all targets, enters the variant directory for relative input paths and launches two delayed wrappers half a second apart. Each sleeps five seconds and uses `exec` to start its binary with the same PID. This gives the observer time to attach. The script redirects workload stdout to /dev/null and saves observer output in `results/<workload>-<ipc>-<role>.json`.

The script waits for both processes, allows another 1.5 seconds for sampling and cleans up background jobs on exit. Initial samples may cover the wrapper and final samples may be idle. The script ignores workload wait failures, so check stderr and the output before accepting a run.

To watch an existing process, replace 12345 with its PID and stop with Ctrl-C.

```bash
sudo ./bazel-bin/observer/observer -i 250 -o sample.json 12345
```

### CPU pressure and plots

Run `./run_stress_bench.sh 4 120` to start four competing `yes` processes per scenario with a 120-second timeout. Defaults are one worker per available CPU and 120 seconds. The script runs all nine consumer combinations, temporarily saves existing baseline files, moves new measurements into `results/stress/`, restores the originals and generates `plots/stress/`. A timeout can leave partial data. The timeout includes the build and startup delays.

Run `./run_isolation_bench.sh [workload] [ipc] [hogs]` for the noisy-neighbour experiment. Defaults are `io-intensive net` and one `yes` process per CPU. It does the idle, stress, pinned and isolated runs, saves them to `results/isolation/`, prints the summary table and generates `plots/isolation/`. The isolated run needs cgroup v2 with the `cpuset` controller enabled at the root. The script creates `/sys/fs/cgroup/ebpf-isolated` for that run and removes it on exit, including after Ctrl-C. `run.sh` accepts the same settings through environment variables: `CONSUMER_CPUS` and `OTHER_CPUS` for `taskset` lists, `CONSUMER_CGROUP` for a cgroup the consumer is moved into, and `OUT` for the output file.

`plot_results.py` reads the selected folder and generates PNGs. Use `syscall_rate.png` and `syscall_total.png` to compare activity, then `top_syscalls.png` to identify frequent operations. Use `cpu_usage.png` for the CPU usage of the whole process over time, with the total CPU time in the legend. Check `duration_hist.png` for long calls and `syscall_states.png` and `syscall_time_over_time.png` for where time accumulated. Review `errors.png` for negative returns and tracking problems. Some plots depend on available fields.
