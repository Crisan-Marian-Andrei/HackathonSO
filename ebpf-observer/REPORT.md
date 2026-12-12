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

These tables summarize the 18 files in `results/` at revision `748fa7d`. Each row sums all periodic samples from one file. State times are cumulative milliseconds rounded to two decimals. Sample counts include startup and idle intervals. The runner observes one role per execution, so the two tables represent separate captures. No stress files were available for a controlled comparison.

### Consumers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 48 | 1.32 | 0.03 | 2.75 |
| market-data | unix | 6 | 147 | 1.43 | 0.03 | 2.75 |
| market-data | net | 6 | 147 | 2.27 | 0.10 | 3.00 |
| cpu-intensive | shm | 137 | 48 | 0.99 | 0.00 | 2.59 |
| cpu-intensive | unix | 38 | 56 | 1.65 | 0.08 | 14,696.73 |
| cpu-intensive | net | 24 | 10,047 | 8.11 | 0.12 | 3.63 |
| io-intensive | shm | 50 | 30,035 | 621.82 | 58.75 | 43,577.72 |
| io-intensive | unix | 50 | 30,115 | 655.37 | 57.55 | 43,162.40 |
| io-intensive | net | 50 | 30,117 | 621.20 | 56.18 | 42,965.47 |

### Producers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 53 | 1.41 | 0.18 | 0.00 |
| market-data | unix | 6 | 157 | 1.63 | 0.14 | 503.86 |
| market-data | net | 6 | 156 | 1.91 | 0.03 | 506.25 |
| cpu-intensive | shm | 139 | 48 | 0.88 | 0.03 | 0.00 |
| cpu-intensive | unix | 38 | 62 | 1.94 | 0.14 | 502.51 |
| cpu-intensive | net | 24 | 10,051 | 12.55 | 0.00 | 502.83 |
| io-intensive | shm | 50 | 19,955 | 135.11 | 32.15 | 43,649.99 |
| io-intensive | unix | 50 | 10,145 | 22.09 | 0.47 | 43,711.40 |
| io-intensive | net | 50 | 10,144 | 9.35 | 0.17 | 504.72 |

## Discussion

### Where did the I/O consumer spend 43 seconds?

Changing the transport made surprisingly little difference to the I/O consumer. Across the three runs, it spent between 43.0 and 43.6 seconds blocked in the kernel. It spent less than a second actually running inside system calls in each run.

The first place we would look is the log writer. With `SYNC_INTERVAL` set to 1, every log entry triggers an `fsync`. All three versions pay that cost. To find out how much of the wait belongs to `fsync`, we could enable alerts and inspect the syscall numbers on the slowest calls. The summary files group all blocked time together.

The producer tells a different story. With TCP it spent about half a second blocked. With shared memory and UNIX sockets it spent over 43 seconds blocked. One possible explanation is that the TCP buffers held enough data for the producer to finish sending while the consumer was still writing its log. To check that explanation, we would need to see which calls stalled on the producer side.

### Why the CPU results are hard to compare

The batching difference from the opening example is visible in `cpu-intensive/unix-sock/consumer.c`. The call to `recv_all_iov` comes before the Collatz loop. In `cpu-intensive/net-sock/consumer.c`, the call to `recv_all` is inside it. This also changes when the consumer can start computing.

The shared-memory version changes the amount of work as well. It uses 50,000 values and a Collatz batch size of 5,000. Both socket versions use 10,000 values and a batch size of 3,000. Most of that computation happens in user space, outside the intervals we measure. This explains how the shared-memory capture can span 137 samples and still show less than a millisecond of on-CPU syscall time.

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
PASS results/cpu-intensive-net-consumer.json (24 samples)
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

All 25 recorded traces (962 interval samples and 10,000 alerts) pass, and none produces a warning. The observer never lost an entry timestamp, since `start_failures` is 0 everywhere. Every completed call landed in exactly one histogram bucket. Each trace has exactly one unmatched exit (25 in total), always in the first active sample: the call that was already running when the observer attached.

### 2. Comparison with existing tools

#### What it does

`run_tool_compare.sh` counts the syscalls of one consumer with four tools: our observer, `strace -c -f`, `perf trace -s` and `bpftrace`. All of them attach to the consumer's PID while the wrapper sleeps, before it execs the consumer binary. The scenarios are market-data/unix and cpu-intensive/net, the latter being the same scenario as Bogdan's E3.

E3 (`results/experiments/e3-*`, described in `results/experiments/README.md`) ran the observer and `bpftrace` (exits only) on the same run and `strace -f -c` on a separate run that launched the consumer itself. We added `perf trace`, attached `strace` to the same PID as the other tools so the counts describe the same run, counted `sys_enter` as well as `sys_exit` in `bpftrace`, and added the market-data/unix scenario.

#### How it was measured

`perf trace` records no events while our observer is loaded. We checked this with one tool next to `perf trace` at a time: alone, with `strace` and with `bpftrace` it counted 195 calls of a test process, but with the observer it counted 0. We have not found which observer program causes this. Each scenario therefore runs twice, with `bpftrace` in both runs as the common reference:

- run A: observer, `strace` and `bpftrace`;
- run B: `perf trace` and `bpftrace`.

The script saves the output in `results/tools/` and prints the totals. We then compared the counts per syscall.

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

## Reproducing an experiment

Use Linux with kernel BTF and eBPF tracing support, a C toolchain, Clang with BPF support, bpftool, libbpf development files and Bazel (version 9.3.3 in `.bazelversion`). Plotting requires Python 3 and Matplotlib. Run these commands from the repository root. Preserve previous results before repeating a scenario because the script overwrites its output.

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
