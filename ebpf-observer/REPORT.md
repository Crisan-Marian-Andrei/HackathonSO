# Tracing Linux system calls with eBPF

One result from the CPU tests looks odd at first. The UNIX socket consumer made just 56 system calls, while the TCP consumer made 10,047. Both were given the same job: receive integers and run Collatz on them. Why such a large difference?

The answer is in the receive loop. The UNIX version reads the values in batches before starting the calculations. The TCP version reads one value on each pass through the loop. If we only looked at the totals, it would be easy to give the socket type all the credit.

We used eBPF to see what happens inside these calls. We wanted to know three things about the monitored process: how many syscalls it makes, how much CPU time it burns, and how it is scheduled (context switches, migrations, time spent runnable or blocked). The distinction between *running*, *waiting for a CPU* and *blocked on a resource* turns out to matter most when the consumer writes to disk.

## What the observer reports

The observer attaches to one PID and prints one JSON line per sampling interval (default one second). Beyond the required syscall histogram, each line now carries CPU time, CPU utilization and scheduling counters, all collected with eBPF scheduling tracepoints.

| Field | Meaning | Source |
| --- | --- | --- |
| `syscall_count`, `syscall_duration_histogram` | completed calls and their duration buckets (`<10us`, `<100us`, `<1ms`, `<10ms`, `>=10ms`) | `raw_syscalls/sys_enter`, `sys_exit` |
| `syscalls` | per-syscall-number breakdown | `sys_exit` (`ctx->id`) |
| `syscall_errors` | calls returning a negative value | `sys_exit` (`ctx->ret`) |
| `syscall_time_ns` | time inside calls split into `on_cpu` / `runnable` / `blocked` | `sched_switch`, `sched_wakeup` |
| `cpu_time_ms` | cumulative CPU time of the whole process since attach | `sched_switch` |
| `cpu_percent` | `delta_cpu_time / delta_wall_time * 100` (100 = one full CPU) | computed in `main.c` |
| `context_switches`, `involuntary_switches` | times a target thread left a CPU; of which preempted while still runnable | `sched_switch` |
| `cpu_migrations` | times a target thread was moved to another CPU | `sched_migrate_task` |
| `unmatched_exits`, `start_failures`, `alerts_dropped` | observer self-diagnostics | internal |

### How the observer works

The introductory program in `example/` counts syscall entries for a PID. The main implementation in `observer/` pairs entries with exits and tracks scheduling events.

Bazel generates `vmlinux.h` from the running kernel's BTF at `/sys/kernel/btf/vmlinux`, clang compiles `observer.bpf.c` for the BPF target, and bpftool generates `observer.skel.h` so `main.c` can load, attach and read the maps through libbpf. The kernel and user sides share the statistics layout in `observer.h`.

### What happens during a blocking read

Suppose the consumer calls `read` on an empty socket. At `sys_enter`, the observer checks the thread group ID against the PID we selected and saves a monotonic timestamp in `syscall_start`, keyed by process and thread ID.

At first the consumer is running on a CPU. If it has to sleep until data arrives, `sched_switch` marks the beginning of its **blocked** time. Once the producer sends data and the kernel wakes the consumer, `sched_wakeup` starts the **runnable** timer: the data is ready, but another task may still be using the CPU. When the scheduler picks the consumer again, we resume counting **on-CPU** time. A thread preempted while it can still run goes straight to the runnable state. We keep these transitions in `st_threads`.

At `sys_exit`, we close the last interval, update the duration histogram, and count the call and any negative return value. Thread exit handlers clean up unfinished entries.

Each CPU has its own counters in a `PERCPU_ARRAY`. Once per interval the reader sums all CPUs and subtracts the previous totals. A read that blocks for three seconds appears in full in the sample where it finishes, which is why a one-second sample can hold several seconds of blocked time.

## Recorded measurements

These tables summarize the 18 files in `results/`, regenerated with the current observer. Each row sums all periodic samples from one file. State times are cumulative milliseconds. `CPU (ms)` is the final cumulative `cpu_time_ms`. The runner observes one role per execution, so consumers and producers come from separate captures. Early samples cover the five-second launch delay and are idle.

### Consumers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) | Ctx sw | Migr | CPU (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 48 | 1.45 | 0.11 | 2.73 | 3 | 1 | 2.7 |
| market-data | unix | 6 | 147 | 0.81 | 0.00 | 2.73 | 3 | 1 | 1.6 |
| market-data | net | 6 | 147 | 1.02 | 0.02 | 2.75 | 13 | 0 | 1.8 |
| cpu-intensive | shm | 80 | 48 | 0.80 | 0.06 | 2.59 | 253 | 69 | 74,304.7 |
| cpu-intensive | unix | 25 | 56 | 0.85 | 0.01 | 8,825.80 | 71 | 17 | 10,085.9 |
| cpu-intensive | net | 17 | 10,047 | 5.33 | 0.06 | 5.88 | 80 | 30 | 11,440.8 |
| io-intensive | shm | 49 | 30,042 | 585.52 | 57.58 | 42,299.04 | 20,300 | 1,042 | 741.1 |
| io-intensive | unix | 49 | 30,115 | 573.59 | 55.13 | 42,250.59 | 20,272 | 768 | 712.9 |
| io-intensive | net | 49 | 30,117 | 554.99 | 51.59 | 42,507.36 | 20,249 | 728 | 695.1 |

### Producers

| Workload | IPC | Samples | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) | Ctx sw | Migr | CPU (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| market-data | shm | 6 | 53 | 1.60 | 0.10 | 0.00 | 3 | 2 | 3.1 |
| market-data | unix | 6 | 157 | 0.81 | 0.04 | 505.95 | 4 | 2 | 1.6 |
| market-data | net | 6 | 156 | 1.23 | 0.00 | 503.45 | 3 | 2 | 2.2 |
| cpu-intensive | shm | 81 | 48 | 1.54 | 0.14 | 0.00 | 237 | 62 | 69,994.8 |
| cpu-intensive | unix | 25 | 62 | 1.13 | 0.02 | 504.81 | 124 | 73 | 8,818.2 |
| cpu-intensive | net | 16 | 10,051 | 5.98 | 0.07 | 501.79 | 36 | 7 | 9,546.1 |
| io-intensive | shm | 49 | 19,954 | 119.40 | 25.43 | 43,137.53 | 9,956 | 487 | 206.6 |
| io-intensive | unix | 49 | 10,145 | 19.40 | 0.49 | 42,806.48 | 61 | 31 | 33.8 |
| io-intensive | net | 49 | 10,144 | 8.91 | 0.06 | 506.29 | 8 | 4 | 18.4 |

The CPU column makes the CPU workload obvious. Its consumers spend between 10 and 74 seconds of CPU time, almost all of it in user space running Collatz, while their syscall time stays under a few milliseconds. The I/O workload is the opposite: little CPU time, tens of seconds blocked.

## The three questions, in short

The numbers come from the consumer files in `results/`; the sections below explain them.

**Which IPC mechanism makes the most system calls, and why?** The socket variants. Every message crosses the kernel: the consumer calls `recvfrom` once per record and the producer `sendto`. The market-data consumers made 147 calls over UNIX and TCP sockets (101 of them `recvfrom`) against 48 over shared memory, and the CPU-intensive TCP consumer made 10,047 calls for 10,000 values (10,001 `recvfrom`). The UNIX CPU variant reads the values in batches with `readv`, so it needs only 56 calls (10 `readv`). In io-intensive every IPC lands near 30,000 calls, because each record also costs a `write` and an `fsync` to the log, whatever the transport.

**Why does `shm` behave differently?** Once the region is mapped, records move through ordinary memory reads and writes, with no system call per message. The 48 calls of the shared-memory consumers are all start-up work (`mmap`, `rt_sigaction`, `openat`...). The kernel only appears again when one process has to wait for the other: the io-intensive shared-memory consumer replaces the 10,001 `recvfrom` of the socket versions with 9,926 `futex` calls on the process-shared mutex and condition variable.

**How does the histogram change between cpu-intensive and io-intensive?** In cpu-intensive almost every call is in the first bucket: 10,034 of the TCP consumer's 10,047 calls finish below 10 µs, because the data is already in the socket buffer when `recvfrom` runs and the time goes to Collatz in user space. The io-intensive consumers add a peak of about 10,000 calls in the 1–10 ms bucket, one per record. Those are the `fsync` calls (section 2 below), and they are why about 98.5% of the consumer's syscall time is spent blocked, waiting for the disk.

## Discussion

### Where did the I/O consumer spend 42 seconds?

Changing the transport made little difference to the I/O consumer. Across the three runs it blocked between 42.2 and 42.5 seconds and ran on a CPU for about half a second. The producer, however, splits by transport: with shared memory and UNIX sockets it blocked over 42 seconds, with TCP only half a second. The TCP send buffer let the producer finish pushing data while the consumer was still writing its log, so it rarely had to wait.

The per-syscall breakdown points straight at the log writer. The top three consumer syscalls are `write`, `recvfrom` (or `futex` for shm) and `fsync`, each about 10,000 calls. With `SYNC_INTERVAL` set to 1, every record triggers an `fsync`, and that is where the blocked time goes. The observer confirms this with alerts (see below) rather than guessing.

### Scheduling tells the two I/O cases apart

The new counters separate the io-intensive consumer from the cpu-intensive one even though totals alone would not. The I/O consumer records about 20,000 context switches per run: each `fsync` sleeps, so the thread leaves the CPU and comes back twenty thousand times. Almost none are involuntary (119-163 preemptions), because it gives up the CPU voluntarily by blocking. The cpu-intensive consumer is the reverse: 48-253 context switches, but almost all **involuntary** (it is compute-bound, so the scheduler preempts it on its timeslice), and `cpu_percent` pins at 100 for the whole run.

### Why the CPU results are hard to compare

The batching difference is visible in the source. In `cpu-intensive/unix-sock/consumer.c`, `recv_all_iov` runs before the Collatz loop. In `cpu-intensive/net-sock/consumer.c`, `recv_all` is inside it, one value per iteration, which is why the TCP consumer makes 10,047 calls and the UNIX one 56. The shared-memory version also changes the amount of work: 50,000 values with a batch of 5,000, versus 10,000 values and a batch of 3,000 for the sockets, which is why its capture spans 80 samples and shows 74 seconds of CPU time. Most of that computation is in user space, outside syscall intervals, which the low on-CPU syscall time confirms.

### What can we conclude from the market feed?

The shared-memory consumer made 48 calls against 147 for each socket consumer. Reading records from mapped memory saves trips into the kernel. The feed is short (six samples), so throughput is hard to judge from these runs; a longer feed timed end to end would separate IPC cost from application work.

### Slow syscall alerts

Alerts are off by default. With `-t 10000` the observer reserves a ring-buffer record for every call lasting at least 10 ms and prints a `syscall_alert` line with the syscall number, return value, total duration and the on-CPU/runnable/blocked split. `results/experiments/e1-io-net-alerts.json` shows the io-intensive consumer: the slow calls are `fsync`, and the breakdown attributes the duration to blocked time, confirming the disk is the bottleneck rather than CPU contention.

### Noisy neighbours and how to get rid of them

A trading process rarely has the machine to itself. When other processes keep the CPUs busy, a consumer whose data is ready still waits for a CPU. The observer reports this wait as **runnable** time. We ran the `io-intensive` TCP consumer four times with `./run_isolation_bench.sh`, changing only how it was started.

| Run | Setup | Calls | On CPU (ms) | Runnable (ms) | Blocked (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| idle | nothing else running | 30,117 | 407.46 | 42.21 | 28,269.83 |
| stress | 8 `yes` processes on any CPU | 30,117 | 230.64 | 547.73 | 24,960.32 |
| pinned | `yes`/producer/observer on CPUs 0-6, consumer on CPU 7 (`taskset`) | 30,245 | 248.12 | 522.44 | 24,712.57 |
| isolated | CPU 7 as an isolated cgroup v2 cpuset partition, `yes` unpinned | 30,117 | 167.36 | 15.65 | 23,799.35 |

**Stress.** Runnable time grew about thirteen times, from 42 ms to 548 ms. When the consumer wakes after a write, the CPUs are busy, so it waits in the run queue.

**Pinned.** The remedy most people try first barely helped (522 ms). `taskset` only restricts the processes we start; everything else on the desktop can still run anywhere, and it crowded onto CPU 7, the only core with spare capacity. Pinning did not remove the neighbours, it gathered them on the consumer's core.

**Isolated.** An isolated cpuset partition removes CPU 7 from every other cgroup, and the kernel stops balancing onto it. Runnable time fell to 15.65 ms, below even idle. The `yes` processes ran unpinned, exactly as in the stress run; the kernel kept them off CPU 7 without being asked.

We also tested a wrong explanation. A lone core falls into deep idle states, and waking it is counted as runnable time, so we disabled C-states on CPU 7 for a pinned run. Runnable time went *up*, from 522 ms to 1,372 ms, so C-states were not the cause. That trace is `results/isolation/io-intensive-net-pinned-nocstate.json`.

Isolation is not complete: per-CPU kernel threads, interrupts and the ext4 journal thread can still run on an isolated CPU. For this workload the cpuset partition alone brought the wait for a CPU back to the idle level.

### A comparison with existing tools

`results/experiments/` holds a side-by-side run of the observer, `strace -c`, `perf trace` and `bpftrace` on the same workload (`e3-*`). The observer's per-syscall counts and the strace summary agree on the dominant calls, which cross-checks that our entry/exit matching is correct, while the observer adds the scheduling and CPU dimensions those tools do not give per process in one pass.

## Additional tasks

Each feature: what it does, how it was measured, an example of output and what it shows.

### 1. Per-syscall breakdown and command-line options

**What it does.** Each sample has a `syscalls` object with the number of completed calls per syscall number in the interval (only non-zero entries). The observer takes `-i <ms>` (sampling interval, default 1,000), `-o <file>` (write JSON to a file instead of stdout), `-t <µs>` (alert threshold, off by default) and `-h`. With only a PID it behaves as before, so `run.sh` is unchanged.

**How it was measured.** On every sample the sum of `syscalls` must equal `syscall_count` (one exit, `rt_sigreturn`, is reported by the kernel with number -1 and is left out of the breakdown). With `-i 100` a cpu-intensive run gave samples 100–101 ms apart. Invalid arguments (`-i abc`, `-i 0`, `-t -5`, a missing PID, an unwritable `-o` path) exit with status 1 and a usage message.

**Example and what it shows.** `"syscall_count":989, ..., "syscalls":{"45":989}`: the CPU-intensive TCP consumer only calls `recvfrom`. On the last sample of a run the breakdown also explains the one error every trace has at exit: an `ioctl` (16) fails because stdout is `/dev/null`, not a terminal.

### 2. Latency alerts through a ring buffer

**What it does.** With `-t`, every syscall lasting at least the threshold is sent to user space through a `BPF_MAP_TYPE_RINGBUF` (256 KiB) and printed as its own line, `"event":"syscall_alert"`, with its on-CPU / runnable / blocked split. Lost reservations are counted in `alerts_dropped`.

**How it was measured.** E1 (`results/experiments/e1-io-net-alerts.json`, described in `results/experiments/README.md`) ran the io-intensive TCP consumer with `-t 1000`.

**Example and what it shows.**

```json
{"event":"syscall_alert","syscall":74,"ret":0,"duration_ns":11099064,"syscall_time_ns":{"on_cpu":38604,"runnable":8369,"blocked":11052091}}
```

All 10,000 alerts are `fsync`: 10,000 of the 10,001 calls took over 1 ms (median 4.25 ms, p99 5.30 ms, maximum 11.10 ms), each about 99% blocked. Together they account for 42.88 s of the consumer's 42.89 s of blocked time, so the 1–10 ms peak in the io-intensive histogram is `fsync` and nothing else. No alert was dropped.

### 3. Context switches and CPU migrations

**What it does.** The `sched_switch` program counts every time a thread of the target leaves a CPU and marks the switch involuntary when the thread was still runnable (preempted), the same rule the kernel uses for `nivcsw`. A `tp_btf/sched_migrate_task` program counts moves to another CPU.

**How it was measured.** The CPU-intensive TCP consumer ran once on an idle machine and once with two `yes` processes per CPU. For comparison only, a test script copied the kernel's own counters from `/proc/<pid>/sched` every 50 ms until the process exited; the observer itself does not read `/proc`.

| Run | Observer: voluntary / involuntary / migrations | Kernel: voluntary / involuntary / migrations |
| --- | ---: | ---: |
| idle | 471 / 36 / 31 | 471 / 37 / 32 |
| all CPUs busy | 3 / 8,807 / 74 | 3 / 8,803 / 74 |

The small differences come from the last `/proc` read happening up to 50 ms before exit. These runs used the observer just before CPU time was added to the same `sched_switch` program; the counting code is unchanged.

**What it shows.** On an idle machine the consumer gives up the CPU voluntarily, waiting in `recvfrom`. Under load almost every switch is a preemption, which matches the rise of runnable time in the noisy-neighbour experiment. In `results/` the io-intensive consumers switch about 20,300 times, two per record (waiting for data and for `fsync`).

### 4. Latency Radar: a web dashboard

**What it does.** `dashboard/` holds a single HTML page (no external libraries) and a Python server that uses only the standard library. It replays any file in `results/` or follows the observer's `-o` file live, and shows syscalls per second, the latest on-CPU / runnable / blocked split, a heatmap of duration buckets over time, the alerts with the verdict of each slow call, time inside syscalls by state, the most frequent syscalls and a table view. The server only reads files under `results/` and the one `--live` file.

```bash
sudo ./bazel-bin/observer/observer -i 200 -t 1000 -o /tmp/live.json <PID>
python3 dashboard/server.py --live /tmp/live.json     # then open http://127.0.0.1:8000/
```

**How it was tested.** Replay of all 18 results and of E1; live mode on a recorded busy-CPU run written line by line and on the main Chromium process (about 1,450 syscalls/s, nearly all of the time blocked in `ppoll` and `epoll_wait`, as expected for a mostly idle browser). A request for `../../../etc/passwd` returns 404.

**What it shows.** The io-intensive replay makes the `fsync` row of the heatmap stand out next to a ~98% blocked split; in the busy-CPU run, alerts arrive marked "mostly runnable".

## Reproducing an experiment

Use Linux with kernel BTF and eBPF tracing, a C toolchain, clang with BPF support, bpftool, libbpf development files and Bazel (version in `.bazelversion`). Plotting needs Python 3 and Matplotlib. Run from the repository root; the script overwrites its output, so preserve previous results first.

`./build_and_run.sh` does everything in one step. It checks the toolchain, builds, runs all 18 scenarios with `run.sh`, checks the traces with `test.sh` and draws `plots/`. `--quick` runs only the six market-data scenarios. `--compare` adds the tool comparison, written to `results/tools/`. `--build-only` builds and checks the existing results without sudo. It exits with a non-zero code if any step fails. No script writes to `artifacts/`: the submitted traces are in `artifacts/results-final/`, their charts in `artifacts/plots-final/` and the tool comparison in `artifacts/tool-compare/`. The committed `results/*.json` can be restored after a run with `git checkout -- results/`.

Plots are optional. The charts for the submitted set are already committed in `artifacts/plots-final/`, and the numbers in this report come from the traces in `artifacts/`, so nothing has to be plotted to check them. To regenerate the charts in `plots/`, run `sudo apt install -y python3-matplotlib`, or let `build_and_run.sh` create a local `.venv` automatically (needs internet and `python3-venv`).

```bash
bazel build //...
sudo -v
./run.sh market-data unix
./run.sh io-intensive net producer
python3 plot_results.py results plots
```

The arguments are workload, transport and optional role (default `consumer`). The script builds all targets, enters the variant directory for relative input paths, and launches two delayed wrappers that `exec` their binaries so the observer attaches to a stable PID.

To regenerate all 18 result files:

```bash
for w in market-data cpu-intensive io-intensive; do
  for ipc in shm unix net; do
    for r in consumer producer; do ./run.sh "$w" "$ipc" "$r"; done
  done
done
python3 plot_results.py results plots
```

To watch an existing process, replace 12345 with its PID and stop with Ctrl-C:

```bash
sudo ./bazel-bin/observer/observer -i 250 -o sample.json 12345
```

### Plots

`plot_results.py` reads a results folder and writes PNGs:

* `syscall_rate.png`, `syscall_total.png` -- syscall activity over time and in total
* `top_syscalls.png` -- the most frequent syscalls per scenario
* `duration_hist.png` -- how long calls take
* `syscall_states.png`, `syscall_time_over_time.png` -- on-CPU vs runnable vs blocked
* `cpu_usage.png` -- `cpu_percent` over time, total CPU time in the legend
* `scheduling.png` -- context switches, involuntary switches and CPU migrations per scenario
* `errors.png` -- syscall errors, unmatched exits and start failures

### Stress and isolation scripts

`./run_stress_bench.sh [workers] [timeout]` runs all nine consumer combinations under competing `yes` processes and writes `results/stress/` and `plots/stress/`.

`./run_isolation_bench.sh [workload] [ipc] [hogs]` runs the idle, stress, pinned and isolated cases, writes `results/isolation/`, prints the summary table and generates `plots/isolation/`. The isolated run needs cgroup v2 with the `cpuset` controller at the root; the script creates and removes `/sys/fs/cgroup/ebpf-isolated`.
