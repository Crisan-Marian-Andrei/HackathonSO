import glob
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator


BUCKET_NAMES = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]
STATE_NAMES = ["on_cpu", "runnable", "blocked"]
STATE_COLORS = ["tab:green", "tab:orange", "tab:red"]

SYSCALL_NAMES = {
    0: "read", 1: "write", 2: "open", 3: "close", 7: "poll", 8: "lseek", 9: "mmap",
    10: "mprotect", 11: "munmap", 13: "rt_sigaction", 14: "rt_sigprocmask",
    17: "pread64", 18: "pwrite64", 19: "readv", 20: "writev", 23: "select",
    24: "sched_yield", 35: "nanosleep", 41: "socket", 42: "connect", 43: "accept",
    44: "sendto", 45: "recvfrom", 46: "sendmsg", 47: "recvmsg", 56: "clone",
    72: "fcntl", 73: "flock", 74: "fsync", 75: "fdatasync", 202: "futex",
    228: "clock_gettime", 230: "clock_nanosleep", 232: "epoll_wait", 257: "openat",
    270: "pselect6", 271: "ppoll", 281: "epoll_pwait", 288: "accept4",
    299: "recvmmsg", 307: "sendmmsg",
}

TOP_SYSCALLS = 8
LINE_STYLES = ["-", "--", "-.", ":"]
MARKERS = ["o", "s", "^", "D", "v", "x"]


input_folder = "results"
output_folder = "plots"

if len(sys.argv) > 1:
    input_folder = sys.argv[1]
if len(sys.argv) > 2:
    output_folder = sys.argv[2]

os.makedirs(output_folder, exist_ok=True)


def syscall_name(nr):
    nr = int(nr)
    if nr in SYSCALL_NAMES:
        return SYSCALL_NAMES[nr]
    return "sys_" + str(nr)


def read_file(file_path):
    samples = []
    with open(file_path) as f:
        for line in f:
            line = line.strip()
            if line == "":
                continue
            try:
                sample = json.loads(line)
            except json.JSONDecodeError:
                continue
            # alert lines (observer -t) are single events, not interval samples
            if "event" in sample:
                continue
            samples.append(sample)
    return samples


def per_second(value, sample):
    return value * 1000.0 / sample["interval_ms"]


scenarios = {}

file_paths = sorted(glob.glob(os.path.join(input_folder, "*.json")))
for file_path in file_paths:
    samples = read_file(file_path)
    if len(samples) == 0:
        continue

    file_name = os.path.basename(file_path)
    scenario_name = file_name.replace(".json", "")

    scenarios[scenario_name] = samples

if len(scenarios) == 0:
    print(f"No samples found in {input_folder}/")
    sys.exit(1)

print(f"Loaded {len(scenarios)} scenarios: {', '.join(scenarios.keys())}")

made_charts = []


plt.figure(figsize=(10, 5))

for k, (scenario_name, samples) in enumerate(scenarios.items()):
    start_time = samples[0]["timestamp_ms"]

    times = []
    rates = []
    for sample in samples:
        times.append((sample["timestamp_ms"] - start_time) / 1000.0)
        rates.append(per_second(sample["syscall_count"], sample))

    plt.plot(
        times,
        rates,
        linestyle=LINE_STYLES[k % len(LINE_STYLES)],
        marker=MARKERS[k % len(MARKERS)],
        markersize=4,
        alpha=0.75,
        label=scenario_name,
    )

plt.title("Syscall rate over time")
plt.xlabel("time (s)")
plt.ylabel("syscalls / s")
plt.yscale("symlog")
plt.legend(fontsize=7)
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(os.path.join(output_folder, "syscall_rate.png"), dpi=150)
plt.close()
made_charts.append("syscall_rate.png      (syscalls per second over time)")


scenario_names = []
bucket_percents = []

for scenario_name, samples in scenarios.items():
    bucket_totals = [0, 0, 0, 0, 0]
    for sample in samples:
        histogram = sample["syscall_duration_histogram"]
        for i in range(len(BUCKET_NAMES)):
            bucket_totals[i] += histogram[i]

    total = sum(bucket_totals)
    if total == 0:
        continue

    percents = []
    for count in bucket_totals:
        percents.append(100.0 * count / total)

    scenario_names.append(scenario_name)
    bucket_percents.append(percents)

if len(scenario_names) > 0:
    plt.figure(figsize=(10, 5 + 0.15 * len(scenario_names)))

    where_to_start = [0.0] * len(scenario_names)
    for i, bucket_name in enumerate(BUCKET_NAMES):
        values = []
        for percents in bucket_percents:
            values.append(percents[i])

        plt.barh(scenario_names, values, left=where_to_start, label=bucket_name)

        for j in range(len(where_to_start)):
            where_to_start[j] += values[j]

    plt.title("Syscall duration distribution", pad=25)
    plt.xlabel("% of syscalls")
    plt.xlim(0, 100)
    plt.legend(ncol=5, loc="lower center", bbox_to_anchor=(0.5, 1.0))
    plt.tight_layout()
    plt.savefig(os.path.join(output_folder, "duration_hist.png"), dpi=150)
    plt.close()
    made_charts.append("duration_hist.png     (how long syscalls take)")


names = []
totals = []
for scenario_name, samples in scenarios.items():
    total = 0
    for sample in samples:
        total += sample["syscall_count"]
    names.append(scenario_name)
    totals.append(total)

plt.figure(figsize=(10, 5 + 0.15 * len(names)))
plt.barh(names, totals)
plt.title("Total syscalls per scenario")
plt.xlabel("total syscalls")
plt.xscale("symlog")
plt.tight_layout()
plt.savefig(os.path.join(output_folder, "syscall_total.png"), dpi=150)
plt.close()
made_charts.append("syscall_total.png     (total syscalls per scenario)")


names = []
state_percents = []
state_totals_ms = []
for scenario_name, samples in scenarios.items():
    state_totals = [0, 0, 0]
    for sample in samples:
        for i, state in enumerate(STATE_NAMES):
            state_totals[i] += sample["syscall_time_ns"][state]

    total = sum(state_totals)
    if total == 0:
        continue

    percents = []
    for value in state_totals:
        percents.append(100.0 * value / total)

    names.append(scenario_name)
    state_percents.append(percents)
    state_totals_ms.append(total / 1e6)

if len(names) > 0:
    plt.figure(figsize=(10, 5 + 0.15 * len(names)))

    where_to_start = [0.0] * len(names)
    for i, state in enumerate(STATE_NAMES):
        values = []
        for percents in state_percents:
            values.append(percents[i])

        plt.barh(names, values, left=where_to_start, label=state, color=STATE_COLORS[i])

        for j in range(len(where_to_start)):
            where_to_start[j] += values[j]

    labels = []
    for j in range(len(names)):
        labels.append(f"{names[j]}\n({state_totals_ms[j]:.1f} ms total)")
    plt.yticks(range(len(names)), labels, fontsize=8)

    plt.title("Where syscall time goes (on-CPU / runnable / blocked)", pad=45)
    plt.xlabel("% of total syscall time")
    plt.xlim(0, 100)
    plt.legend(title="syscall state", ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.0))
    plt.tight_layout()
    plt.savefig(os.path.join(output_folder, "syscall_states.png"), dpi=150)
    plt.close()
    made_charts.append("syscall_states.png    (on-CPU vs runnable vs blocked time)")


names = []
for scenario_name, samples in scenarios.items():
    has_time = False
    for sample in samples:
        if sum(sample["syscall_time_ns"].values()) > 0:
            has_time = True
            break
    if has_time:
        names.append(scenario_name)

if len(names) > 0:
    fig, axes = plt.subplots(len(names), 1, figsize=(10, 3 * len(names)), squeeze=False)

    for k, scenario_name in enumerate(names):
        samples = scenarios[scenario_name]
        ax = axes[k][0]
        start_time = samples[0]["timestamp_ms"]

        times = []
        values = [[], [], []]
        for sample in samples:
            times.append((sample["timestamp_ms"] - start_time) / 1000.0)
            for i, state in enumerate(STATE_NAMES):
                ns = sample["syscall_time_ns"][state]
                values[i].append(per_second(ns, sample) / 1e6)

        ax.stackplot(times, values[0], values[1], values[2], labels=STATE_NAMES, colors=STATE_COLORS)
        ax.set_title(scenario_name, fontsize=9)
        ax.set_ylabel("ms / s")
        ax.grid(alpha=0.3)
        if k == 0:
            ax.legend(fontsize=7, loc="upper right")

    axes[-1][0].set_xlabel("time (s)")
    fig.suptitle("Syscall time per state over time")
    fig.tight_layout()
    fig.savefig(os.path.join(output_folder, "syscall_time_over_time.png"), dpi=150)
    plt.close(fig)
    made_charts.append("syscall_time_over_time.png (state breakdown over time)")


names = []
for scenario_name, samples in scenarios.items():
    for sample in samples:
        if "cpu_percent" in sample:
            names.append(scenario_name)
            break

if len(names) > 0:
    plt.figure(figsize=(10, 5))

    for k, scenario_name in enumerate(names):
        samples = scenarios[scenario_name]
        start_time = samples[0]["timestamp_ms"]

        times = []
        percents = []
        for sample in samples:
            if "cpu_percent" not in sample:
                continue
            times.append((sample["timestamp_ms"] - start_time) / 1000.0)
            percents.append(sample["cpu_percent"])

        cpu_ms = samples[-1].get("cpu_time_ms", 0)
        plt.plot(
            times,
            percents,
            linestyle=LINE_STYLES[k % len(LINE_STYLES)],
            marker=MARKERS[k % len(MARKERS)],
            markersize=4,
            alpha=0.75,
            label=f"{scenario_name} ({cpu_ms:.1f} ms CPU)",
        )

    plt.title("CPU usage over time (whole process, user + kernel)")
    plt.xlabel("time (s)")
    plt.ylabel("CPU %  (100 = one full CPU)")
    plt.ylim(bottom=0)
    plt.legend(fontsize=7)
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(output_folder, "cpu_usage.png"), dpi=150)
    plt.close()
    made_charts.append("cpu_usage.png         (CPU % over time, total CPU time in the legend)")


problem_fields = ["syscall_errors", "unmatched_exits", "start_failures"]
names = []
problem_totals = []
for scenario_name, samples in scenarios.items():
    totals = []
    for field in problem_fields:
        total = 0
        for sample in samples:
            total += sample.get(field, 0)
        totals.append(total)
    names.append(scenario_name)
    problem_totals.append(totals)

plt.figure(figsize=(10, 5 + 0.3 * len(names)))
bar_height = 0.8 / len(problem_fields)
for i, field in enumerate(problem_fields):
    positions = []
    values = []
    for j in range(len(names)):
        positions.append(j + i * bar_height)
        values.append(problem_totals[j][i])
    bars = plt.barh(positions, values, height=bar_height, label=field)
    plt.bar_label(bars, padding=2, fontsize=7)

middle = []
for j in range(len(names)):
    middle.append(j + bar_height * (len(problem_fields) - 1) / 2)
plt.yticks(middle, names)
plt.title("Errors and lost events per scenario")
plt.xlabel("total count")
plt.gca().xaxis.set_major_locator(MaxNLocator(integer=True))
max_problem = max([max(t) for t in problem_totals] + [1])
plt.xlim(0, max_problem * 1.12)
plt.legend(fontsize=7)
plt.tight_layout()
plt.savefig(os.path.join(output_folder, "errors.png"), dpi=150)
plt.close()
made_charts.append("errors.png            (syscall errors, unmatched exits, start failures)")


names = []
scheduling_totals = []
SCHED_FIELDS = ["context_switches", "involuntary_switches", "cpu_migrations"]
SCHED_LABELS = ["context switches", "involuntary (preempted)", "CPU migrations"]
for scenario_name, samples in scenarios.items():
    totals = [0, 0, 0]
    present = False
    for sample in samples:
        for i, field in enumerate(SCHED_FIELDS):
            if field in sample:
                present = True
                totals[i] += sample[field]
    if not present:
        continue
    names.append(scenario_name)
    scheduling_totals.append(totals)

if len(names) > 0:
    plt.figure(figsize=(10, 5 + 0.3 * len(names)))
    bar_height = 0.8 / len(SCHED_FIELDS)
    for i, label in enumerate(SCHED_LABELS):
        positions = []
        values = []
        for j in range(len(names)):
            positions.append(j + i * bar_height)
            values.append(scheduling_totals[j][i])
        bars = plt.barh(positions, values, height=bar_height, label=label)
        plt.bar_label(bars, padding=2, fontsize=7)

    middle = []
    for j in range(len(names)):
        middle.append(j + bar_height * (len(SCHED_FIELDS) - 1) / 2)
    plt.yticks(middle, names)
    plt.title("Scheduling activity per scenario")
    plt.xlabel("total count (summed over interval samples)")
    plt.xscale("symlog")
    plt.legend(fontsize=7)
    plt.tight_layout()
    plt.savefig(os.path.join(output_folder, "scheduling.png"), dpi=150)
    plt.close()
    made_charts.append(
        "scheduling.png        (context switches, involuntary, CPU migrations)"
    )


names = []
for scenario_name, samples in scenarios.items():
    for sample in samples:
        if len(sample["syscalls"]) > 0:
            names.append(scenario_name)
            break

if len(names) > 0:
    fig, axes = plt.subplots(len(names), 1, figsize=(10, 3 * len(names)), squeeze=False)

    for k, scenario_name in enumerate(names):
        counts = {}
        for sample in scenarios[scenario_name]:
            for nr, count in sample["syscalls"].items():
                if nr not in counts:
                    counts[nr] = 0
                counts[nr] += count

        sorted_items = sorted(counts.items(), key=lambda item: item[1], reverse=True)
        sorted_items = sorted_items[:TOP_SYSCALLS]

        labels = []
        values = []
        for nr, count in sorted_items:
            labels.append(syscall_name(nr))
            values.append(count)

        ax = axes[k][0]
        ax.barh(labels, values)
        ax.invert_yaxis()
        ax.set_title(scenario_name, fontsize=9)
        ax.set_xscale("symlog")

    axes[-1][0].set_xlabel("total calls")
    fig.suptitle(f"Top {TOP_SYSCALLS} syscalls per scenario")
    fig.tight_layout()
    fig.savefig(os.path.join(output_folder, "top_syscalls.png"), dpi=150)
    plt.close(fig)
    made_charts.append("top_syscalls.png      (most called syscalls)")


print(f"Done! The charts are in {output_folder}/:")
for chart in made_charts:
    print("  - " + chart)
