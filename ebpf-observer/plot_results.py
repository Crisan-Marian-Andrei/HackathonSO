import glob
import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


BUCKET_NAMES = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]


input_folder = "results"
output_folder = "plots"

if len(sys.argv) > 1:
    input_folder = sys.argv[1]
if len(sys.argv) > 2:
    output_folder = sys.argv[2]

os.makedirs(output_folder, exist_ok=True)


def read_samples(file_path):
    samples = []
    with open(file_path) as f:
        for line in f:
            line = line.strip()
            if line == "":
                continue
            try:
                sample = json.loads(line)
                samples.append(sample)
            except json.JSONDecodeError:
                pass
    return samples


scenarios = {}

file_paths = sorted(glob.glob(os.path.join(input_folder, "*.json")))
for file_path in file_paths:
    samples = read_samples(file_path)
    if len(samples) == 0:
        continue

    file_name = os.path.basename(file_path)
    scenario_name = file_name.replace(".json", "")

    scenarios[scenario_name] = samples

if len(scenarios) == 0:
    print(f"No samples found in {input_folder}/")
    sys.exit(1)

print(f"Loaded {len(scenarios)} scenarios: {', '.join(scenarios.keys())}")


plt.figure(figsize=(10, 5))

for scenario_name, samples in scenarios.items():
    start_time = samples[0]["timestamp"]

    times = []
    counts = []
    for sample in samples:
        times.append(sample["timestamp"] - start_time)
        counts.append(sample["syscall_count"])

    plt.plot(times, counts, marker="o", label=scenario_name)

plt.title("Syscall rate over time")
plt.xlabel("time (s)")
plt.ylabel("syscalls / s")
plt.yscale("symlog")
plt.legend(fontsize=7)
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(os.path.join(output_folder, "syscall_rate.png"), dpi=150)
plt.close()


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

    plt.title("Syscall duration distribution")
    plt.xlabel("% of syscalls")
    plt.legend(ncol=5, loc="lower center", bbox_to_anchor=(0.5, 1.0))
    plt.tight_layout()
    plt.savefig(os.path.join(output_folder, "duration_hist.png"), dpi=150)
    plt.close()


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


print(f"Done! The charts are in {output_folder}/:")
print("  - syscall_rate.png   (syscalls per second over time)")
print("  - duration_hist.png  (how long syscalls take)")
print("  - syscall_total.png  (total syscalls per scenario)")
