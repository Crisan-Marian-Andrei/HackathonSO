#!/bin/bash
# "Noisy neighbours" experiment: does pinning the consumer to its own core fix
# the runnable time caused by CPU hogs?
#
# Usage: ./run_isolation_bench.sh [workload] [ipc] [hogs]
#   defaults: io-intensive net, hogs = number of CPUs
#
# Four consumer runs, workloads unchanged (taskset only starts them):
#   idle    nothing else running
#   stress  <hogs> `yes` processes on every CPU
#   pinned  same hogs, but restricted to CPUs 0..N-2 together with the
#           producer and the observer; the consumer gets CPU N-1 to itself
#           (taskset only restricts our processes: the rest of the system
#           still moves onto the one free core)
#   isolated
#           real isolation: CPU N-1 becomes an isolated cgroup v2 cpuset
#           partition holding only the consumer, so the kernel keeps every
#           other process off it; hogs run unpinned like in 'stress';
#           the partition is removed on exit
#
# Output: results/isolation/<workload>-<ipc>-<run>.json
#         plots/isolation/ and a summary table on stdout

set -uo pipefail

workload=${1:-io-intensive}
ipc=${2:-net}
ncpu=$(nproc)
hogs=${3:-$ncpu}

[ "$ncpu" -ge 2 ] || {
	echo "need at least 2 CPUs" >&2
	exit 1
}

cd "$(dirname "$0")"

free_cpu=$((ncpu - 1))
busy_cpus=0-$((ncpu - 2))
outdir=results/isolation
mkdir -p $outdir plots/isolation

echo "workload: $workload/$ipc, hogs: $hogs, consumer core for 'pinned': $free_cpu, others: $busy_cpus"

sudo -v || exit 1
while true; do
	sudo -n true
	sleep 60
done 2>/dev/null &
keepalive=$!

cgroot=/sys/fs/cgroup
cg=$cgroot/ebpf-isolated
isolate_off() {
	[ -d $cg ] || return 0
	local p
	for p in $(cat $cg/cgroup.procs); do
		echo "$p" | sudo tee $cgroot/cgroup.procs >/dev/null
	done
	echo member | sudo tee $cg/cpuset.cpus.partition >/dev/null
	sudo rmdir $cg
}
isolate_on() {
	isolate_off
	grep -qw cpuset $cgroot/cgroup.subtree_control || {
		echo "cpuset controller not enabled in $cgroot" >&2
		return 1
	}
	sudo mkdir $cg &&
		echo $free_cpu | sudo tee $cg/cpuset.cpus >/dev/null &&
		echo isolated | sudo tee $cg/cpuset.cpus.partition >/dev/null || return 1
	local part
	part=$(cat $cg/cpuset.cpus.partition)
	if [ "$part" != isolated ]; then
		echo "could not isolate CPU $free_cpu: $part" >&2
		isolate_off
		return 1
	fi
	echo "isolated CPUs: $(cat $cgroot/cpuset.cpus.isolated)," \
		"left for the rest of the system: $(cat $cgroot/cpuset.cpus.effective)"
}

hog_pids=()
start_hogs() { # $1: optional CPU list
	local pin=()
	[ -n "${1:-}" ] && pin=(taskset -c "$1")
	for ((k = 0; k < hogs; k++)); do
		"${pin[@]}" yes >/dev/null &
		hog_pids+=($!)
	done
}
stop_hogs() {
	if [ ${#hog_pids[@]} -gt 0 ]; then
		kill "${hog_pids[@]}" 2>/dev/null
		wait "${hog_pids[@]}" 2>/dev/null
	fi
	hog_pids=()
}
finish() {
	stop_hogs
	isolate_off
	kill $keepalive 2>/dev/null
}
trap finish EXIT

run() { # $1: scenario name, rest: env assignments for run.sh
	local name=$1
	shift
	echo
	echo "=== $name ==="
	env "$@" OUT="$PWD/$outdir/$workload-$ipc-$name.json" ./run.sh "$workload" "$ipc"
}

run idle

start_hogs
run stress
stop_hogs

start_hogs "$busy_cpus"
run pinned CONSUMER_CPUS=$free_cpu OTHER_CPUS=$busy_cpus
stop_hogs

echo
if isolate_on; then
	start_hogs
	run isolated CONSUMER_CGROUP=$cg
	stop_hogs
	isolate_off
else
	echo "skipping the isolated run"
fi

echo
python3 - "$outdir" "$workload-$ipc" <<'EOF'
import json, sys
outdir, base = sys.argv[1:]
import os
print(f"{'run':<16} {'calls':>7} {'cpu ms':>9} {'on_cpu ms':>10} {'runnable ms':>12} {'blocked ms':>11}"
      f" {'runnable %':>11} {'runnable % of non-blocked':>26}")
for name in ("idle", "stress", "pinned", "isolated"):
    if not os.path.exists(f"{outdir}/{base}-{name}.json"):
        continue
    t = {"on_cpu": 0, "runnable": 0, "blocked": 0}
    calls = 0
    cpu_ms = None
    with open(f"{outdir}/{base}-{name}.json") as f:
        for line in f:
            d = json.loads(line)
            if "syscall_count" not in d:
                continue
            calls += d["syscall_count"]
            cpu_ms = d.get("cpu_time_ms", cpu_ms)
            for k in t:
                t[k] += d["syscall_time_ns"][k]
    total = sum(t.values()) or 1
    active = (t["on_cpu"] + t["runnable"]) or 1
    cpu = f"{cpu_ms:.2f}" if cpu_ms is not None else "-"
    print(f"{name:<16} {calls:>7} {cpu:>9} {t['on_cpu']/1e6:>10.2f} {t['runnable']/1e6:>12.2f}"
          f" {t['blocked']/1e6:>11.2f} {100*t['runnable']/total:>10.1f}%"
          f" {100*t['runnable']/active:>25.1f}%")
EOF

if python3 -c 'import matplotlib' 2>/dev/null; then
	python3 plot_results.py $outdir plots/isolation >/dev/null
	echo
	echo "plots: plots/isolation/"
else
	echo
	echo "matplotlib not installed, skipping plots"
fi
