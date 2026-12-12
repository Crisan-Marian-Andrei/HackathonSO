#!/bin/bash
# Count the syscalls of a consumer with four tools: the observer,
# strace -c -f, perf trace -s and bpftrace. The tools attach to the PID while
# the wrapper sleeps, before it execs the consumer.
#
# perf trace records nothing while the observer is loaded, so each scenario
# runs twice, with bpftrace in both runs as the common reference:
#   run A  observer + strace + bpftrace
#   run B  perf trace + bpftrace
#
# Usage: ./run_tool_compare.sh [workload ipc] ...
#   default: market-data unix  cpu-intensive net
#
# Output: $OUTDIR (default results/tools)/<workload>-<ipc>-{observer.json,
#         strace.txt,bpftrace.txt} (run A), -{perf.txt,perf-bpftrace.txt}
#         (run B) and a comparison table on stdout.
#         The runs quoted in REPORT.md are kept in artifacts/tool-compare/,
#         which no script writes to.
# Needs strace, perf (Debian: linux-perf) and bpftrace.

set -uo pipefail

cd "$(dirname "$0")"
root=$PWD

missing=""
for tool in strace perf bpftrace; do
	command -v $tool >/dev/null || [ -x /usr/sbin/$tool ] || missing="$missing $tool"
done
if [ -n "$missing" ]; then
	echo "missing:$missing (Debian: sudo apt install strace linux-perf bpftrace)" >&2
	exit 1
fi

[ $# -eq 0 ] && set -- market-data unix cpu-intensive net
[ $(($# % 2)) -eq 0 ] || {
	echo "usage: $0 [workload ipc] ..." >&2
	exit 1
}

# Time for the four tools to attach before the consumer binary starts.
delay=10

sudo -v || exit 1
bazel build //... >/dev/null 2>&1 || {
	echo "bazel build failed" >&2
	exit 1
}

outdir=${OUTDIR:-$root/results/tools}
mkdir -p "$outdir"
bin=$root/bazel-bin

pids=()
cleanup() {
	[ ${#pids[@]} -gt 0 ] && sudo kill "${pids[@]}" 2>/dev/null
	wait 2>/dev/null
	pids=()
}
trap cleanup EXIT

run_one() { # $1 workload, $2 ipc, $3 A|B
	local workload=$1 ipc=$2 run=$3 prefix dir
	case $workload in
	market-data) prefix=md ;;
	cpu-intensive) prefix=cpuint ;;
	io-intensive) prefix=io ;;
	*) echo "unknown workload $workload" >&2; return 1 ;;
	esac
	case $ipc in
	shm) dir=shm ;;
	unix) dir=unix-sock ;;
	net) dir=net-sock ;;
	*) echo "unknown ipc $ipc" >&2; return 1 ;;
	esac

	local base=$outdir/$workload-$ipc
	echo
	echo "=== $workload $ipc, run $run ==="

	cd "$root/$workload/$dir" || return 1
	bash -c 'sleep 1; exec "$@"' _ "$bin/$workload/$prefix-$ipc-producer" >/dev/null &
	local producer=$!
	bash -c "sleep $delay; exec \"\$@\"" _ "$bin/$workload/$prefix-$ipc-consumer" >/dev/null &
	local consumer=$!
	cd "$root"

	local bt_out=$base-bpftrace.txt
	pids=()
	if [ "$run" = A ]; then
		sudo "$bin/observer/observer" -o "$base-observer.json" $consumer &
		pids+=($!)
		sudo strace -c -f -o "$base-strace.txt" -p $consumer 2>/dev/null &
		pids+=($!)
	else
		bt_out=$base-perf-bpftrace.txt
		sudo perf trace -s -p $consumer -o "$base-perf.txt" 2>/dev/null >/dev/null &
		pids+=($!)
	fi
	sudo bpftrace -q -o "$bt_out" -e "
tracepoint:raw_syscalls:sys_enter /pid == $consumer/ { @enter = count(); }
tracepoint:raw_syscalls:sys_exit /pid == $consumer/ { @exit = count(); @by_nr[args.id] = count(); }" &
	pids+=($!)

	wait $consumer $producer 2>/dev/null
	# Give the observer its last interval, then stop every tool with SIGINT:
	# each one prints its summary on the way out (some may already be gone).
	sleep 1.5
	sudo kill -INT "${pids[@]}" 2>/dev/null
	wait "${pids[@]}" 2>/dev/null
	pids=()
	sudo chown "$(id -u):$(id -g)" "$base"-* 2>/dev/null
	echo "consumer PID $consumer, files: $base-*"
}

while [ $# -gt 0 ]; do
	rm -f "$outdir/$1-$2"-*
	run_one "$1" "$2" A
	run_one "$1" "$2" B
	shift 2
done

echo
python3 -I - "$outdir" <<'EOF'
import glob
import json
import os
import re
import sys

outdir = sys.argv[1]


def observer(path):
    total = unmatched = 0
    by_nr = {}
    for line in open(path):
        d = json.loads(line)
        if "syscall_count" not in d:
            continue
        total += d["syscall_count"]
        unmatched += d["unmatched_exits"]
        for nr, c in d["syscalls"].items():
            by_nr[int(nr)] = by_nr.get(int(nr), 0) + c
    return total, unmatched, by_nr


def strace(path):
    total = 0
    by_name = {}
    for line in open(path):
        f = line.split()
        if len(f) >= 5 and f[-1] == "total":
            total = int(f[3])
        elif len(f) >= 5 and re.match(r"^[\d.]+$", f[0]) and f[-1] != "total":
            by_name[f[-1]] = int(f[3])
    return total, by_name


def perf(path):
    by_name = {}
    for line in open(path):
        f = line.split()
        if len(f) >= 3 and re.match(r"^[a-z_0-9]+$", f[0]) and f[1].isdigit() and f[0] != "syscall":
            by_name[f[0]] = by_name.get(f[0], 0) + int(f[1])
    return sum(by_name.values()), by_name


def bpftrace(path):
    enter = exit_ = 0
    by_nr = {}
    for line in open(path):
        m = re.match(r"@(\w+)(?:\[(-?\d+)\])?:\s*(\d+)", line.strip())
        if not m:
            continue
        name, key, val = m.group(1), m.group(2), int(m.group(3))
        if name == "enter":
            enter = val
        elif name == "exit":
            exit_ = val
        elif name == "by_nr":
            by_nr[int(key)] = val
    return enter, exit_, by_nr


for obs_path in sorted(glob.glob(os.path.join(outdir, "*-observer.json"))):
    base = obs_path[: -len("-observer.json")]
    name = os.path.basename(base)
    print(f"--- {name}")
    rows = []
    try:
        t, u, _ = observer(obs_path)
        rows.append(("observer", t, f"run A, + {u} unmatched exit(s)"))
    except Exception as e:
        rows.append(("observer", None, f"error: {e}"))
    for tool, fn in (("strace -c -f", strace), ("perf trace -s", perf)):
        ext = "strace.txt" if tool.startswith("strace") else "perf.txt"
        try:
            t, _ = fn(f"{base}-{ext}")
            rows.append((tool, t, "run A" if tool.startswith("strace") else "run B"))
        except Exception as e:
            rows.append((tool, None, f"error: {e}"))
    for label, ext in (("bpftrace, run A", "bpftrace.txt"), ("bpftrace, run B", "perf-bpftrace.txt")):
        try:
            en, ex, _ = bpftrace(f"{base}-{ext}")
            rows.append((label, ex, f"exits ({en} enters)"))
        except Exception as e:
            rows.append((label, None, f"error: {e}"))
    for tool, t, note in rows:
        print(f"  {tool:<18} {t if t is not None else '-':>8}  {note}")
EOF
