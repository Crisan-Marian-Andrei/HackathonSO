#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)
#
# Optional environment (CPU pinning with taskset, workloads are unchanged):
#   CONSUMER_CPUS  CPU list for the consumer, e.g. 7
#   OTHER_CPUS     CPU list for the producer and the observer, e.g. 0-6
#   CONSUMER_CGROUP  cgroup v2 directory the consumer is moved into, e.g. an
#                    isolated cpuset partition (see run_isolation_bench.sh)
#   OUT            output file instead of the default path above

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
out=${OUT:-$root/results/$workload-$ipc-$role.json}
mkdir -p "$(dirname "$out")"

# taskset execs the binary, so the PID the observer watches stays the same.
consumer_pin=()
other_pin=()
[ -n "${CONSUMER_CPUS:-}" ] && consumer_pin=(taskset -c "$CONSUMER_CPUS")
[ -n "${OTHER_CPUS:-}" ] && other_pin=(taskset -c "$OTHER_CPUS")

pids=()
cleanup() {
	kill "${pids[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
}
trap cleanup EXIT

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

bash -c 'sleep 5; exec "$@"' _ "${other_pin[@]}" "$bin/$workload/$prefix-$ipc-producer" >/dev/null &
producer=$!
pids+=("$producer")
sleep 0.5

bash -c 'sleep 5; exec "$@"' _ "${consumer_pin[@]}" "$bin/$workload/$prefix-$ipc-consumer" >/dev/null &
consumer=$!
pids+=("$consumer")
# Moved while the wrapper sleeps; the consumer binary inherits the cgroup.
if [ -n "${CONSUMER_CGROUP:-}" ]; then
	echo "$consumer" | $sudo tee "$CONSUMER_CGROUP/cgroup.procs" >/dev/null
fi

target=$producer
[ "$role" = consumer ] && target=$consumer

$sudo "${other_pin[@]}" "$bin/observer/observer" "$target" >"$out" &
pids+=("$!")

wait "$consumer" "$producer" || true
# Let the observer emit the last interval.
sleep 1.5

echo "Observer output: $out ($(wc -l <"$out") samples)"
