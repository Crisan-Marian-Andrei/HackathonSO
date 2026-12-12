#!/bin/bash
# Build everything and run the experiments end to end.
#
# Usage: ./build_and_run.sh [--quick] [--compare] [--build-only]
#   (none)        build, run all 18 workload/IPC/role scenarios with run.sh,
#                 check the traces with test.sh and draw plots/
#   --quick       only the 6 market-data scenarios (about a minute)
#   --compare     also run the tool comparison (observer, strace, perf trace,
#                 bpftrace) into results/tools/
#   --build-only  build and run test.sh on the existing results, no sudo
#
# run.sh overwrites results/<workload>-<ipc>-<role>.json (the committed
# copies come back with: git checkout -- results/). The comparison runs
# quoted in REPORT.md live in artifacts/tool-compare/, which nothing here
# writes to.

set -uo pipefail

quick=0 compare=0 build_only=0
for arg in "$@"; do
	case $arg in
	--quick) quick=1 ;;
	--compare) compare=1 ;;
	--build-only) build_only=1 ;;
	-h | --help)
		sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "unknown option: $arg (see --help)" >&2
		exit 1
		;;
	esac
done

cd "$(dirname "$0")" || exit 1

step() { printf '\n==> %s\n' "$*"; }

step "checking the toolchain"
missing=""
for tool in bazel clang python3; do
	command -v $tool >/dev/null || missing="$missing $tool"
done
command -v bpftool >/dev/null || [ -x /usr/sbin/bpftool ] || missing="$missing bpftool"
[ -r /sys/kernel/btf/vmlinux ] || missing="$missing kernel-BTF(/sys/kernel/btf/vmlinux)"
if [ -n "$missing" ]; then
	echo "missing:$missing (see 'Reproducing an experiment' in REPORT.md)" >&2
	exit 1
fi
echo "ok"

step "building (bazel build //...)"
bazel build //... || {
	echo "build failed" >&2
	exit 1
}

failed=""
if [ $build_only -eq 0 ]; then
	step "sudo for the observer"
	sudo -v || exit 1
	while true; do
		sudo -n true
		sleep 60
	done 2>/dev/null &
	keepalive=$!
	trap 'kill $keepalive 2>/dev/null' EXIT

	workloads="market-data cpu-intensive io-intensive"
	[ $quick -eq 1 ] && workloads=market-data
	for w in $workloads; do
		for i in shm unix net; do
			for role in consumer producer; do
				step "run.sh $w $i $role"
				./run.sh "$w" "$i" "$role" || failed="$failed $w-$i-$role"
			done
		done
	done

	if [ $compare -eq 1 ]; then
		step "tool comparison (results/tools/)"
		./run_tool_compare.sh || failed="$failed tool-compare"
	fi
fi

step "checking the traces (test.sh)"
./test.sh || failed="$failed test.sh"
if [ $compare -eq 1 ] && [ -d results/tools ]; then
	./test.sh results/tools || failed="$failed test.sh-tools"
fi

step "plots"
py=""
for candidate in python3 .venv/bin/python; do
	if [ -x "$(command -v $candidate)" ] && $candidate -c 'import matplotlib' 2>/dev/null; then
		py=$candidate
		break
	fi
done
if [ -z "$py" ]; then
	echo "no python with matplotlib, trying a local .venv"
	if python3 -m venv .venv >/dev/null 2>&1 &&
		.venv/bin/pip install -q matplotlib >/dev/null 2>&1 &&
		.venv/bin/python -c 'import matplotlib' 2>/dev/null; then
		py=.venv/bin/python
	fi
fi
if [ -n "$py" ]; then
	$py plot_results.py results plots || failed="$failed plots"
else
	echo "matplotlib not found, skipping (pip install matplotlib)"
fi

echo
if [ -n "$failed" ]; then
	echo "FAILED:$failed"
	exit 1
fi
echo "all steps passed"
