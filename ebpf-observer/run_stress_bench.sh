#!/bin/bash

hogs=${1:-$(nproc)}
max_time=${2:-120}

cd "$(dirname "$0")"

outdir=results/stress
mkdir -p $outdir plots/stress

echo "hogs: $hogs, timeout per run: ${max_time}s"

sudo -v || exit 1
while true; do sudo -n true; sleep 60; done 2>/dev/null &
keepalive=$!

hog_pids=()
backup=$(mktemp -d)

stop_hogs() {
	if [ ${#hog_pids[@]} -gt 0 ]; then
		kill ${hog_pids[@]} 2>/dev/null
		wait ${hog_pids[@]} 2>/dev/null
	fi
	hog_pids=()
}

finish() {
	stop_hogs
	kill $keepalive 2>/dev/null
	rm -rf $backup
}
trap finish EXIT

failed=""

for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		name=$w-$i-consumer
		echo
		echo "=== $name ==="

		if [ -f results/$name.json ]; then
			cp results/$name.json $backup/
		fi

		for ((k = 0; k < hogs; k++)); do
			yes >/dev/null &
			hog_pids+=($!)
		done

		start=$(date +%s)
		timeout --foreground $max_time ./run.sh $w $i
		ret=$?
		end=$(date +%s)

		stop_hogs

		if [ $ret -eq 124 ]; then
			echo "!! $name got stuck, killed after ${max_time}s"
			failed="$failed $name"
		fi
		echo "took $((end - start))s"

		if [ -f results/$name.json ]; then
			mv results/$name.json $outdir/$name.json
		fi
		if [ -f $backup/$name.json ]; then
			mv $backup/$name.json results/$name.json
		fi
	done
done

echo
if [ -n "$failed" ]; then
	echo "timed out:$failed"
	echo "(the json for these is probably garbage, run them again)"
else
	echo "all runs finished ok"
fi

python3 plot_results.py $outdir plots/stress
