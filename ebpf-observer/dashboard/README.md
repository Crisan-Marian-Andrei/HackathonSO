# Latency Radar

A small web dashboard for the observer's JSON output: live while the observer
runs, or as a replay of any file in `results/`. One HTML page (no external
libraries, works offline) and a Python server that uses only the standard
library.

## Live

Start the observer with `-o`, then the server with `--live` on the same file,
and open <http://127.0.0.1:8000/>:

```bash
sudo ./bazel-bin/observer/observer -i 200 -t 1000 -o /tmp/live.json <PID>
python3 dashboard/server.py --live /tmp/live.json
```

The server sends every line already in the file, then follows it as the
observer appends. Restarting the observer with the same `-o` file clears the
page.

## Replay

```bash
python3 dashboard/server.py
```

Pick a file from **Source**; replay at 1x, 10x, 100x or instantly. A file can
also be opened directly: `http://127.0.0.1:8000/?file=io-intensive-shm-consumer.json`.
`--results DIR` serves another folder (default: `results/`).

## Panels

| Panel | Shows |
|---|---|
| Syscalls per second, CPU usage, errors, alerts | latest interval; CPU usage with the cumulative CPU time; alert total and alerts dropped by the ring buffer |
| Where syscall time went | latest interval split into on CPU / runnable / blocked |
| Syscall duration over time | heatmap: duration bucket x interval, darker-to-lighter = more calls (log scale) |
| Slow syscall alerts | one row per `-t` alert: syscall name, duration and its on CPU / runnable / blocked split |
| Time spent inside syscalls | stacked ms per second of wall time, by thread state |
| CPU usage | `cpu_percent` over time: CPU time of the whole process per second of wall time, 100% = one full CPU. Files recorded before this field existed show a note instead |
| Syscalls per second, top syscalls | rate over time and the most frequent syscalls in the window |
| Table view | the last 20 intervals as numbers |

Syscall names come from `/usr/include/asm/unistd_64.h`. The server only reads
files under `--results` and the single `--live` file, and listens on
127.0.0.1 unless `--host` says otherwise.
