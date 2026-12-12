#!/bin/bash
# Invariant checks for observer output.
#
# Usage: ./test.sh [path ...]
#   no arguments  every results/*.json (top level only)
#   path          a .json file, or a directory searched recursively
#
# Per file, on every interval sample (lines with syscall_count):
#   (a) sum(syscall_duration_histogram) == syscall_count      FAIL
#   (b) start_failures == 0                                   FAIL
#   (c) unmatched_exits > 0 only in the first non-zero sample WARN
#       (new threads and child processes also exit syscalls they never
#       entered under the observer, so later ones are not always errors)
#   (d) every non-empty line is a valid JSON object           FAIL
# Alert lines ("event") only need to pass (d).
# Files with no interval samples: FAIL in the default run, SKIP when they
# come from a path argument (other formats live in the subfolders).
#
# Exit code: 0 if nothing failed, 1 otherwise.

cd "$(dirname "$0")" || exit 2

exec python3 -I - "$@" <<'EOF'
import glob
import json
import os
import sys

color = sys.stdout.isatty()


def tag(word, code):
    return f"\033[{code}m{word}\033[0m" if color else word


PASS, WARN = tag("PASS", "32"), tag("WARN", "33")
FAIL, SKIP = tag("FAIL", "31"), tag("SKIP", "36")
MAX_DETAILS = 3


def collect(args):
    if not args:
        return [(p, True) for p in sorted(glob.glob("results/*.json"))]
    files = []
    for arg in args:
        if os.path.isdir(arg):
            found = glob.glob(os.path.join(arg, "**", "*.json"), recursive=True)
            files += [(p, False) for p in sorted(found)]
        elif os.path.isfile(arg):
            files.append((arg, False))
        else:
            print(f"{FAIL} {arg}: no such file or directory")
            files.append((arg, None))
    return files


def check(path, strict):
    """Return (status, summary, details)."""
    fails, warns = [], []
    samples = alerts = 0
    seen_activity = False

    try:
        f = open(path)
    except OSError as e:
        return FAIL, str(e), []

    with f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError as e:
                fails.append(f"line {n}: (d) invalid JSON: {e.msg}")
                continue
            if not isinstance(d, dict):
                fails.append(f"line {n}: (d) not a JSON object")
                continue
            if "event" in d:
                alerts += 1
                continue
            if "syscall_count" not in d:
                continue
            samples += 1

            hist = d.get("syscall_duration_histogram")
            if not isinstance(hist, list) or sum(hist) != d["syscall_count"]:
                fails.append(f"line {n}: (a) histogram sum {sum(hist) if isinstance(hist, list) else hist}"
                             f" != syscall_count {d['syscall_count']}")

            sf = d.get("start_failures", 0)
            if sf != 0:
                fails.append(f"line {n}: (b) start_failures = {sf}")

            um = d.get("unmatched_exits", 0)
            if um > 0 and seen_activity:
                warns.append(f"line {n}: (c) unmatched_exits = {um} after the first active sample")
            if d["syscall_count"] > 0 or um > 0:
                seen_activity = True

    if samples == 0 and not strict:
        return SKIP, "no interval samples, other format", []
    if samples == 0 and not fails:
        return FAIL, "no interval samples (not observer output?)", []

    summary = f"{samples} samples" + (f", {alerts} alerts" if alerts else "")
    if fails:
        return FAIL, summary, fails + warns
    if warns:
        return WARN, summary, warns
    return PASS, summary, []


counts = {PASS: 0, WARN: 0, FAIL: 0, SKIP: 0}
files = collect(sys.argv[1:])
if not files:
    print(f"{FAIL} no .json files found")
    sys.exit(1)

for path, strict in files:
    if strict is None:
        counts[FAIL] += 1
        continue
    status, summary, details = check(path, strict)
    counts[status] += 1
    print(f"{status} {path} ({summary})")
    for line in details[:MAX_DETAILS]:
        print(f"     {line}")
    if len(details) > MAX_DETAILS:
        print(f"     ... and {len(details) - MAX_DETAILS} more")

print()
print(f"{counts[PASS]} passed, {counts[WARN]} warnings, {counts[FAIL]} failed, {counts[SKIP]} skipped")
sys.exit(1 if counts[FAIL] else 0)
EOF
