/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/* Syscall numbers from 0 to 511 */
#define SYSCALL_LIMIT_NR 512

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;

	/* Completed syscalls, indexed by syscall number. */
	__u64 syscall_counts[SYSCALL_LIMIT_NR];

	/*
	 * Time spent inside completed syscalls, split by what the thread was
	 * doing: running on a CPU, ready but waiting for a CPU, or blocked
	 * (sleeping on I/O, a lock, a timer...).
	 */
	__u64 on_cpu_ns;
	__u64 runnable_ns;
	__u64 blocked_ns;
};

#endif /* OBSERVER_H */
