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

	/* Alerts lost because the ring buffer was full. */
	__u64 alerts_dropped;

	/*
	 * Time spent inside completed syscalls, split by what the thread was
	 * doing: running on a CPU, ready but waiting for a CPU, or blocked
	 * (sleeping on I/O, a lock, a timer...).
	 */
	__u64 on_cpu_ns;
	__u64 runnable_ns;
	__u64 blocked_ns;

	__u64 cpu_time_ns;

	/* Times a target thread left a CPU, of which involuntary: preempted. */
	__u64 context_switches;
	__u64 involuntary_switches;
	/* Times a target thread was moved to another CPU. */
	__u64 cpu_migrations;
};

/* Sent through the ring buffer for each syscall slower than the threshold. */
struct syscall_alert {
	/* Syscall exit time, kernel clock (ns since boot). */
	__u64 timestamp_ns;
	/* Total time inside the syscall. */
	__u64 duration_ns;
	/* duration_ns split like in struct syscall_stats. */
	__u64 on_cpu_ns;
	__u64 runnable_ns;
	__u64 blocked_ns;
	/* Negative on error. */
	__s64 return_value;
	__u32 thread_id;
	/* -1 when the kernel reports no number (e.g. rt_sigreturn). */
	__s32 syscall_number;
};

#endif /* OBSERVER_H */
