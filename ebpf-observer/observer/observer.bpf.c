#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;
/* Minimum duration of an alerted syscall; 0 disables alerts. */
const volatile __u64 alert_threshold_ns;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* Slow syscalls sent to user space, one struct syscall_alert each */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024); /* size in bytes */
} alerts SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < 1 * NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return 4;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	__u64 ts = bpf_ktime_get_ns();

	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		struct syscall_stats *s = this_cpu_stats();

		if (s)
			s->start_failures++;
	}
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */

	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	struct syscall_stats *s = this_cpu_stats();

	if (!s)
		return 0;

	__u64 *start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);

	if (!start) {
		s->unmatched_exits++;
		return 0;
	}

	__u64 duration = bpf_ktime_get_ns() - *start;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	__u32 bucket = duration_bucket(duration);

	if (bucket < SYSCALL_HIST_BUCKETS)
		s->duration_hist[bucket]++;

	__u32 syscall_id = ctx->id;

	if (syscall_id < SYSCALL_LIMIT_NR)
		s->syscall_counts[syscall_id]++;

	if (ctx->ret < 0)
		s->errors++;
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */

	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (is_target(pid_tgid))
		bpf_map_delete_elem(&syscall_start, &pid_tgid);

	return 0;
}

/*
 * Bonus: split the time spent inside each syscall into on-CPU, runnable
 * (ready, but waiting for a CPU) and blocked (sleeping on I/O, a lock, a
 * timer...). A per-thread record is opened on syscall entry, updated by the
 * scheduler tracepoints while the thread is inside the syscall, and added to
 * the per-CPU stats on syscall exit.
 */

/* task_struct::__state value of a task that can run (from linux/sched.h). */
#define TASK_RUNNING 0

enum st_state {
	ST_RUNNING,
	ST_RUNNABLE,
	ST_BLOCKED,
};

struct st_thread {
	/* When the current state started, ns. */
	__u64 last_ts;
	__u64 on_cpu_ns;
	__u64 runnable_ns;
	__u64 blocked_ns;
	/* enum st_state */
	__u32 state;
	__u32 pad;
};

/* Target threads currently inside a syscall, keyed by TID. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct st_thread);
} st_threads SEC(".maps");

/* Add the time since the last state change to the current state. */
static __always_inline void st_close(struct st_thread *t, __u64 now)
{
	__u64 delta = now - t->last_ts;

	if (t->state == ST_RUNNING)
		t->on_cpu_ns += delta;
	else if (t->state == ST_RUNNABLE)
		t->runnable_ns += delta;
	else
		t->blocked_ns += delta;
	t->last_ts = now;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int st_on_enter(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct st_thread t = {};
	__u32 tid;

	if (!is_target(pid_tgid))
		return 0;

	tid = (__u32)pid_tgid;
	t.last_ts = bpf_ktime_get_ns();
	t.state = ST_RUNNING;
	bpf_map_update_elem(&st_threads, &tid, &t, BPF_ANY);
	return 0;
}

static void __always_inline send_alert(struct trace_event_raw_sys_exit *ctx,
				       const struct st_thread *t,
				       struct syscall_stats *s, __u32 tid,
				       __u64 now)
{
	__u64 length = t->on_cpu_ns + t->blocked_ns + t->runnable_ns;

	if (alert_threshold_ns == 0 || length < alert_threshold_ns)
		return;

	struct syscall_alert *alert =
		(struct syscall_alert *)bpf_ringbuf_reserve(
			&alerts, sizeof(struct syscall_alert), 0);

	if (alert == NULL) {
		if (s)
			s->alerts_dropped += 1;
		return;
	}

	alert->timestamp_ns = now;
	alert->duration_ns = length;
	alert->on_cpu_ns = t->on_cpu_ns;
	alert->runnable_ns = t->runnable_ns;
	alert->blocked_ns = t->blocked_ns;
	alert->return_value = ctx->ret;
	alert->thread_id = tid;
	alert->syscall_number = (__s32)ctx->id;

	bpf_ringbuf_submit(alert, 0);
}

SEC("tracepoint/raw_syscalls/sys_exit")
int st_on_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	struct st_thread *t;
	__u32 tid;
	__u64 now;

	if (!is_target(pid_tgid))
		return 0;

	tid = (__u32)pid_tgid;
	t = bpf_map_lookup_elem(&st_threads, &tid);
	if (!t)
		return 0; /* entered before the observer attached */

	now = bpf_ktime_get_ns();
	st_close(t, now);

	s = this_cpu_stats();
	if (s) {
		s->on_cpu_ns += t->on_cpu_ns;
		s->runnable_ns += t->runnable_ns;
		s->blocked_ns += t->blocked_ns;
	}

	send_alert(ctx, t, s, tid, now);

	bpf_map_delete_elem(&st_threads, &tid);

	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(st_on_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	bool prev_target = (__u32)prev->tgid == target_tgid;
	bool next_target = (__u32)next->tgid == target_tgid;
	struct st_thread *t;
	__u64 now;
	__u32 tid;

	/* Runs on every context switch: leave early for other processes. */
	if (!prev_target && !next_target)
		return 0;

	now = bpf_ktime_get_ns();

	if (prev_target) {
		/*
		 * A preempted thread is still runnable, even if it was about
		 * to sleep and its state is no longer TASK_RUNNING. Like the
		 * kernel's nivcsw, such a switch counts as involuntary.
		 */
		bool runnable = preempt || prev->__state == TASK_RUNNING;
		struct syscall_stats *s = this_cpu_stats();

		if (s) {
			s->context_switches++;
			if (runnable)
				s->involuntary_switches++;
		}

		tid = prev->pid;
		t = bpf_map_lookup_elem(&st_threads, &tid);
		if (t) {
			st_close(t, now);
			t->state = runnable ? ST_RUNNABLE : ST_BLOCKED;
		}
	}

	if (next_target) {
		tid = next->pid;
		t = bpf_map_lookup_elem(&st_threads, &tid);
		if (t) {
			st_close(t, now);
			t->state = ST_RUNNING;
		}
	}

	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(st_on_wakeup, struct task_struct *p)
{
	struct st_thread *t;
	__u32 tid;

	if ((__u32)p->tgid != target_tgid)
		return 0;

	tid = p->pid;
	t = bpf_map_lookup_elem(&st_threads, &tid);
	if (t && t->state == ST_BLOCKED) {
		st_close(t, bpf_ktime_get_ns());
		t->state = ST_RUNNABLE;
	}

	return 0;
}

/* Bonus: a target thread is moved to another CPU. */
SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_migrate, struct task_struct *p, int dest_cpu)
{
	struct syscall_stats *s;

	if ((__u32)p->tgid != target_tgid)
		return 0;

	s = this_cpu_stats();
	if (s)
		s->cpu_migrations++;
	return 0;
}

/* A thread that dies inside a syscall (e.g. exit_group) never exits it. */
SEC("tracepoint/sched/sched_process_exit")
int st_on_thread_exit(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;

	if (is_target(pid_tgid))
		bpf_map_delete_elem(&st_threads, &tid);
	return 0;
}
