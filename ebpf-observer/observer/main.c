#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static int parse_interval(const char *str, int *interval)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*interval = (int)val;
	return 0;
}

static void stats_add(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	for (int id = 0; id < SYSCALL_LIMIT_NR; id++)
		dst->syscall_counts[id] += src->syscall_counts[id];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;

	dst->on_cpu_ns += src->on_cpu_ns;
	dst->runnable_ns += src->runnable_ns;
	dst->blocked_ns += src->blocked_ns;
	dst->cpu_time_ns += src->cpu_time_ns;

	dst->alerts_dropped += src->alerts_dropped;

	dst->context_switches += src->context_switches;
	dst->involuntary_switches += src->involuntary_switches;
	dst->cpu_migrations += src->cpu_migrations;
}

static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	/* TODO 5: dst -= src, field by field (see stats_add()). */

	for (int i = 0; i < SYSCALL_HIST_BUCKETS; i++)
		dst->duration_hist[i] -= src->duration_hist[i];

	for (int id = 0; id < SYSCALL_LIMIT_NR; id++)
		dst->syscall_counts[id] -= src->syscall_counts[id];

	dst->errors -= src->errors;
	dst->start_failures -= src->start_failures;
	dst->unmatched_exits -= src->unmatched_exits;

	dst->on_cpu_ns -= src->on_cpu_ns;
	dst->runnable_ns -= src->runnable_ns;
	dst->blocked_ns -= src->blocked_ns;
	dst->cpu_time_ns -= src->cpu_time_ns;

	dst->alerts_dropped -= src->alerts_dropped;

	dst->context_switches -= src->context_switches;
	dst->involuntary_switches -= src->involuntary_switches;
	dst->cpu_migrations -= src->cpu_migrations;
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key 0 into percpu (one entry
	 * per CPU) with bpf_map__lookup_elem() and sum all entries into total.
	 */

	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), (void *)percpu,
				   ncpus * sizeof(*percpu), 0);

	if (err)
		return err;

	memset(total, 0, sizeof(struct syscall_stats));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, percpu + cpu);

	return 0;
}

static __u64 monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static __u64 running_cpu_ns(const struct bpf_map *map, __u64 now)
{
	__u32 key, next;
	__u32 *prev_key = NULL;
	__u64 start;
	__u64 total = 0;

	while (!bpf_map__get_next_key(map, prev_key, &next, sizeof(next))) {
		if (!bpf_map__lookup_elem(map, &next, sizeof(next), &start,
					  sizeof(start), 0) &&
		    start < now)
			total += now - start;
		key = next;
		prev_key = &key;
	}
	return total;
}

static void print_sample(pid_t pid, const struct syscall_stats *s,
			 int interval_ms, __u64 cpu_time_ns, double cpu_percent)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	struct timespec timestamp;
	clock_gettime(CLOCK_REALTIME, &timestamp);

	printf("{\"timestamp\":%lld", (long long)timestamp.tv_sec);

	long long timestamp_ms = (long long)timestamp.tv_sec * 1000 +
				 timestamp.tv_nsec / 1000000;

	printf(",\"timestamp_ms\":%lld", timestamp_ms);
	printf(",\"interval_ms\":%d", interval_ms);
	printf(",\"pid\":%d", pid);
	printf(",\"cpu_time_ms\":%.3f", cpu_time_ns / 1e6);
	printf(",\"cpu_percent\":%.2f", cpu_percent);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"alerts_dropped\":%llu",
	       (unsigned long long)s->alerts_dropped);
	printf(",\"context_switches\":%llu",
	       (unsigned long long)s->context_switches);
	printf(",\"involuntary_switches\":%llu",
	       (unsigned long long)s->involuntary_switches);
	printf(",\"cpu_migrations\":%llu",
	       (unsigned long long)s->cpu_migrations);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("]");
	printf(",\"syscall_time_ns\":{\"on_cpu\":%llu,\"runnable\":%llu,"
	       "\"blocked\":%llu}",
	       (unsigned long long)s->on_cpu_ns,
	       (unsigned long long)s->runnable_ns,
	       (unsigned long long)s->blocked_ns);
	printf(",\"syscalls\":{");
	int is_first = 1;
	for (int id = 0; id < SYSCALL_LIMIT_NR; id++) {
		if (!s->syscall_counts[id])
			continue;
		if (!is_first)
			printf(",");
		is_first = 0;
		printf("\"%llu\":%llu", (unsigned long long)id,
		       (unsigned long long)s->syscall_counts[id]);
	}
	printf("}}\n");
	fflush(stdout);
}

static int handle_alert(void *ctx, void *data, size_t size)
{
	const struct syscall_alert *alert = data;
	const pid_t *pid_ptr = (pid_t *)ctx;
	struct timespec now;
	long long now_ms;

	(void)size;

	clock_gettime(CLOCK_REALTIME, &now);
	now_ms = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;

	printf("{\"event\":\"syscall_alert\"");
	printf(",\"timestamp\":%lld", (long long)now.tv_sec);
	printf(",\"timestamp_ms\":%lld", now_ms);
	printf(",\"pid\":%d", *pid_ptr);
	printf(",\"tid\":%u", alert->thread_id);
	printf(",\"syscall\":%d", alert->syscall_number);
	printf(",\"ret\":%lld", (long long)alert->return_value);
	printf(",\"duration_ns\":%llu", (unsigned long long)alert->duration_ns);
	printf(",\"syscall_time_ns\":{\"on_cpu\":%llu,\"runnable\":%llu,"
	       "\"blocked\":%llu}}\n",
	       (unsigned long long)alert->on_cpu_ns,
	       (unsigned long long)alert->runnable_ns,
	       (unsigned long long)alert->blocked_ns);
	fflush(stdout);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-i interval_ms] [-o output_file] [-t threshold_us] "
		"PID\n",
		prog);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;
	int interval_ms = 1000;
	int threshold_us = 0;
	const char *output_name = NULL;

	int arg;
	while ((arg = getopt(argc, argv, "t:i:o:h")) != -1) {
		switch (arg) {
		case 'i':
			if (parse_interval(optarg, &interval_ms)) {
				fprintf(stderr, "Invalid interval: %s\n",
					optarg);
				usage(argv[0]);
				return 1;
			}
			break;
		case 'o':
			output_name = optarg;
			break;
		case 't':
			if (parse_interval(optarg, &threshold_us)) {
				fprintf(stderr, "Invalid threshold: %s\n",
					optarg);
				usage(argv[0]);
				return 1;
			}
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (optind != argc - 1 || parse_pid(argv[optind], &pid)) {
		usage(argv[0]);
		return 1;
	}

	if (output_name != NULL) {
		if (!freopen(output_name, "w", stdout)) {
			perror("Failed to open output file");
			return 1;
		}
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	if (!percpu) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;
	skel->rodata->alert_threshold_ns = (__u64)threshold_us * 1000;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.alerts), handle_alert,
			      &pid, NULL);
	if (!rb) {
		fprintf(stderr, "Failed to create ring buffer: %s\n",
			strerror(errno));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	struct timespec interval = {interval_ms / 1000,
				    interval_ms % 1000 * 1000000};
	__u64 prev_cpu_ns = 0;
	__u64 prev_wall_ns = monotonic_ns();

	while (!stopping) {
		nanosleep(&interval, NULL);
		if (stopping)
			break; /* don't emit a partial interval */

		err = ring_buffer__consume(rb);
		if (err < 0) {
			fprintf(stderr, "Failed to read alerts: %s\n",
				strerror(-err));
			goto out;
		}

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;

		__u64 now_ns = monotonic_ns();
		__u64 cpu_ns = cur.cpu_time_ns +
			       running_cpu_ns(skel->maps.oncpu_start, now_ns);
		if (cpu_ns < prev_cpu_ns)
			cpu_ns = prev_cpu_ns;
		double cpu_percent = 0;
		if (now_ns > prev_wall_ns)
			cpu_percent = 100.0 * (cpu_ns - prev_cpu_ns) /
				      (now_ns - prev_wall_ns);
		prev_cpu_ns = cpu_ns;
		prev_wall_ns = now_ns;

		print_sample(pid, &delta, interval_ms, cpu_ns, cpu_percent);
	}
	ret = 0;

out:
	ring_buffer__free(rb);
	observer_bpf__destroy(skel);
	free(percpu);
	return ret;
}
