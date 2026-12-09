/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2024 Andrea Righi <andrea.righi@linux.dev>
 */
#include <scx/common.bpf.h>
#include "intf.h"

#define MAX_VTIME (~0ULL)

#define DSQ_FLAG_NODE (1LLU << 32)

/* Maximum number of node-DSQ candidates inspected per dispatch. */
#define TAG_SCAN_MAX 16

extern unsigned CONFIG_HZ __kconfig;

/*
 * Return the time interval between two ticks in ns.
 */
static inline u64 tick_interval_ns(void)
{
	return NSEC_PER_SEC / CONFIG_HZ;
}

/*
 * Thresholds for applying hysteresis to CPU performance scaling:
 *  - CPUFREQ_LOW_THRESH: below this level, reduce performance to minimum
 *  - CPUFREQ_HIGH_THRESH: above this level, raise performance to maximum
 *
 * Values between the two thresholds retain the current smoothed performance level.
 */
#define CPUFREQ_LOW_THRESH (SCX_CPUPERF_ONE / 4)
#define CPUFREQ_HIGH_THRESH (SCX_CPUPERF_ONE - SCX_CPUPERF_ONE / 4)

const volatile u64 __COMPAT_SCX_PICK_IDLE_IN_NODE;

char		   _license[] SEC("license") = "GPL";

/* Allow to use bpf_printk() only when @debug is set */
#define dbg_msg(_fmt, ...)                               \
	do {                                             \
		if (debug)                               \
			bpf_printk(_fmt, ##__VA_ARGS__); \
	} while (0)

/* Report additional debugging information */
const volatile bool debug;

/* Primary domain includes all CPU */
const volatile bool primary_all = true;

/*
 * Default task time slice.
 */
const volatile u64 slice_max = 4096ULL * NSEC_PER_USEC;

/*
 * Time slice used when system is over commissioned.
 */
const volatile u64 slice_min = 128ULL * NSEC_PER_USEC;

/*
 * Maximum runtime budget that a task can accumulate while sleeping (used
 * to determine the task's minimum vruntime).
 */
const volatile u64 slice_lag = 4096ULL * NSEC_PER_USEC;

/*
 * Adjust the maximum sleep budget in function of the average CPU
 * utilization.
 */
const volatile bool slice_lag_scaling;

/*
 * Maximum runtime penalty that a task can accumulate while running (used
 * to determine the task's maximum exec_vruntime: accumulated vruntime
 * since last sleep).
 */
const volatile u64 run_lag = 32768ULL * NSEC_PER_USEC;

/*
 * Maximum amount of voluntary context switches (this limit allows to prevent
 * spikes or abuse of the nvcsw dynamic).
 */
const volatile u64 max_avg_nvcsw = 128ULL;

/*
 * CPU utilization threshold to consider the CPU as busy.
 */
const volatile s64 cpu_busy_thresh = -1LL;

/*
 * Current CPU user utilization (evaluated from user-space).
 */
volatile u64 cpu_util;

/*
 * Ignore synchronous wakeup events.
 */
const volatile bool no_wake_sync;

/*
 * When enabled always dispatch per-CPU kthreads directly.
 *
 * This allows to prioritize critical kernel threads that may potentially slow
 * down the entire system if they are blocked for too long, but it may also
 * introduce interactivity issues or unfairness in scenarios with high kthread
 * activity, such as heavy I/O or network traffic.
 */
const volatile bool local_kthreads;

/*
 * If set, keep reusing the same CPU even if it's not in the primary
 * scheduling domain.
 */
const volatile bool sticky_cpu;

/*
 * Prioritize per-CPU tasks (tasks that can only run on a single CPU).
 *
 * Enabling this option allows to prioritize per-CPU tasks that usually
 * tend to be de-prioritized, since they can't be migrated when their only
 * usable CPU is busy.
 *
 * This is implemented by disabling direct dispatch when there are tasks
 * queued to the per-CPU DSQ or the per-node DSQ. In this way, per-CPU
 * tasks waiting in those queues are scheduled based solely on their
 * deadline, avoiding further delays caused by direct dispatches.
 */
const volatile bool local_pcpu;

/*
 * Always directly dispatch a task if an idle CPU is found.
 */
const volatile bool direct_dispatch;

/*
 * Enable built-in idle CPU selection policy.
 */
const volatile bool builtin_idle;

/*
 * Native tasks priorities.
 *
 * By default, the scheduler normalizes task priorities to avoid large gaps
 * that could lead to stalls or starvation. This option disables
 * normalization and uses the default Linux priority range instead.
 */
const volatile bool native_priority;

/*
 * Bounded fallback for slice-end priority inversion.
 *
 * Placement avoidance handles a task being put on a lock holder's CPU, but
 * a task already queued there can still preempt the holder when its slice
 * expires.  When this is enabled, the holder gets one extra slice if a
 * higher-vtime waiter is blocked on the same lock.  This is much narrower
 * than the old "extend for any waiter, up to four times" behavior.
 */
const volatile bool unshared_slice_fallback = true;

/*
 * Enable tickless mode.
 */
const volatile bool tickless_sched;

/*
 * The CPU frequency performance level: a negative value will not affect the
 * performance level and will be ignored.
 */
volatile s64 cpufreq_perf_lvl;

/*
 * Scheduling statistics.
 */
volatile u64 nr_kthread_dispatches, nr_direct_dispatches, nr_shared_dispatches;
volatile u64 nr_tag_conflict;
volatile u64 nr_tag_scan_len, nr_tag_ideal_hits, nr_tag_fallbacks;
volatile u64 nr_tag_scan_exceeded;
volatile u64 nr_tagged;

/*
 * Amount of currently running tasks.
 */
volatile u64 nr_running;

/*
 * Amount of online CPUs.
 */
volatile u64 nr_online_cpus;

/*
 * Maximum possible CPU number.
 */
static u64 nr_cpu_ids;

/*
 * Runtime throttling.
 *
 * Throttle the CPUs by injecting @throttle_ns idle time every @slice_max.
 */
const volatile u64   throttle_ns;
static volatile bool cpus_throttled;

static inline bool   is_throttled(void)
{
	return READ_ONCE(cpus_throttled);
}

static inline void set_throttled(bool state)
{
	WRITE_ONCE(cpus_throttled, state);
}

/*
 * Exit information.
 */
UEI_DEFINE(uei);

/*
 * Mask of CPUs that the scheduler can use until the system becomes saturated,
 * at which point tasks may overflow to other available CPUs.
 */
private(FLASH) struct bpf_cpumask __kptr *primary_cpumask;

/*
 * Masks for static SMT partitioning of compute-dense tasks.
 */
private(FLASH) struct bpf_cpumask __kptr *int_dense_cpumask;
private(FLASH) struct bpf_cpumask __kptr *simd_dense_cpumask;

/*
 * CPUs in the system have SMT is enabled.
 */
const volatile bool smt_enabled = true;

/*
 * Disable NUMA rebalancing.
 */
const volatile bool numa_disabled = false;

/*
 * Current global vruntime.
 */
static u64 vtime_now;

/*
 * Timer used to update NUMA statistics.
 */
struct numa_timer {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct numa_timer);
} numa_timer SEC(".maps");

/*
 * Timer used to inject idle cycles when CPU throttling is enabled.
 */
struct throttle_timer {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct throttle_timer);
} throttle_timer SEC(".maps");

/*
 * Timer used to preempt CPUs in tickless mode.
 */
struct tickless_timer {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct tickless_timer);
} tickless_timer SEC(".maps");

/*
 * Per-node context.
 */
struct node_ctx {
	u64  tot_perf_lvl;
	u64  nr_cpus;
	u64  perf_lvl;
	bool need_rebalance;
};

/* CONFIG_NODES_SHIFT should be always <= 10 */
#define MAX_NUMA_NODES 1024

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int);
	__type(value, struct node_ctx);
	__uint(max_entries, MAX_NUMA_NODES);
	__uint(map_flags, 0);
} node_ctx_stor SEC(".maps");

/*
 * Return a node context.
 */
struct node_ctx *try_lookup_node_ctx(int node)
{
	return bpf_map_lookup_elem(&node_ctx_stor, &node);
}

/*
 * Return true if @node needs a rebalance, false otherwise.
 */
static bool node_rebalance(int node)
{
	const struct node_ctx *nctx;

	if (numa_disabled)
		return false;

	nctx = try_lookup_node_ctx(node);
	if (!nctx)
		return false;

	return nctx->need_rebalance;
}

/*
 * Per-CPU context.
 */
struct cpu_ctx {
	u64			   tot_runtime;
	u64			   prev_runtime;
	u64			   last_running;
	u64			   perf_lvl;
	struct bpf_cpumask __kptr *smt_cpumask;
	struct bpf_cpumask __kptr *l2_cpumask;
	struct bpf_cpumask __kptr *l3_cpumask;
	struct bpf_cpumask __kptr *tag_scratch;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct cpu_ctx);
	__uint(max_entries, 1);
} cpu_ctx_stor SEC(".maps");

/*
 * Return a CPU context.
 */
struct cpu_ctx *try_lookup_cpu_ctx(s32 cpu)
{
	const u32 idx = 0;
	return bpf_map_lookup_percpu_elem(&cpu_ctx_stor, &idx, cpu);
}

/*
 * Identity of one memory tag registration.
 *
 * global: mm = 0, magic = user supplied object id.
 * local : mm = task's mm, magic = per-process hot page set hash.
 *
 * The mm pointer is only used as an opaque identity token (never
 * dereferenced), so it also distinguishes parent and child after fork() even
 * though both inherit the same per-process hash salt.  For a global key the
 * mm field stays zero.
 */
struct memory_key {
	u64 mm;
	u64 magic;
};

struct handoff_key {
	u64 mm;
	u64 magic;
};

struct unshared_key {
	u64 mm;
	u64 magic;
};

/*
 * Per-task local storage.
 *
 * This contain all the per-task information used internally by the BPF code.
 */
struct task_ctx {
	/*
	 * Temporary cpumask for calculating scheduling domains.
	 */
	struct bpf_cpumask __kptr *cpumask;
	struct bpf_cpumask __kptr *l2_cpumask;
	struct bpf_cpumask __kptr *l3_cpumask;
	struct bpf_cpumask __kptr *tag_cpumask;

	/*
	 * Task's average used time slice.
	 */
	u64 exec_runtime;
	u64 last_run_at;

	/*
	 * Voluntary context switches metrics.
	 */
	u64 avg_nvcsw;
	u64 last_sleep_at;

	/*
	 * Task's recently used CPU: used to determine whether we need to
	 * refresh the task's cpumasks.
	 */
	s32 recent_used_cpu;

	/*
	 * Keep track of the last waker.
	 */
	u32 waker_pid;

	/*
	 * If the task sleeps because of an unshared resource, the exact
	 * lock key is memorized here so wakeup can remove the right waiter.
	 */
	struct unshared_key unshared_key;
	u32 unshared_extend_slice_cnt;

	/*
	 * Atomic magic registered when the task became runnable. quiescent
	 * must release this exact key even if the task's hint changed while
	 * it was running.
	 */
	u64 atomic_magic;

	/*
	 * Memory key registered when the task became runnable.  quiescent
	 * releases this exact key; it must not be recomputed from the hint
	 * because the hint is already gone by the time an exiting task is
	 * dequeued.
	 */
	struct memory_key memory_key;

	/*
	 * True when tag_cpumask holds a non-empty composed tag mask.
	 */
	u8 has_tag_mask;
};

/* Map that contains task-local storage. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/*
 * Return a local task context from a generic task.
 */
struct task_ctx *try_lookup_task_ctx(const struct task_struct *p)
{
	return bpf_task_storage_get(&task_ctx_stor, (struct task_struct *)p, 0,
				    0);
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, u32);
	__uint(max_entries, 256);
} atomic_leader_cpu SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64); // atomic_magic
	__type(value, u32); // task count
	__uint(max_entries, 256);
} atomic_refcount SEC(".maps");

struct unshared_state {
	u32 count;
	u64 min_vtime;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct unshared_key);
	__type(value, struct unshared_state);
	__uint(max_entries, 256);
} unshared_refcount SEC(".maps");

static void atomic_hint_release(u64 magic)
{
	u32 *ref;

	if (!magic)
		return;
	ref = bpf_map_lookup_elem(&atomic_refcount, &magic);
	if (ref && __sync_sub_and_fetch(ref, 1) == 0) {
		bpf_map_delete_elem(&atomic_leader_cpu, &magic);
		bpf_map_delete_elem(&atomic_refcount, &magic);
	}
}

static void atomic_hint_register(u64 magic, u32 cpu)
{
	u32 one = 1;
	u32 *ref;

	if (!magic)
		return;
	bpf_map_update_elem(&atomic_leader_cpu, &magic, &cpu, BPF_NOEXIST);
	ref = bpf_map_lookup_elem(&atomic_refcount, &magic);
	if (ref) {
		__sync_fetch_and_add(ref, 1);
		return;
	}
	if (bpf_map_update_elem(&atomic_refcount, &magic, &one, BPF_NOEXIST)) {
		ref = bpf_map_lookup_elem(&atomic_refcount, &magic);
		if (ref)
			__sync_fetch_and_add(ref, 1);
	}
}

/*
 * Memory leader and runnable refcount, keyed by { mm, magic }.
 *
 * mm == 0 selects the global namespace; otherwise the key is scoped to one
 * address space.  The leader is a soft placement anchor: it is deleted as
 * soon as the last runnable task releases the key.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct memory_key);
	__type(value, u32); // leader CPU
	__uint(max_entries, 1024);
} memory_leader_cpu SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct memory_key);
	__type(value, u32); // task count
	__uint(max_entries, 1024);
} memory_refcount SEC(".maps");

static void memory_hint_release(struct task_ctx *tctx)
{
	struct memory_key key = tctx->memory_key;
	u32 *ref;

	if (!key.magic)
		return;
	ref = bpf_map_lookup_elem(&memory_refcount, &key);
	if (ref && __sync_sub_and_fetch(ref, 1) == 0) {
		bpf_map_delete_elem(&memory_leader_cpu, &key);
		bpf_map_delete_elem(&memory_refcount, &key);
	}
	tctx->memory_key.mm = 0;
	tctx->memory_key.magic = 0;
}

/*
 * Build the runtime key from the task's current hint.  Returns false when the
 * hint is inactive or does not yield a usable key (zero magic, or a local
 * hint on a task without mm).
 */
static bool memory_key_from_hint(const struct task_struct *p,
				 struct memory_key *key)
{
	const struct sched_hint *hint = p->sched_hint_kaddr;
	u8			  state;

	if (!hint)
		return false;
	state = hint->memory_dense;
	if (!(state & (SCHED_HINT_MEMORY_READ_MOSTLY | SCHED_HINT_MEMORY_WRITE_HEAVY)))
		return false;
	if (!hint->memory_magic)
		return false;

	key->magic = hint->memory_magic;
	if (state & SCHED_HINT_MEMORY_GLOBAL) {
		key->mm = 0;
	} else {
		key->mm = (u64)p->mm;
		if (!key->mm)
			return false;
	}
	return true;
}

static void memory_hint_register(struct task_ctx *tctx,
				 const struct memory_key *key, u32 cpu)
{
	u32 one = 1;
	u32 *ref;

	if (!key->magic)
		return;
	bpf_map_update_elem(&memory_leader_cpu, key, &cpu, BPF_NOEXIST);
	ref = bpf_map_lookup_elem(&memory_refcount, key);
	if (ref) {
		__sync_fetch_and_add(ref, 1);
	} else if (bpf_map_update_elem(&memory_refcount, key, &one,
				       BPF_NOEXIST)) {
		ref = bpf_map_lookup_elem(&memory_refcount, key);
		if (ref)
			__sync_fetch_and_add(ref, 1);
	}
	tctx->memory_key = *key;
}

static inline bool unshared_has_role(const struct task_struct *p, u8 role)
{
	const struct sched_hint *hint = p->sched_hint_kaddr;

	return hint && (hint->unshared & role);
}

/*
 * Build the unshared map key from the task's active unshared hint.  Local keys are
 * scoped by mm, because parent and child share the per-process salt and a
 * local pointer key can otherwise collide after fork.  Global keys use mm=0.
 */
static bool unshared_key_from_hint(const struct task_struct *p,
				   struct unshared_key *key)
{
	const struct sched_hint *hint = p->sched_hint_kaddr;
	u8 state;

	if (!hint)
		return false;
	state = hint->unshared;
	if (!(state & (SCHED_HINT_UNSHARED_HELD | SCHED_HINT_UNSHARED_WAIT)))
		return false;
	if (!hint->unshared_magic)
		return false;

	key->magic = hint->unshared_magic;
	if (state & SCHED_HINT_UNSHARED_GLOBAL) {
		key->mm = 0;
	} else {
		key->mm = (u64)p->mm;
		if (!key->mm)
			return false;
	}
	return true;
}

static void unshared_waiter_add(const struct unshared_key *key, u64 vtime)
{
	struct unshared_state *st;
	struct unshared_state new = {
		.count = 1,
		.min_vtime = vtime,
	};

	if (!key->magic)
		return;
	st = bpf_map_lookup_elem(&unshared_refcount, key);
	if (st) {
		__sync_fetch_and_add(&st->count, 1);
		/*
		 * The min is intentionally conservative: removing a waiter
		 * leaves it stale until the count drops to zero.  A stale
		 * (smaller) min only causes extra preemption avoidance.
		 */
		if (time_before(vtime, st->min_vtime))
			st->min_vtime = vtime;
		return;
	}
	if (bpf_map_update_elem(&unshared_refcount, key, &new, BPF_NOEXIST)) {
		st = bpf_map_lookup_elem(&unshared_refcount, key);
		if (st) {
			__sync_fetch_and_add(&st->count, 1);
			if (time_before(vtime, st->min_vtime))
				st->min_vtime = vtime;
		}
	}
}

static void unshared_waiter_del(const struct unshared_key *key)
{
	struct unshared_state *st;

	if (!key->magic)
		return;
	st = bpf_map_lookup_elem(&unshared_refcount, key);
	if (st && st->count > 0 && __sync_sub_and_fetch(&st->count, 1) == 0)
		bpf_map_delete_elem(&unshared_refcount, key);
}

/*
 * Return true if placing @p on @cpu would let it preempt a lock holder while
 * a more deserving waiter is blocked on the same lock.  The test is:
 *
 *     min_waiter_vtime < p->vtime < holder->vtime
 *
 * A smaller vtime means the task should run earlier.
 */
static bool unshared_preempt_avoid(struct task_struct *p, s32 cpu)
{
	struct task_struct *cur;
	struct unshared_state *st;
	struct unshared_key hkey, pkey;
	u64 pvtime, cvtime;

	bpf_rcu_read_lock();
	cur = __COMPAT_scx_bpf_cpu_curr(cpu);
	if (!cur || cur == p || (cur->flags & PF_IDLE))
		goto out;
	if (!unshared_has_role(cur, SCHED_HINT_UNSHARED_HELD) ||
	    !unshared_key_from_hint(cur, &hkey))
		goto out;
	pvtime = p->scx.dsq_vtime;
	cvtime = cur->scx.dsq_vtime;
	bpf_rcu_read_unlock();

	/*
	 * If the candidate itself is waiting on this lock, running it cannot
	 * make progress: it would just spin or block again while the holder
	 * is preempted.  Keep the holder running instead.
	 */
	if (unshared_has_role(p, SCHED_HINT_UNSHARED_WAIT) &&
	    unshared_key_from_hint(p, &pkey) &&
	    pkey.mm == hkey.mm && pkey.magic == hkey.magic)
		return true;

	if (!time_before(pvtime, cvtime))
		return false;
	st = bpf_map_lookup_elem(&unshared_refcount, &hkey);
	if (!st || !st->count)
		return false;
	return time_before(st->min_vtime, pvtime);
out:
	bpf_rcu_read_unlock();
	return false;
}

/*
 * Return true if the target task @p is a kernel thread.
 */
static inline bool is_kthread(const struct task_struct *p)
{
	return p->flags & PF_KTHREAD;
}

/*
 * Return true if @p can only run on a single CPU, false otherwise.
 */
static bool is_pcpu_task(const struct task_struct *p)
{
	return p->nr_cpus_allowed == 1 || is_migration_disabled(p);
}

/*
 * Return true if @p still wants to run, false otherwise.
 */
static bool is_queued(const struct task_struct *p)
{
	return p->scx.flags & SCX_TASK_QUEUED;
}

/*
 * Return the cpumask of full-idle SMT CPUs associated to @node.
 *
 * If NUMA support is disabled, @node is ignored.
 */
static const struct cpumask *get_idle_smtmask_node(int node)
{
	return numa_disabled ? scx_bpf_get_idle_smtmask() :
			       __COMPAT_scx_bpf_get_idle_smtmask_node(node);
}

/*
 * Return the cpumask of idle CPUs associated to @node.
 *
 * If NUMA support is disabled, @node is ignored.
 */
static const struct cpumask *get_idle_cpumask_node(int node)
{
	return numa_disabled ? scx_bpf_get_idle_cpumask() :
			       __COMPAT_scx_bpf_get_idle_cpumask_node(node);
}

/*
 * Return an idle CPU within the @cpus_allowed mask and @node.
 *
 * If NUMA support is disabled, @node is ignored.
 */
static s32 pick_idle_cpu_node(const struct cpumask *cpus_allowed, int node,
			      u64 flags)
{
	return numa_disabled ? scx_bpf_pick_idle_cpu(cpus_allowed, flags) :
			       __COMPAT_scx_bpf_pick_idle_cpu_node(cpus_allowed,
								   node, flags);
}

/*
 * Return true if @cpu is in a full-idle physical core,
 * false otherwise.
 */
static bool is_fully_idle(s32 cpu)
{
	const struct cpumask *idle_smtmask;
	int		      node = __COMPAT_scx_bpf_cpu_node(cpu);
	bool		      is_idle;

	idle_smtmask = get_idle_smtmask_node(node);
	is_idle	     = bpf_cpumask_test_cpu(cpu, idle_smtmask);
	scx_bpf_put_cpumask(idle_smtmask);

	return is_idle;
}

/*
 * Allocate/re-allocate a new cpumask.
 */
static int calloc_cpumask(struct bpf_cpumask **p_cpumask)
{
	struct bpf_cpumask *cpumask;

	cpumask = bpf_cpumask_create();
	if (!cpumask)
		return -ENOMEM;

	cpumask = bpf_kptr_xchg(p_cpumask, cpumask);
	if (cpumask)
		bpf_cpumask_release(cpumask);

	return 0;
}

/*
 * Return the DSQ associated to @cpu.
 */
static inline u64 cpu_to_dsq(s32 cpu)
{
	return (u64)cpu;
}

/*
 * Return the DSQ associated to @node.
 */
static inline u64 node_to_dsq(int node)
{
	return DSQ_FLAG_NODE | node;
}

/*
 * Return the total amount of tasks that are currently waiting to be scheduled.
 */
static inline u64 nr_tasks_waiting(s32 cpu)
{
	int node = __COMPAT_scx_bpf_cpu_node(cpu);

	return scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | cpu) +
	       scx_bpf_dsq_nr_queued(cpu_to_dsq(cpu)) +
	       scx_bpf_dsq_nr_queued(node_to_dsq(node));
}

/*
 * Return the time slice that can be assigned to a task queued to @dsq_id
 * DSQ.
 */
static inline u64 task_slice(const struct task_struct *p, s32 cpu)
{
	u64 nr_wait = nr_tasks_waiting(cpu);

	/*
	 * Scale by task weight only when -n / native_priority is set.
	 * Since we don't have preemption, if there's a big gap between
	 * priorities certain tasks may get a really long time slice and
	 * this can hurt interactivity.
	 */
	u64 smax = native_priority ? scale_by_task_weight(p, slice_max) :
				     slice_max;

	if (!nr_wait)
		return tickless_sched ? SCX_SLICE_INF : smax;

	return MAX(smax / nr_wait, slice_min);
}

/*
 * Return the task's weight, normalized into a smaller domain.
 *
 * Original weight range:   [1, 10000], default = 100
 * Normalized weight range: [1, 128], default = 64
 *
 * This normalization reduces the impact of extreme weight differences,
 * preventing highly prioritized tasks from starving lower-priority ones.
 *
 * The goal is to ensure a more balanced scheduling that is influenced more
 * by the task's behavior rather than its priority difference and prevent
 * potential stalls due to large priority gaps.
 */
static inline u64 task_weight(const struct task_struct *p)
{
	/*
	 * Return the non-normalized task weight if @native_priority is
	 * enabled.
	 */
	if (native_priority)
		return p->scx.weight;

	return 1 + (127 * log2_u64(p->scx.weight) / log2_u64(10000));
}

/*
 * Return the default task weight.
 */
static inline u64 task_base_weight(void)
{
	return native_priority ? 100 : 64;
}

/*
 * Scale a value proportional to the task's normalized weight.
 */
static inline u64 scale_by_task_normalized_weight(const struct task_struct *p,
						  u64 value)
{
	return value * task_weight(p) / task_base_weight();
}

/*
 * Scale a value inversely proportional to the task's normalized weight.
 */
static inline u64
scale_by_task_normalized_weight_inverse(const struct task_struct *p, u64 value)
{
	return value * task_base_weight() / task_weight(p);
}

/*
 * Update the task deadline.
 */
static void update_task_deadline(struct task_struct *p, struct task_ctx *tctx)
{
	u64 vtime_min, max_sleep, lag_scale;

	/*
	 * Evaluate the scaling factor for the maximum time budget that a
	 * task can accumulate while sleeping proportionally to the
	 * voluntary context switch rate.
	 *
	 * A task that is doing few long sleeps will get a smaller time
	 * budget, a task that is sleeping frequently will get a bigger
	 * time budget.
	 */
	lag_scale = max_avg_nvcsw ? log2_u64(MAX(tctx->avg_nvcsw, 2)) : 1;

	/*
	 * Adjust the budget in function of the average user CPU
	 * utilization: increase the allowed spread when CPUs are more
	 * utilized and reduce it when they are more idle.
	 *
	 * This enables dynamic fairness: when user CPU utilization is low,
	 * the impact of vruntime is reduced, favoring bursty workloads
	 * that use short execution slots (i.e., message-passing tasks like
	 * hackbench or similar).
	 *
	 * As utilization increases, sleeping tasks regain vruntime credit
	 * more quickly, restoring fairness and maintaining system
	 * responsiveness under load.
         *
         * This ensures that isolated bursty workloads are prioritized for
         * performance, while mixed workloads remain responsive and balanced.
	 */
	if (slice_lag_scaling)
		lag_scale = lag_scale * cpu_util / SCX_CPUPERF_ONE;

	/*
	 * Cap the vruntime budget that an idle task can accumulate to
	 * the scaled @slice_lag, preventing sleeping tasks from gaining
	 * excessive priority.
	 *
	 * A larger @slice_lag favors tasks that sleep longer by allowing
	 * them to accumulate more credit, leading to shorter deadlines and
	 * earlier execution. A smaller @slice_lag reduces the advantage of
	 * long sleeps, treating short and long sleeps equally once they
	 * exceed the threshold.
	 */
	max_sleep = scale_by_task_normalized_weight(p, slice_lag * lag_scale);
	vtime_min = vtime_now > max_sleep ? vtime_now - max_sleep : 0;
	if (time_before(p->scx.dsq_vtime, vtime_min))
		p->scx.dsq_vtime = vtime_min;

	/*
	 * Add the execution vruntime to the deadline.
	 */
	p->scx.dsq_vtime +=
		scale_by_task_normalized_weight_inverse(p, tctx->exec_runtime);
}

static void task_update_domain(struct task_struct *p, struct task_ctx *tctx,
			       s32 cpu, const struct cpumask *cpumask)
{
	struct bpf_cpumask   *primary, *l2_domain, *l3_domain;
	struct bpf_cpumask   *mask, *l2_mask, *l3_mask;
	const struct cpumask *p_mask;
	struct cpu_ctx	     *cctx;

	/*
	 * Refresh task's recently used CPU every time the task's domain
	 * is updated.
	 */
	tctx->recent_used_cpu = cpu;

	cctx		      = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return;

	primary = primary_cpumask;
	if (!primary)
		return;

	l2_domain = cctx->l2_cpumask;
	l3_domain = cctx->l3_cpumask;

	mask	  = tctx->cpumask;
	if (!mask) {
		scx_bpf_error("cpumask not initialized");
		return;
	}

	l2_mask = tctx->l2_cpumask;
	if (!l2_mask) {
		scx_bpf_error("l2 cpumask not initialized");
		return;
	}

	l3_mask = tctx->l3_cpumask;
	if (!l3_mask) {
		scx_bpf_error("l3 cpumask not initialized");
		return;
	}

	/*
	 * Determine the task's scheduling domain.
	 * idle CPU, re-try again with the primary scheduling domain.
	 */
	if (primary_all) {
		p_mask = cpumask;
	} else {
		if (!bpf_cpumask_and(mask, cpumask, cast_mask(primary)))
			bpf_cpumask_copy(mask, cpumask);
		p_mask = cast_mask(mask);
	}

	/*
	 * Determine the L2 cache domain as the intersection of the task's
	 * primary cpumask and the L2 cache domain mask of the previously used
	 * CPU.
	 */
	if (l2_domain)
		bpf_cpumask_and(l2_mask, p_mask, cast_mask(l2_domain));

	/*
	 * Determine the L3 cache domain as the intersection of the task's
	 * primary cpumask and the L3 cache domain mask of the previously used
	 * CPU.
	 */
	if (l3_domain)
		bpf_cpumask_and(l3_mask, p_mask, cast_mask(l3_domain));
}

/*
 * Return true if all the CPUs in the LLC of @cpu are busy, false
 * otherwise.
 */
static bool is_llc_busy(s32 cpu)
{
	const struct cpumask *primary, *l3_mask, *idle_cpumask;
	struct cpu_ctx	     *cctx;
	int		      node;
	bool		      ret;

	primary = cast_mask(primary_cpumask);
	if (!primary)
		return false;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return false;

	l3_mask = cast_mask(cctx->l3_cpumask);
	if (!l3_mask)
		l3_mask = primary;

	node	     = __COMPAT_scx_bpf_cpu_node(cpu);
	idle_cpumask = get_idle_cpumask_node(node);

	ret	     = !bpf_cpumask_intersects(l3_mask, idle_cpumask);

	scx_bpf_put_cpumask(idle_cpumask);

	return ret;
}

/*
 * Return true if the waker commits to release the CPU after waking up @p,
 * false otherwise.
 */
static bool is_wake_sync(const struct task_struct *current, u64 wake_flags,
			 bool handoff)
{
	if (no_wake_sync)
		return false;

	if (current->flags & PF_EXITING)
		return false;

	/*
	 * A handoff tag is the same promise for tagged peers: the waker
	 * is about to release its CPU for the wakee.  It is the only such
	 * signal for futex/eventfd wakeups, which do not carry WF_SYNC.
	 */
	return (wake_flags & SCX_WAKE_SYNC) || handoff;
}

/*
 * Return true if @this_cpu and @that_cpu shares the same LLC, false
 * otherwise.
 */
static bool cpus_share_llc(s32 this_cpu, s32 that_cpu)
{
	const struct cpumask *llc_mask;
	struct cpu_ctx	     *cctx;

	if (this_cpu == that_cpu)
		return true;

	cctx = try_lookup_cpu_ctx(that_cpu);
	if (!cctx)
		return false;

	/*
	 * If the L3 cpumask isn't defined, it means that either all CPUs
	 * share the same L3 cache or the scheduler is running with
	 * --disable-l3.
	 *
	 * In both cases, treat the CPUs as if they share the same LLC (the
	 * --disable-l3 option, in this case, is interpreted as merging all
	 *  L3 caches into a single virtual LLC).
	 */
	llc_mask = cast_mask(cctx->l3_cpumask);
	if (!llc_mask)
		return true;

	return bpf_cpumask_test_cpu(this_cpu, llc_mask);
}

static inline bool is_compute_dense(const struct task_struct *p)
{
	return p->sched_hint_kaddr && p->sched_hint_kaddr->compute_dense;
}

static inline u8 get_compute_dense_mask(const struct task_struct *p)
{
	if (!p->sched_hint_kaddr)
		return 0;
	return p->sched_hint_kaddr->compute_dense;
}

static inline bool is_atomic_dense(const struct task_struct *p)
{
	return p->sched_hint_kaddr && p->sched_hint_kaddr->atomic_dense;
}

static inline u64 get_atomic_dense_magic(const struct task_struct *p)
{
	if (!p->sched_hint_kaddr)
		return 0;
	return p->sched_hint_kaddr->atomic_magic;
}

static inline bool is_memory_dense(const struct task_struct *p)
{
	return p->sched_hint_kaddr && p->sched_hint_kaddr->memory_dense;
}

static inline u8 get_memory_dense_state(const struct task_struct *p)
{
	if (!p->sched_hint_kaddr)
		return 0;
	return p->sched_hint_kaddr->memory_dense;
}

static bool handoff_key_from_hint(const struct task_struct *p,
				  struct handoff_key *key)
{
	const struct sched_hint *hint = p->sched_hint_kaddr;
	u8 state;

	if (!hint)
		return false;
	state = hint->handoff;
	if (!(state & SCHED_HINT_HANDOFF_ACTIVE) || !hint->handoff_magic)
		return false;

	key->magic = hint->handoff_magic;
	if (state & SCHED_HINT_HANDOFF_GLOBAL) {
		key->mm = 0;
	} else {
		key->mm = (u64)p->mm;
		if (!key->mm)
			return false;
	}
	return true;
}

/*
 * Return true if @current is the handoff peer of @p.  This is the direct
 * sync-wakeup signal for the tag: the waker is known here, so there is no
 * need to remember a previous quiescent.
 */
static bool handoff_sync(struct task_struct *p, const struct task_struct *cur)
{
	struct handoff_key pkey, ckey;


	if (!cur || cur == p || is_pcpu_task(p))
		return false;

	if (!handoff_key_from_hint(p, &pkey))
		return false;
	if (!handoff_key_from_hint(cur, &ckey))
		return false;
	if (pkey.mm != ckey.mm || pkey.magic != ckey.magic)
		return false;
	return true;
}

/*
 * AND @p's compute half into @mask.  Return true if a half was applied.
 */
static bool compute_dense_mask(const struct task_struct *p,
			       struct bpf_cpumask *mask)
{
	const struct cpumask *half = NULL;
	u8 hint = get_compute_dense_mask(p);

	if ((hint & SCHED_HINT_COMPUTE_INT) && int_dense_cpumask)
		half = cast_mask(int_dense_cpumask);
	else if ((hint & (SCHED_HINT_COMPUTE_FLOAT | SCHED_HINT_COMPUTE_SIMD)) &&
		 simd_dense_cpumask)
		half = cast_mask(simd_dense_cpumask);

	if (!half)
		return false;

	bpf_cpumask_and(mask, cast_mask(mask), half);
	return true;
}

/*
 * Compatibility helper to transparently use the built-in idle CPU
 * selection policy (if scx_bpf_select_cpu_and() is available) or fallback
 * to the custom idle selection policy.
 */
static s32 pick_idle_cpu_builtin(struct task_struct *p, s32 prev_cpu,
				 u64 wake_flags, bool *is_idle)
{
	const struct cpumask *primary;
	s32		      cpu;

	if (!builtin_idle || !__COMPAT_HAS_scx_bpf_select_cpu_and)
		return -ENOENT;

	primary = cast_mask(primary_cpumask);
	if (!primary)
		return -EINVAL;

	if (no_wake_sync)
		wake_flags &= ~SCX_WAKE_SYNC;

	cpu = primary_all ? -ENOENT :
			    scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
						   primary, 0);
	if (cpu < 0) {
		cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
					     p->cpus_ptr, 0);
		if (cpu < 0)
			return prev_cpu;
	}
	*is_idle = true;

	return cpu;
}

static bool is_cpu_busy(s32 cpu);
/*
 * AND @p's atomic core into @mask.  Return true if applied.
 */
static bool atomic_dense_mask(const struct task_struct *p,
			      struct bpf_cpumask *mask)
{
	struct bpf_cpumask *scratch, *smt;
	struct cpu_ctx *cctx, *cur;
	u32	       *leader;
	u64		magic;

	if (!smt_enabled)
		return false;

	magic = get_atomic_dense_magic(p);
	if (!magic)
		return false;

	leader = bpf_map_lookup_elem(&atomic_leader_cpu, &magic);
	if (!leader)
		return false;

	cctx = try_lookup_cpu_ctx(*leader);
	if (!cctx)
		return false;

	smt = cctx->smt_cpumask;
	if (!smt)
		return false;

	/*
	 * smt_cpumask contains the sibling(s), not the leader CPU itself.
	 * Atomic co-location wants the whole core.
	 */
	cur = try_lookup_cpu_ctx(bpf_get_smp_processor_id());
	scratch = cur ? cur->tag_scratch : NULL;
	if (likely(scratch)) {
		bpf_cpumask_copy(scratch, cast_mask(smt));
		bpf_cpumask_set_cpu(*leader, scratch);
		bpf_cpumask_and(mask, cast_mask(mask), cast_mask(scratch));
	} else {
		bpf_cpumask_and(mask, cast_mask(mask), cast_mask(smt));
	}
	return true;
}

/*
 * AND @p's memory ideal range into @mask.  WRITE_HEAVY uses the leader
 * core; READ_MOSTLY uses the leader LLC with the leader core excluded.
 * Return true if applied.
 */
static bool memory_dense_mask(const struct task_struct *p,
			      struct bpf_cpumask *mask)
{
	const struct cpumask *range;
	struct bpf_cpumask *scratch, *smt, *l3;
	struct cpu_ctx *cctx, *cur;
	struct memory_key key;
	u32 *leader;
	u8 state;
	s32 cpu, i;

	if (!memory_key_from_hint(p, &key))
		return false;

	leader = bpf_map_lookup_elem(&memory_leader_cpu, &key);
	if (!leader)
		return false;

	cctx = try_lookup_cpu_ctx(*leader);
	if (!cctx)
		return false;

	smt = cctx->smt_cpumask;
	l3  = cctx->l3_cpumask;

	/*
	 * smt_cpumask contains the sibling(s), not the leader CPU itself.
	 * All core masks below add the leader explicitly.
	 */
	cur = try_lookup_cpu_ctx(bpf_get_smp_processor_id());
	scratch = cur ? cur->tag_scratch : NULL;

	state = get_memory_dense_state(p);

	if (state & SCHED_HINT_MEMORY_WRITE_HEAVY) {
		if (!smt)
			return false;

		if (likely(scratch)) {
			bpf_cpumask_copy(scratch, cast_mask(smt));
			bpf_cpumask_set_cpu(*leader, scratch);
			bpf_cpumask_and(mask, cast_mask(mask),
					cast_mask(scratch));
		} else {
			bpf_cpumask_and(mask, cast_mask(mask), cast_mask(smt));
		}
		return true;
	}

	/*
	 * READ_MOSTLY: same LLC, different physical core.  If LLC topology
	 * is unavailable, fall back to the leader core.
	 */
	range = l3 ? cast_mask(l3) : (smt ? cast_mask(smt) : NULL);
	if (!range)
		return false;

	bpf_cpumask_and(mask, cast_mask(mask), range);

	if (!l3 || !smt)
		return true;

	/*
	 * Subtract the whole leader core from the LLC mask using the
	 * per-CPU scratch.  The core mask is tiny, so iterate its set bits.
	 */
	if (likely(scratch)) {
		bpf_cpumask_copy(scratch, cast_mask(smt));
		bpf_cpumask_set_cpu(*leader, scratch);
		bpf_for(i, 0, NR_CPUS) {
			cpu = bpf_cpumask_first(cast_mask(scratch));
			if (cpu >= nr_cpu_ids)
				break;
			bpf_cpumask_clear_cpu(cpu, mask);
			bpf_cpumask_clear_cpu(cpu, scratch);
		}
	}

	return true;
}

/*
 * Return true if @p has a tag that can influence placement.
 *
 * Per-CPU and migration-disabled tasks have no placement choice, so tags
 * are irrelevant for them.
 */
static inline bool has_tag_preference(const struct task_struct *p)
{
	return !is_pcpu_task(p) &&
	       (is_compute_dense(p) || is_atomic_dense(p) ||
		is_memory_dense(p));
}

/*
 * Build the composed tag mask for @p in tctx->tag_cpumask.
 *
 * Returns true if at least one tag applied a constraint; false if there is
 * no tag constraint, the intersection is empty, or the mask is missing.
 */
static bool build_tag_mask(const struct task_struct *p, struct task_ctx *tctx)
{
	struct bpf_cpumask *mask = tctx->tag_cpumask;
	bool had = tctx->has_tag_mask;
	bool now = false;
	bool applied = false;

	if (mask) {
		bpf_cpumask_copy(mask, p->cpus_ptr);

		if (is_compute_dense(p))
			applied |= compute_dense_mask(p, mask);

		if (is_atomic_dense(p))
			applied |= atomic_dense_mask(p, mask);

		if (is_memory_dense(p))
			applied |= memory_dense_mask(p, mask);

		if (applied) {
			if (bpf_cpumask_empty(cast_mask(mask)))
				__sync_fetch_and_add(&nr_tag_conflict, 1);
			else
				now = true;
		}
	}

	if (now && !had)
		__sync_fetch_and_add(&nr_tagged, 1);
	else if (!now && had)
		__sync_fetch_and_sub(&nr_tagged, 1);

	tctx->has_tag_mask = now;
	return now;
}

static void clear_tag_mask(struct task_ctx *tctx)
{
	if (tctx->has_tag_mask) {
		tctx->has_tag_mask = false;
		__sync_fetch_and_sub(&nr_tagged, 1);
	}
}

/*
 * Pick a CPU from the composed tag mask.  Prefer idle, then not-busy,
 * then any anchor in the mask.  *is_idle is true only for the first case.
 */
static s32 pick_from_tag_mask(struct task_ctx *tctx, s32 prev_cpu,
			      bool *is_idle)
{
	struct bpf_cpumask *mask = tctx->tag_cpumask;
	struct bpf_cpumask *scratch;
	struct cpu_ctx	   *cctx;
	const struct cpumask *cmask;
	int node;
	s32 cpu, i;

	*is_idle = false;

	if (!mask || bpf_cpumask_empty(cast_mask(mask)))
		return -1;

	cmask = cast_mask(mask);

	/* Prefer an idle CPU in the mask. */
	node = __COMPAT_scx_bpf_cpu_node(prev_cpu);
	cpu  = pick_idle_cpu_node(cmask, node, 0);
	if (cpu >= 0) {
		*is_idle = true;
		return cpu;
	}

	/* No idle CPU: walk the set bits of the mask. */
	cctx = try_lookup_cpu_ctx(bpf_get_smp_processor_id());
	scratch = cctx ? cctx->tag_scratch : NULL;
	if (likely(scratch)) {
		bpf_cpumask_copy(scratch, cmask);
		bpf_for(i, 0, NR_CPUS) {
			cpu = bpf_cpumask_first(cast_mask(scratch));
			if (cpu >= nr_cpu_ids)
				break;
			if (!is_cpu_busy(cpu))
				return cpu;
			bpf_cpumask_clear_cpu(cpu, scratch);
		}
	}

	/*
	 * All candidates are busy: return a stable anchor so enqueue can
	 * still use the target CPU / node.
	 */
	if (bpf_cpumask_test_cpu(prev_cpu, cmask))
		return prev_cpu;

	cpu = bpf_cpumask_any_distribute(cmask);
	if (cpu >= 0 && cpu < nr_cpu_ids)
		return cpu;

	return -1;
}

/*
 * Return the tag-preferred CPU for @p, or -1 if no tag provides one.
 * The returned CPU may be busy; *is_idle reports whether it was idle.
 */
static s32 pick_preferred_cpu(struct task_struct *p, struct task_ctx *tctx,
			      s32 prev_cpu, bool *is_idle)
{
	*is_idle = false;

	if (unlikely(!has_tag_preference(p)))
		return -1;

	if (!build_tag_mask(p, tctx))
		return -1;

	return pick_from_tag_mask(tctx, prev_cpu, is_idle);
}

/*
 * Find an idle CPU in the system.
 *
 * NOTE: the idle CPU selection doesn't need to be formally perfect, it is
 * totally fine to accept racy conditions and potentially make mistakes, by
 * picking CPUs that are not idle or even offline, the logic has been designed
 * to handle these mistakes in favor of a more efficient response and a reduced
 * scheduling overhead.
 */
static s32 pick_idle_cpu(struct task_struct *p, struct task_ctx *tctx,
			 s32 prev_cpu, u64 wake_flags, bool *is_idle)
{
	const struct task_struct *current = (void *)bpf_get_current_task_btf();
	const struct cpumask	 *idle_smtmask, *idle_cpumask;
	const struct cpumask	 *primary, *p_mask, *l2_mask, *l3_mask;
	int			  node;
	s32			  this_cpu = bpf_get_smp_processor_id(), cpu;
	bool			  is_prev_allowed, handoff;

	primary = cast_mask(primary_cpumask);
	if (!primary)
		return -EINVAL;

	if (has_tag_preference(p)) {
		cpu = pick_preferred_cpu(p, tctx, prev_cpu, is_idle);
		if (cpu >= 0)
			return cpu;
	}

	/*
	 * A handoff tag is a strict sync-wakeup signal.  Only consider it
	 * on a real wakeup; enqueue-only paths call here with wake_flags=0.
	 *
	 * It has to be resolved before the built-in idle selection: that
	 * policy almost always returns a CPU, which would make the handoff
	 * placement below unreachable.
	 */
	handoff = (wake_flags & SCX_WAKE_TTWU) && handoff_sync(p, current);

	/*
	 * Use the built-in idle CPU selection policy, if enabled.
	 */
	if (!handoff) {
		cpu = pick_idle_cpu_builtin(p, prev_cpu, wake_flags, is_idle);
		if (cpu >= 0)
			return cpu;
	}

	/*
	 * Use the custom idle CPU selection policy if the built-in policy
	 * is disabled.
	 */
	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return -ENOENT;

	/*
	 * Get the task's primary scheduling domain.
	 */
	p_mask = primary_all ? p->cpus_ptr : cast_mask(tctx->cpumask);

	/*
	 * Decide whether the task can continue running on the same CPU:
	 *  - if the CPU is outside the primary domain, force a migration;
	 *  - otherwise, allow it if the CPU is within the primary domain
	 *    or if CPU stickiness is enabled.
	 */
	is_prev_allowed =
		(primary_all || sticky_cpu) ?
			true :
			p_mask && bpf_cpumask_test_cpu(prev_cpu, p_mask);

	/*
	 * Acquire the CPU masks to determine the idle CPUs in the system.
	 */
	node	     = __COMPAT_scx_bpf_cpu_node(prev_cpu);
	idle_smtmask = get_idle_smtmask_node(node);
	idle_cpumask = get_idle_cpumask_node(node);

	/*
	 * In case of a sync wakeup, attempt to run the wakee on the
	 * waker's CPU if possible, as it's going to release the CPU right
	 * after the wakeup, so it can be considered as idle and, possibly,
	 * cache hot.
	 *
	 * A handoff tag feeds the same decision as WF_SYNC.
	 */
	if (is_wake_sync(current, wake_flags, handoff)) {
		bool share_llc = cpus_share_llc(prev_cpu, this_cpu);

		/*
		 * If waker and wakee are on the same LLC and @prev_cpu is
		 * idle, keep using it, since there is no guarantee that
		 * the cache hot data from the waker's CPU is more
		 * important than cache hot data in the wakee's CPU.
		 *
		 * @prev_cpu is considered idle under the following
		 * conditions:
		 *  - if SMT is enabled, check if it's a full-idle core;
		 *  - if SMT is disabled, check if the CPU is idle.
		 */
		if (!handoff && is_prev_allowed && share_llc &&
		    (!smt_enabled ||
		     bpf_cpumask_test_cpu(prev_cpu, idle_smtmask)) &&
		    scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
			cpu	 = prev_cpu;
			*is_idle = true;
			goto out_put_cpumask;
		}

		/*
		 * Migrate the wakee to the waker's CPU, but only if the
		 * waker's LLC is not completely saturated, to prevent
		 * wakers/wakees abusing this mechanism and potentially
		 * starving other tasks.
		 *
		 * Moreover, allow cross-LLC migrations only if the waker
		 * performed the most recent wakeup of the wakee (meaning
		 * that the two tasks are probably part of the same
		 * pipeline).
		 */
		if ((share_llc || current->pid == tctx->waker_pid) && p_mask &&
		    bpf_cpumask_test_cpu(this_cpu, p_mask) &&
		    !scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | this_cpu) &&
		    !scx_bpf_dsq_nr_queued(cpu_to_dsq(this_cpu)) &&
		    !is_llc_busy(this_cpu)) {
			cpu	 = this_cpu;
			*is_idle = true;
			goto out_put_cpumask;
		}
	}

	/*
	 * Refresh task domain based on the previously used cpu. If we keep
	 * selecting the same CPU, the task's domain doesn't need to be
	 * updated and we can save some cpumask ops.
	 */
	if (tctx->recent_used_cpu != prev_cpu)
		task_update_domain(p, tctx, prev_cpu, p->cpus_ptr);

	l2_mask = cast_mask(tctx->l2_cpumask);
	l3_mask = cast_mask(tctx->l3_cpumask);

	/*
	 * Find the best idle CPU, prioritizing full idle cores in SMT systems.
	 */
	if (smt_enabled) {
		/*
		 * If the task can still run on the previously used CPU and
		 * it's a full-idle core, keep using it.
		 */
		if (is_prev_allowed &&
		    bpf_cpumask_test_cpu(prev_cpu, idle_smtmask) &&
		    scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
			cpu	 = prev_cpu;
			*is_idle = true;
			goto out_put_cpumask;
		}

		/*
		 * Search for any full-idle CPU in the primary domain that
		 * shares the same L2 cache.
		 */
		if (l2_mask) {
			cpu = pick_idle_cpu_node(
				l2_mask, node,
				SCX_PICK_IDLE_CORE |
					__COMPAT_SCX_PICK_IDLE_IN_NODE);
			if (cpu >= 0) {
				*is_idle = true;
				goto out_put_cpumask;
			}
		}

		/*
		 * Search for any full-idle CPU in the primary domain that
		 * shares the same L3 cache.
		 */
		if (l3_mask) {
			cpu = pick_idle_cpu_node(
				l3_mask, node,
				SCX_PICK_IDLE_CORE |
					__COMPAT_SCX_PICK_IDLE_IN_NODE);
			if (cpu >= 0) {
				*is_idle = true;
				goto out_put_cpumask;
			}
		}

		/*
		 * Search for any full-idle CPU in the primary domain.
		 *
		 * If the current node needs a rebalance, look for any
		 * full-idle CPU also on different nodes.
		 */
		if (p_mask) {
			u64 flags = SCX_PICK_IDLE_CORE;

			if (!node_rebalance(node))
				flags |= __COMPAT_SCX_PICK_IDLE_IN_NODE;

			cpu = pick_idle_cpu_node(p_mask, node, flags);
			if (cpu >= 0) {
				*is_idle = true;
				goto out_put_cpumask;
			}
		}

		/*
		 * Search for any full-idle CPU usable by the task.
		 */
		if (p_mask != p->cpus_ptr) {
			cpu = pick_idle_cpu_node(p->cpus_ptr, node,
						 SCX_PICK_IDLE_CORE);
			if (cpu >= 0) {
				*is_idle = true;
				goto out_put_cpumask;
			}
		}
	}

	/*
	 * If a full-idle core can't be found (or if this is not an SMT system)
	 * try to reuse the same CPU, even if it's not in a full-idle core.
	 */
	if (is_prev_allowed && scx_bpf_test_and_clear_cpu_idle(prev_cpu)) {
		cpu	 = prev_cpu;
		*is_idle = true;
		goto out_put_cpumask;
	}

	/*
	 * Search for any idle CPU in the primary domain that shares the same
	 * L2 cache.
	 */
	if (l2_mask && !node_rebalance(node)) {
		cpu = pick_idle_cpu_node(l2_mask, node,
					 __COMPAT_SCX_PICK_IDLE_IN_NODE);
		if (cpu >= 0) {
			*is_idle = true;
			goto out_put_cpumask;
		}
	}

	/*
	 * Search for any idle CPU in the primary domain that shares the same
	 * L3 cache.
	 */
	if (l3_mask && !node_rebalance(node)) {
		cpu = pick_idle_cpu_node(l3_mask, node,
					 __COMPAT_SCX_PICK_IDLE_IN_NODE);
		if (cpu >= 0) {
			*is_idle = true;
			goto out_put_cpumask;
		}
	}

	/*
	 * Search for any idle CPU in the scheduling domain.
	 */
	if (p_mask) {
		cpu = pick_idle_cpu_node(p_mask, node, 0);
		if (cpu >= 0) {
			*is_idle = true;
			goto out_put_cpumask;
		}
	}

	/*
	 * Search for any idle CPU usable by the task.
	 */
	if (p_mask != p->cpus_ptr) {
		cpu = pick_idle_cpu_node(p->cpus_ptr, node, 0);
		if (cpu >= 0) {
			*is_idle = true;
			goto out_put_cpumask;
		}
	}

out_put_cpumask:
	scx_bpf_put_cpumask(idle_cpumask);
	scx_bpf_put_cpumask(idle_smtmask);

	/*
	 * If we couldn't find any CPU, or in case of error, return the
	 * previously used CPU.
	 */
	if (cpu < 0)
		cpu = prev_cpu;

	return cpu;
}

/*
 * Return true if we can perform a direct dispatch on @cpu, false
 * otherwise.
 */
static inline bool can_direct_dispatch(s32 cpu)
{
	/*
	 * If @direct_dispatch is enabled always allow direct dispatch,
	 * otherwise allow it only if there are no other tasks queued to
	 * the DSQs.
	 */
	return direct_dispatch ?: !nr_tasks_waiting(cpu);
}

/*
 * Pick a target CPU for a task which is being woken up.
 *
 * If a task is dispatched here, ops.enqueue() will be skipped: task will be
 * dispatched directly to the CPU returned by this callback.
 */
s32 BPF_STRUCT_OPS(labeled_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	struct task_ctx *tctx;
	bool		 is_idle = false;
	s32		 cpu;

	if (is_throttled())
		return prev_cpu;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return -ENOENT;

	cpu = pick_idle_cpu(p, tctx, prev_cpu, wake_flags, &is_idle);
	if (is_idle && can_direct_dispatch(cpu)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(p, cpu), 0);
		__sync_fetch_and_add(&nr_direct_dispatches, 1);
	}

	return cpu;
}

/*
 * Try to wake up an idle CPU that can immediately process the task.
 *
 * Return true if a CPU has been kicked, false otherwise.
 */
static bool kick_idle_cpu(const struct task_ctx *tctx, s32 target_cpu,
			  bool idle_smt)
{
	const struct cpumask *mask;
	u64		      flags = idle_smt ? SCX_PICK_IDLE_CORE : 0;
	s32		      cpu;
	int		      node  = __COMPAT_scx_bpf_cpu_node(target_cpu);

	if (is_throttled())
		return false;

	/*
	 * No need to look for full-idle SMT cores if SMT is disabled.
	 */
	if (idle_smt && !smt_enabled)
		return false;

	/*
	 * Try to reuse the same CPU if idle.
	 */
	if (!idle_smt || is_fully_idle(target_cpu)) {
		if (scx_bpf_test_and_clear_cpu_idle(target_cpu)) {
			scx_bpf_kick_cpu(target_cpu, SCX_KICK_IDLE);
			return true;
		}
	}

	/*
	 * Look for any idle CPU usable by the task that can immediately
	 * execute the task, prioritizing SMT isolation and cache locality.
	 */
	mask = cast_mask(tctx->l2_cpumask);
	if (mask) {
		cpu = pick_idle_cpu_node(
			mask, node, flags | __COMPAT_SCX_PICK_IDLE_IN_NODE);
		if (cpu >= 0) {
			scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
			return true;
		}
	}
	mask = cast_mask(tctx->l3_cpumask);
	if (mask) {
		cpu = pick_idle_cpu_node(
			mask, node, flags | __COMPAT_SCX_PICK_IDLE_IN_NODE);
		if (cpu >= 0) {
			scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
			return true;
		}
	}

	return false;
}

/*
 * Return true if a CPU is busy (based on its utilization), false
 * otherwise.
 */
static bool is_cpu_busy(s32 cpu)
{
	const struct cpu_ctx *cctx;

	/*
	 * If no other tasks are contending for this CPU, consider the CPU
	 * as non-busy.
	 */
	if (!nr_tasks_waiting(cpu))
		return false;

	/*
	 * Determine whether a CPU is considered busy using the following logic:
	 *  - if a fixed threshold is provided (@cpu_busy_thresh), use it
	 *    directly;
	 *  - otherwise, compute a dynamic threshold as:
	 *        100% - global CPU user time %
	 *
	 * The dynamic threshold adapts to system load: when user time is
	 * high, the threshold decreases, making the scheduler more
	 * aggressive in migrating tasks to improve responsiveness. When
	 * user time is low, the threshold increases, encouraging task
	 * stickiness to improve cache locality while still preserving work
	 * conservation, since the system isn't overloaded.
	 */
	u64 cpu_thresh = cpu_busy_thresh >= 0 ? cpu_busy_thresh :
						(SCX_CPUPERF_ONE - cpu_util);

	/*
	 * If the target threshold is greater than 100% assume the CPU is
	 * never busy,
	 */
	if (cpu_thresh > SCX_CPUPERF_ONE)
		return false;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return false;

	/*
	 * Normalize the utilization in range [0 .. SCX_CPUPERF_ONE] and
	 * check if the current utilization exceeds the target threshold.
	 */
	return cctx->perf_lvl >= cpu_thresh;
}

/*
 * Attempt to dispatch a task directly to its assigned CPU.
 *
 * Return true if the task is dispatched, false otherwise.
 */
static bool try_direct_dispatch(struct task_struct *p, struct task_ctx *tctx,
				s32 prev_cpu, u64 enq_flags)
{
	bool is_idle = false, dispatched = false;
	s32  cpu = prev_cpu;

	/*
	 * Dispatch per-CPU kthreads directly on their assigned CPU if
	 * @local_kthreads is enabled.
	 *
	 * This allows to prioritize critical kernel threads that may
	 * potentially stall the entire system if they are blocked (i.e.,
	 * ksoftirqd/N, rcuop/N, etc.).
	 */
	if (local_kthreads && is_kthread(p) && p->nr_cpus_allowed == 1) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | prev_cpu, slice_max,
				   enq_flags);
		__sync_fetch_and_add(&nr_kthread_dispatches, 1);
		dispatched = true;

		goto out_kick;
	}

	/*
	 * Skip direct dispatch if the CPUs are forced to stay idle.
	 */
	if (is_throttled())
		return false;

	/*
	 * Skip direct dispatch if ops.select_cpu() was already called, as
	 * the task has already had an opportunity for direct dispatch
	 * there.
	 */
	if (__COMPAT_is_enq_cpu_selected(enq_flags))
		return false;

	/*
	 * Skip direct dispatch if the task was already running, since we
	 * only want to consider migrations on task wakeup.
	 *
	 * While this is typically handled in ops.select_cpu(), remote
	 * wakeups (ttwu_queue) skip that callback, so we need to handle
	 * migration here.
	 *
	 * However, if the task was re-enqueued due to a higher scheduling
	 * class stealing the CPU it was previously queued on, give it a
	 * chance to migrate to a different CPU.
	 */
	if (!(enq_flags & SCX_ENQ_REENQ) && scx_bpf_task_running(p))
		return false;

	/*
	 * Tagged tasks with a placement choice go through the unified
	 * preferred-CPU decision in ops.enqueue().  Per-CPU /
	 * migration-disabled tasks are excluded by has_tag_preference().
	 */
	if (has_tag_preference(p))
		return false;

	/*
	 * If the CPU is not busy dispatch tasks in a round-robin fashion.
	 */
	if (direct_dispatch && !is_cpu_busy(cpu) &&
	    !unshared_preempt_avoid(p, cpu)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu,
				   task_slice(p, cpu), enq_flags);
		__sync_fetch_and_add(&nr_direct_dispatches, 1);
		dispatched = true;

		goto out_kick;
	}

	/*
	 * If the task can only run on a single CPU and that CPU is idle,
	 * perform a direct dispatch.
	 */
	if (is_pcpu_task(p)) {
		if (can_direct_dispatch(cpu) &&
		    scx_bpf_test_and_clear_cpu_idle(cpu)) {
			scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(p, cpu),
					   enq_flags);
			__sync_fetch_and_add(&nr_direct_dispatches, 1);
			dispatched = true;

			goto out_kick;
		}

		/*
		 * No need to check for other CPUs if the task can only run
		 * on a single one.
		 */
		return false;
	}

	/*
	 * Try to pick an idle CPU close to the one the task is using.
	 */
	cpu = pick_idle_cpu(p, tctx, prev_cpu, 0, &is_idle);
	if (!is_idle)
		return false;

	if (can_direct_dispatch(cpu)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | cpu,
				   task_slice(p, cpu), 0);
		__sync_fetch_and_add(&nr_direct_dispatches, 1);
		dispatched = true;
	}

out_kick:
	/*
	 * Kick the CPU even if we didn't directly dispatch, so it can be
	 * clear its idle state (transitioning from idle->awake->idle) or
	 * consume another task from the CPU DSQ.
	 */
	scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);

	return dispatched;
}

/*
 * Return true if the @p can be enqueued to the @cpu DSQ, false otherwise.
 */
static bool can_enqueue_to_cpu(struct task_struct *p, s32 cpu, bool is_idle)
{
	/* An idle CPU has no running holder, so avoidance is unnecessary. */
	if (!is_idle && unshared_preempt_avoid(p, cpu))
		return false;

	if (local_pcpu && is_pcpu_task(p))
		return true;

	return !is_cpu_busy(cpu);
}

/*
 * Dispatch all the other tasks that were not dispatched directly in
 * select_cpu().
 */
void BPF_STRUCT_OPS(labeled_enqueue, struct task_struct *p, u64 enq_flags)
{
	const struct cpumask *idle_cpumask;
	struct task_ctx	     *tctx;
	s32		      prev_cpu = scx_bpf_task_cpu(p);

	/*
	 * Dispatch regular tasks to the shared DSQ.
	 */
	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * No need to update the task's deadline if it was re-enqueued due
	 * a higher scheduling class stealing the CPU (as the task didn't
	 * actually run).
	 */
	if (!(enq_flags & SCX_ENQ_REENQ))
		update_task_deadline(p, tctx);

	/*
	 * Try to dispatch the task directly, if possible.
	 */
	if (try_direct_dispatch(p, tctx, prev_cpu, enq_flags))
		return;

	/*
	 * Resolve the tag-preferred CPU, then apply the same cpu/node policy
	 * to every task: direct dispatch if idle, per-CPU DSQ if not
	 * saturated, per-node DSQ otherwise.
	 */
	bool is_idle	 = false;
	s32  target_cpu	 = prev_cpu;
	int  target_node;

	if (has_tag_preference(p)) {
		s32 preferred = pick_preferred_cpu(p, tctx, prev_cpu, &is_idle);

		if (preferred >= 0)
			target_cpu = preferred;
	} else {
		clear_tag_mask(tctx);
	}
	target_node = __COMPAT_scx_bpf_cpu_node(target_cpu);

	if (is_idle && can_direct_dispatch(target_cpu)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | target_cpu,
				   task_slice(p, target_cpu), enq_flags);
		__sync_fetch_and_add(&nr_direct_dispatches, 1);
		return;
	}

	if (!scx_bpf_task_running(p) &&
	    can_enqueue_to_cpu(p, target_cpu, is_idle)) {
		scx_bpf_dsq_insert_vtime(p, cpu_to_dsq(target_cpu),
					 task_slice(p, target_cpu),
					 p->scx.dsq_vtime, enq_flags);
		__sync_fetch_and_add(&nr_shared_dispatches, 1);
		scx_bpf_kick_cpu(target_cpu, SCX_KICK_IDLE);
		return;
	}

	/*
	 * No usable per-CPU target: fall back to the per-node DSQ near the
	 * target CPU.
	 */
	scx_bpf_dsq_insert_vtime(p, node_to_dsq(target_node),
				 task_slice(p, target_cpu),
				 p->scx.dsq_vtime, enq_flags);
	__sync_fetch_and_add(&nr_shared_dispatches, 1);

	/*
	 * Refresh the task domain around the target CPU, so the proactive
	 * wakeup below stays in the same node/LLC as the placement target.
	 */
	if (tctx->recent_used_cpu != target_cpu)
		task_update_domain(p, tctx, target_cpu, p->cpus_ptr);

	/*
	 * If there are idle CPUs in the target node, proactively wake one
	 * so it can immediately execute the task if the target CPU is busy.
	 */
	idle_cpumask = get_idle_cpumask_node(target_node);
	if (!bpf_cpumask_empty(idle_cpumask))
		if (!kick_idle_cpu(tctx, target_cpu, true))
			kick_idle_cpu(tctx, target_cpu, false);
	scx_bpf_put_cpumask(idle_cpumask);
}

/*
 * Return true if the task can keep running on its current CPU, false if
 * the task should migrate.
 */
static bool keep_running(const struct task_struct *p, s32 cpu)
{
	int		      node    = __COMPAT_scx_bpf_cpu_node(cpu);
	const struct cpumask *primary = cast_mask(primary_cpumask), *smt;
	const struct cpumask *idle_smtmask, *idle_cpumask;
	struct bpf_cpumask   *tag_mask;
	struct task_ctx	     *tctx;
	struct cpu_ctx	     *cctx;
	bool		      ret;

	/* Do not keep running if the task doesn't need to run */
	if (!is_queued(p))
		return false;

	/*
	 * Do not keep a tagged task on a CPU outside its tag mask; let the
	 * enqueue path place it back into the ideal set.
	 */
	tctx = try_lookup_task_ctx(p);
	if (tctx && tctx->has_tag_mask) {
		tag_mask = tctx->tag_cpumask;
		if (tag_mask &&
		    !bpf_cpumask_test_cpu(cpu, cast_mask(tag_mask)))
			return false;
	}

	/*
	 * Do not keep running if the CPU is not in the primary domain and
	 * the task can use the primary domain.
	 */
	if (primary && bpf_cpumask_intersects(primary, p->cpus_ptr) &&
	    !bpf_cpumask_test_cpu(cpu, primary))
		return false;

	/*
	 * Keep running only if the task is on a full-idle SMT core (or SMT
	 * is disabled).
	 */
	if (!smt_enabled)
		return true;

	/*
	 * If the task can only run on this CPU, keep it running.
	 */
	if (p->nr_cpus_allowed == 1)
		return true;

	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return false;

	smt = cast_mask(cctx->smt_cpumask);
	if (!smt)
		return false;

	idle_smtmask = get_idle_smtmask_node(node);
	idle_cpumask = get_idle_cpumask_node(node);

	/*
	 * If the task is running in a full-idle SMT core or if all the SMT
	 * cores in the system are busy (they all have at least one busy
	 * sibling), keep the task running on its current CPU.
	 */
	ret = bpf_cpumask_subset(smt, idle_cpumask) ||
	      bpf_cpumask_empty(idle_smtmask);

	scx_bpf_put_cpumask(idle_cpumask);
	scx_bpf_put_cpumask(idle_smtmask);

	return ret;
}

/*
 * Look for a task in the per-node DSQ whose tag mask includes @cpu.
 *
 * The scan is bounded to avoid walking an arbitrarily long node DSQ; if no
 * match is found, the caller falls back to the normal move_to_local().
 */
static bool dispatch_tagged_task(s32 cpu, int node)
{
	struct task_struct *p;
	u64 dsq_id = node_to_dsq(node);
	u32 scanned = 0;
	bool moved = false, tagged = false;

	if (!nr_tagged)
		return false;

	if (!scx_bpf_dsq_nr_queued(dsq_id))
		return false;

	bpf_rcu_read_lock();
	bpf_for_each(scx_dsq, p, dsq_id, 0) {
		struct task_struct *task;
		struct bpf_cpumask *tag_mask;
		struct task_ctx *tctx;
		bool is_tagged;
		s32 pid = p->pid;

		if (scanned >= TAG_SCAN_MAX) {
			__sync_fetch_and_add(&nr_tag_scan_exceeded, 1);
			break;
		}
		scanned++;

		/*
		 * Re-acquire the task: the verifier doesn't trust the DSQ
		 * iterator pointer for task storage access.
		 */
		task = bpf_task_from_pid(pid);
		if (!task)
			break;

		if (!bpf_cpumask_test_cpu(cpu, task->cpus_ptr)) {
			bpf_task_release(task);
			continue;
		}

		tctx = try_lookup_task_ctx(task);
		if (!tctx) {
			bpf_task_release(task);
			continue;
		}

		is_tagged = tctx->has_tag_mask;
		if (is_tagged) {
			tag_mask = tctx->tag_cpumask;
			if (!tag_mask ||
			    !bpf_cpumask_test_cpu(cpu, cast_mask(tag_mask))) {
				bpf_task_release(task);
				continue;
			}
		}

		if (scx_bpf_dsq_move(BPF_FOR_EACH_ITER, task,
				     SCX_DSQ_LOCAL_ON | cpu, 0)) {
			moved  = true;
			tagged = is_tagged;
		}
		bpf_task_release(task);
		break;
	}
	bpf_rcu_read_unlock();

	if (scanned)
		__sync_fetch_and_add(&nr_tag_scan_len, scanned);

	if (moved) {
		if (tagged)
			__sync_fetch_and_add(&nr_tag_ideal_hits, 1);
		return true;
	}

	__sync_fetch_and_add(&nr_tag_fallbacks, 1);
	return false;
}

void BPF_STRUCT_OPS(labeled_dispatch, s32 cpu, struct task_struct *prev)
{
	int node = __COMPAT_scx_bpf_cpu_node(cpu);

	/*
	 * Let the CPU go idle if the system is throttled.
	 */
	if (is_throttled())
		return;

	/*
	 * Try to consume a task from the per-CPU DSQ.
	 */
	if (scx_bpf_dsq_move_to_local(cpu_to_dsq(cpu)))
		return;

	/*
	 * Prefer a task whose tag mask includes this CPU; otherwise consume
	 * the per-node DSQ normally.
	 */
	if (dispatch_tagged_task(cpu, node))
		return;

	if (scx_bpf_dsq_move_to_local(node_to_dsq(node)))
		return;

	/*
	 * If the current task expired its time slice and no other task wants
	 * to run, simply replenish its time slice and let it run for another
	 * round on the same CPU.
	 */
	if (prev && keep_running(prev, cpu))
		prev->scx.slice = task_slice(prev, cpu);
}

/*
 * Exponential weighted moving average (EWMA).
 *
 * Copied from scx_lavd. Returns the new average as:
 *
 *	new_avg := (old_avg * .75) + (new_val * .25);
 */
static u64 calc_avg(u64 old_val, u64 new_val)
{
	return (old_val - (old_val >> 2)) + (new_val >> 2);
}

/*
 * Evaluate the EWMA limited to the range [low ... high]
 */
static u64 calc_avg_clamp(u64 old_val, u64 new_val, u64 low, u64 high)
{
	return CLAMP(calc_avg(old_val, new_val), low, high);
}

/*
 * Update CPU load and scale target performance level accordingly.
 */
static void update_cpu_load(struct task_struct *p, struct task_ctx *tctx)
{
	u64		now = scx_bpf_now();
	s32		cpu = scx_bpf_task_cpu(p);
	u64		perf_lvl, delta_runtime, delta_t;
	struct cpu_ctx *cctx;

	/*
	 * For non-interactive tasks determine their cpufreq scaling factor as
	 * a function of their CPU utilization.
	 */
	cctx = try_lookup_cpu_ctx(cpu);
	if (!cctx)
		return;

	/*
	 * Evaluate dynamic cpuperf scaling factor using the average CPU
	 * utilization, normalized in the range [0 .. SCX_CPUPERF_ONE].
	 */
	delta_t = now - cctx->last_running;
	if (!delta_t)
		return;

	/*
	 * Refresh target performance level.
	 */
	delta_runtime = cctx->tot_runtime - cctx->prev_runtime;
	perf_lvl =
		MIN(delta_runtime * SCX_CPUPERF_ONE / delta_t, SCX_CPUPERF_ONE);

	/*
	 * Use a moving average to evaluate the target performance level,
	 * giving more priority to the current average, so that we can
	 * react faster at CPU load variations and at the same time smooth
	 * the short spikes.
	 */
	cctx->perf_lvl = calc_avg(perf_lvl, cctx->perf_lvl);

	/*
	 * Refresh the dynamic cpuperf scaling factor if needed.
	 *
	 * Apply hysteresis to the scaling factor:
	 *  - if utilization is above the high threshold, bump to max;
	 *  - if it's below the low threshold, scale down to half capacity;
	 *  - otherwise, maintain the smoothed perf level.
	 */
	if (cpufreq_perf_lvl < 0) {
		if (cctx->perf_lvl >= CPUFREQ_HIGH_THRESH)
			perf_lvl = SCX_CPUPERF_ONE;
		else if (cctx->perf_lvl <= CPUFREQ_LOW_THRESH)
			perf_lvl = SCX_CPUPERF_ONE / 2;
		else
			perf_lvl = cctx->perf_lvl;
		scx_bpf_cpuperf_set(cpu, perf_lvl);
	}

	cctx->last_running = now;
	cctx->prev_runtime = cctx->tot_runtime;
}

void BPF_STRUCT_OPS(labeled_running, struct task_struct *p)
{
	struct task_ctx *tctx;

	__sync_fetch_and_add(&nr_running, 1);

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	if (unshared_slice_fallback && tctx->unshared_extend_slice_cnt > 0) {
		if (!p->sched_hint_kaddr || !p->sched_hint_kaddr->unshared)
			tctx->unshared_extend_slice_cnt = 0;
	}

	tctx->last_run_at = scx_bpf_now();

	/*
	 * Adjust target CPU frequency before the task starts to run.
	 */
	update_cpu_load(p, tctx);

	/*
	 * Update the global vruntime as a new task is starting to use a
	 * CPU.
	 */
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

/*
 * Update task statistics when the task is releasing the CPU (either
 * voluntarily or because it expires its assigned time slice).
 */
void BPF_STRUCT_OPS(labeled_stopping, struct task_struct *p, bool runnable)
{
	u64		 now = scx_bpf_now(), slice;
	s32		 cpu = scx_bpf_task_cpu(p);
	struct cpu_ctx	*cctx;
	struct task_ctx *tctx;

	__sync_fetch_and_sub(&nr_running, 1);

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * Evaluate the time slice used by the task.
	 */
	slice = MIN(now - tctx->last_run_at, slice_max);

	/*
	 * Update task's execution time (exec_runtime), but never
	 * account more than @run_lag to prevent excessive
	 * de-prioritization of CPU-intensive tasks (which could
	 * lead to starvation).
	 */
	tctx->exec_runtime = MIN(tctx->exec_runtime + slice, run_lag);

	/*
	 * Update task's vruntime.
	 */
	p->scx.dsq_vtime +=
		scale_by_task_normalized_weight_inverse(p, slice);

	/*
	 * If the holder is about to be preempted and a more deserving waiter
	 * is blocked on the same lock, give it one extra slice.  This covers
	 * slice-end preemption that placement avoidance cannot prevent.
	 */
	if (unshared_slice_fallback && runnable) {
		struct unshared_key key;

		if (unshared_has_role(p, SCHED_HINT_UNSHARED_HELD) &&
		    unshared_key_from_hint(p, &key) &&
		    tctx->unshared_extend_slice_cnt < 1) {
			struct unshared_state *st;

			st = bpf_map_lookup_elem(&unshared_refcount, &key);
			if (st && st->count &&
			    time_before(st->min_vtime, p->scx.dsq_vtime)) {
				tctx->unshared_extend_slice_cnt++;
				p->scx.slice = task_slice(p, cpu);
			}
		}
	}

	/*
	 * Update CPU runtime.
	 */
	cctx = try_lookup_cpu_ctx(cpu);
	if (cctx)
		cctx->tot_runtime += now - cctx->last_running;
}

void BPF_STRUCT_OPS(labeled_runnable, struct task_struct *p, u64 enq_flags)
{
	const struct task_struct *current = (void *)bpf_get_current_task_btf();
	struct task_ctx		 *tctx;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	/*
	 * unshared_magic should be cleared when task is awaken.
	 */
	if (tctx->unshared_key.magic) {
		struct unshared_key key = tctx->unshared_key;

		unshared_waiter_del(&key);
		tctx->unshared_key.mm = 0;
		tctx->unshared_key.magic = 0;
		dbg_msg("%s[%d] runnable, magic = 0x%x", p->comm, p->pid,
			key.magic);
	}
	if (is_atomic_dense(p)) {
		u64 magic = get_atomic_dense_magic(p);

		if (tctx->atomic_magic && tctx->atomic_magic != magic) {
			atomic_hint_release(tctx->atomic_magic);
			tctx->atomic_magic = 0;
		}
		if (!tctx->atomic_magic && magic) {
			s32 cpu = scx_bpf_task_cpu(p);

			if (cpu >= 0) {
				atomic_hint_register(magic, (u32)cpu);
				tctx->atomic_magic = magic;
			}
		}
	} else if (tctx->atomic_magic) {
		atomic_hint_release(tctx->atomic_magic);
		tctx->atomic_magic = 0;
	}

	/*
	 * Track the memory key held by the task.  A new key can only be
	 * sampled from the hint here, but release always uses the key saved
	 * in tctx (quiescent must not recompute it).
	 */
	{
		struct memory_key key;

		if (memory_key_from_hint(p, &key)) {
			/*
			 * An equal key keeps its anchor to avoid churning the
			 * leader on every wakeup; a changed key must release
			 * the old registration first.
			 */
			if (tctx->memory_key.magic &&
			    (tctx->memory_key.mm != key.mm ||
			     tctx->memory_key.magic != key.magic))
				memory_hint_release(tctx);
			if (!tctx->memory_key.magic) {
				s32 cpu = scx_bpf_task_cpu(p);

				if (cpu >= 0)
					memory_hint_register(tctx, &key,
							    (u32)cpu);
			}
		} else if (tctx->memory_key.magic) {
			memory_hint_release(tctx);
		}
	}

	tctx->exec_runtime = 0;
	tctx->waker_pid	   = current->pid;
}

void BPF_STRUCT_OPS(labeled_quiescent, struct task_struct *p, u64 deq_flags)
{
	u64		 now = scx_bpf_now();
	s64		 delta_t;
	struct task_ctx *tctx;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	clear_tag_mask(tctx);

	if (tctx->atomic_magic) {
		atomic_hint_release(tctx->atomic_magic);
		tctx->atomic_magic = 0;
	}

	/*
	 * Release the exact key registered at runnable time.  On the exit
	 * path this is the only correct source: sched_hint_exit_task() has
	 * already cleared p->sched_hint_kaddr before the final dequeue.
	 */
	if (tctx->memory_key.magic)
		memory_hint_release(tctx);

	/*
	 * Update voluntary context switch rate only on task sleep events.
	 */
	if (!(deq_flags & SCX_DEQ_SLEEP))
		return;

	{
		struct unshared_key key;

		if (unshared_has_role(p, SCHED_HINT_UNSHARED_WAIT) &&
		    unshared_key_from_hint(p, &key)) {
			unshared_waiter_add(&key, p->scx.dsq_vtime);
			tctx->unshared_key = key;
			dbg_msg("%s[%d] is blocked, magic = 0x%x", p->comm,
				p->pid, key.magic);
		}
	}

	if (!max_avg_nvcsw)
		return;

	/*
	 * Refresh the average rate of voluntary context switches.
	 */
	delta_t = time_delta(now, tctx->last_sleep_at);
	if (delta_t > 0) {
		u64 nvcsw	    = slice_max / delta_t;

		tctx->avg_nvcsw	    = calc_avg_clamp(tctx->avg_nvcsw, nvcsw, 0,
						     max_avg_nvcsw);
		tctx->last_sleep_at = now;
	}
}

void BPF_STRUCT_OPS(labeled_set_cpumask, struct task_struct *p,
		    const struct cpumask *cpumask)
{
	s32		 cpu = bpf_get_smp_processor_id();
	struct task_ctx *tctx;

	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;

	task_update_domain(p, tctx, cpu, cpumask);
}

void BPF_STRUCT_OPS(labeled_enable, struct task_struct *p)
{
	/*
	 * Initialize the task vruntime to the current global vruntime.
	 */
	p->scx.dsq_vtime = vtime_now;
}

static int init_cpumask(struct bpf_cpumask **cpumask)
{
	struct bpf_cpumask *mask;
	int		    err = 0;

	/*
	 * Do nothing if the mask is already initialized.
	 */
	mask = *cpumask;
	if (mask)
		return 0;
	/*
	 * Create the CPU mask.
	 */
	err = calloc_cpumask(cpumask);
	if (!err)
		mask = *cpumask;
	if (!mask)
		err = -ENOMEM;

	return err;
}

s32 BPF_STRUCT_OPS(labeled_init_task, struct task_struct *p,
		   struct scx_init_task_args *args)
{
	s32		 cpu = bpf_get_smp_processor_id();
	struct task_ctx *tctx;
	int		 err;

	p->scx.dsq_vtime = vtime_now;
	tctx		 = bpf_task_storage_get(&task_ctx_stor, p, 0,
						BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!tctx)
		return -ENOMEM;

	/*
	 * Create task's primary cpumask.
	 */
	err = init_cpumask(&tctx->cpumask);
	if (err)
		return err;
	/*
	 * Create task's L2 cache cpumask.
	 */
	err = init_cpumask(&tctx->l2_cpumask);
	if (err)
		return err;
	/*
	 * Create task's L3 cache cpumask.
	 */
	err = init_cpumask(&tctx->l3_cpumask);
	if (err)
		return err;
	/*
	 * Create task's composed tag mask.
	 */
	err = init_cpumask(&tctx->tag_cpumask);
	if (err)
		return err;

	task_update_domain(p, tctx, cpu, p->cpus_ptr);

	return 0;
}

/*
 * Evaluate the amount of online CPUs.
 */
s32 get_nr_online_cpus(void)
{
	const struct cpumask *online_cpumask;
	int		      cpus;

	online_cpumask = scx_bpf_get_online_cpumask();
	cpus	       = bpf_cpumask_weight(online_cpumask);
	scx_bpf_put_cpumask(online_cpumask);

	return cpus;
}

SEC("syscall")
int enable_sibling_cpu(struct domain_arg *input)
{
	struct cpu_ctx	   *cctx;
	struct bpf_cpumask *mask, **pmask;
	int		    err = 0;

	cctx			= try_lookup_cpu_ctx(input->cpu_id);
	if (!cctx)
		return -ENOENT;

	/* Make sure the target CPU mask is initialized */
	switch (input->lvl_id) {
	case 0:
		pmask = &cctx->smt_cpumask;
		break;
	case 2:
		pmask = &cctx->l2_cpumask;
		break;
	case 3:
		pmask = &cctx->l3_cpumask;
		break;
	default:
		return -EINVAL;
	}
	err = init_cpumask(pmask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = *pmask;
	if (mask)
		bpf_cpumask_set_cpu(input->sibling_cpu_id, mask);
	bpf_rcu_read_unlock();

	return err;
}

SEC("syscall")
int enable_primary_cpu(struct cpu_arg *input)
{
	struct bpf_cpumask *mask;
	int		    err = 0;

	/* Make sure the primary CPU mask is initialized */
	err = init_cpumask(&primary_cpumask);
	if (err)
		return err;
	/*
	 * Enable the target CPU in the primary scheduling domain. If the
	 * target CPU is a negative value, clear the whole mask (this can be
	 * used to reset the primary domain).
	 */
	bpf_rcu_read_lock();
	mask = primary_cpumask;
	if (mask) {
		s32 cpu = input->cpu_id;

		if (cpu < 0)
			bpf_cpumask_clear(mask);
		else
			bpf_cpumask_set_cpu(cpu, mask);
	}
	bpf_rcu_read_unlock();

	return 0;
}

SEC("syscall")
int enable_int_dense_cpu(struct cpu_arg *input)
{
	struct bpf_cpumask *mask;
	int		    err = 0;

	err			= init_cpumask(&int_dense_cpumask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = int_dense_cpumask;
	if (mask) {
		s32 cpu = input->cpu_id;
		if (cpu < 0)
			bpf_cpumask_clear(mask);
		else
			bpf_cpumask_set_cpu(cpu, mask);
	}
	bpf_rcu_read_unlock();

	return 0;
}

SEC("syscall")
int enable_simd_dense_cpu(struct cpu_arg *input)
{
	struct bpf_cpumask *mask;
	int		    err = 0;

	err			= init_cpumask(&simd_dense_cpumask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = simd_dense_cpumask;
	if (mask) {
		s32 cpu = input->cpu_id;
		if (cpu < 0)
			bpf_cpumask_clear(mask);
		else
			bpf_cpumask_set_cpu(cpu, mask);
	}
	bpf_rcu_read_unlock();

	return 0;
}

/*
 * Initialize cpufreq performance level on all the online CPUs.
 */
static void init_cpuperf_target(void)
{
	const struct cpumask *online_cpumask;
	struct node_ctx	     *nctx;
	u64		      perf_lvl;
	int		      node;
	s32		      cpu;

	online_cpumask = scx_bpf_get_online_cpumask();
	bpf_for(cpu, 0, nr_cpu_ids)
	{
		if (!bpf_cpumask_test_cpu(cpu, online_cpumask))
			continue;

		/* Set the initial cpufreq performance level  */
		if (cpufreq_perf_lvl < 0)
			perf_lvl = SCX_CPUPERF_ONE;
		else
			perf_lvl = MIN(cpufreq_perf_lvl, SCX_CPUPERF_ONE);
		scx_bpf_cpuperf_set(cpu, perf_lvl);

		/* Evaluate the amount of online CPUs for each node */
		node = __COMPAT_scx_bpf_cpu_node(cpu);
		nctx = try_lookup_node_ctx(node);
		if (nctx)
			nctx->nr_cpus++;
	}
	scx_bpf_put_cpumask(online_cpumask);
}

/*
 * Tickless timer used to preempt CPUs.
 */
static int tickless_timerfn(void *map, int *key, struct bpf_timer *timer)
{
	s32 cpu;
	int err;

	/*
	 * Check if we need to preempt the running tasks.
	 */
	bpf_rcu_read_lock();
	bpf_for(cpu, 0, nr_cpu_ids)
	{
		struct task_struct *p = __COMPAT_scx_bpf_cpu_curr(cpu);

		/*
		 * Ignore CPU if idle task is running.
		 */
		if (!p || p->flags & PF_IDLE)
			continue;

		/*
		 * Ignore CPUs without any task waiting.
		 */
		if (!nr_tasks_waiting(cpu))
			continue;

		/*
		 * Set a finite time slice to the running task, so that it
		 * can be preempted.
		 */
		if (p->scx.slice == SCX_SLICE_INF)
			p->scx.slice = slice_min;
	}
	bpf_rcu_read_unlock();

	err = bpf_timer_start(timer, tick_interval_ns(), 0);
	if (err)
		scx_bpf_error("Failed to re-arm tickless timer");

	return 0;
}

/*
 * Throttle timer used to inject idle time across all the CPUs.
 */
static int throttle_timerfn(void *map, int *key, struct bpf_timer *timer)
{
	bool throttled = is_throttled();
	u64  flags, duration;
	s32  cpu;
	int  err;

	/*
	 * Stop the CPUs sending a preemption IPI (SCX_KICK_PREEMPT) if we
	 * need to interrupt the running tasks and inject the idle sleep.
	 *
	 * Otherwise, send a wakeup IPI to resume from the injected idle
	 * sleep.
	 */
	if (throttled) {
		flags	 = SCX_KICK_IDLE;
		duration = slice_max;
	} else {
		flags	 = SCX_KICK_PREEMPT;
		duration = throttle_ns;
	}

	/*
	 * Flip the throttled state.
	 */
	set_throttled(!throttled);

	bpf_for(cpu, 0, nr_cpu_ids) scx_bpf_kick_cpu(cpu, flags);

	/*
	 * Re-arm the duty-cycle timer setting the runtime or the idle time
	 * duration.
	 */
	err = bpf_timer_start(timer, duration, 0);
	if (err)
		scx_bpf_error("Failed to re-arm duty cycle timer");

	return 0;
}

/*
 * Refresh NUMA statistics.
 */
static int numa_timerfn(void *map, int *key, struct bpf_timer *timer)
{
	const struct cpumask *online_cpumask;
	struct node_ctx	     *nctx;
	int		      node, err;
	bool		      has_idle_nodes = false;
	s32		      cpu;

	/*
	 * Update node statistics.
	 */
	online_cpumask = scx_bpf_get_online_cpumask();
	bpf_for(cpu, 0, nr_cpu_ids)
	{
		struct cpu_ctx *cctx;

		if (!bpf_cpumask_test_cpu(cpu, online_cpumask))
			continue;

		cctx = try_lookup_cpu_ctx(cpu);
		if (!cctx)
			continue;

		node = __COMPAT_scx_bpf_cpu_node(cpu);
		nctx = try_lookup_node_ctx(node);
		if (!nctx)
			continue;

		nctx->tot_perf_lvl += cctx->perf_lvl;
	}
	scx_bpf_put_cpumask(online_cpumask);

	/*
	 * Update node utilization.
	 */
	bpf_for(node, 0, __COMPAT_scx_bpf_nr_node_ids())
	{
		nctx = try_lookup_node_ctx(node);
		if (!nctx || !nctx->nr_cpus)
			continue;

		/*
		 * Evaluate node utilization as the average perf_lvl among
		 * its CPUs.
		 */
		nctx->perf_lvl = nctx->tot_perf_lvl / nctx->nr_cpus;

		/*
		 * System has at least one idle node if its current
		 * utilization is 25% or below.
		 */
		if (nctx->perf_lvl <= SCX_CPUPERF_ONE / 4)
			has_idle_nodes = true;

		/*
		 * Reset partial performance level.
		 */
		nctx->tot_perf_lvl = 0;
	}

	/*
	 * Determine nodes that need a rebalance.
	 */
	bpf_for(node, 0, __COMPAT_scx_bpf_nr_node_ids())
	{
		nctx = try_lookup_node_ctx(node);
		if (!nctx)
			continue;

		/*
		 * If the current node utilization is 50% or more and there
		 * is at least an idle node in the system, trigger a
		 * rebalance.
		 */
		nctx->need_rebalance = has_idle_nodes &&
				       nctx->perf_lvl >= SCX_CPUPERF_ONE / 2;

		dbg_msg("node %d util %llu rebalance %d", node, nctx->perf_lvl,
			nctx->need_rebalance);
	}

	err = bpf_timer_start(timer, NSEC_PER_SEC, 0);
	if (err)
		scx_bpf_error("Failed to start NUMA timer");

	return 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(labeled_init)
{
	struct bpf_timer *timer;
	int		  err, node;
	s32		  cpu;
	u32		  key = 0;

	/* Initialize amount of online and possible CPUs */
	nr_online_cpus = get_nr_online_cpus();
	nr_cpu_ids     = scx_bpf_nr_cpu_ids();

	/* Initialize CPUs and NUMA properties */
	init_cpuperf_target();

	/* Create per-CPU DSQs */
	bpf_for(cpu, 0, nr_cpu_ids)
	{
		struct cpu_ctx *cctx;

		err = scx_bpf_create_dsq(cpu, __COMPAT_scx_bpf_cpu_node(cpu));
		if (err) {
			scx_bpf_error("failed to create DSQ %d: %d", cpu, err);
			return err;
		}

		cctx = try_lookup_cpu_ctx(cpu);
		if (!cctx) {
			scx_bpf_error("failed to lookup cpu_ctx %d", cpu);
			return -ENOENT;
		}
		err = init_cpumask(&cctx->tag_scratch);
		if (err) {
			scx_bpf_error("failed to init tag scratch on CPU %d: %d",
				      cpu, err);
			return err;
		}
	}

	/* Create per-node DSQs */
	bpf_for(node, 0, __COMPAT_scx_bpf_nr_node_ids())
	{
		err = scx_bpf_create_dsq(node_to_dsq(node), node);
		if (err) {
			scx_bpf_error("failed to create DSQ %d: %d", node, err);
			return err;
		}
	}

	/* Initialize the primary scheduling domain */
	err = init_cpumask(&primary_cpumask);
	if (err)
		return err;

	timer = bpf_map_lookup_elem(&tickless_timer, &key);
	if (!timer) {
		scx_bpf_error("Failed to lookup tickless timer");
		return -ESRCH;
	}

	/*
	 * Fire the tickless timer if tickless mode is enabled.
	 */
	if (tickless_sched) {
		bpf_timer_init(timer, &tickless_timer, CLOCK_MONOTONIC);
		bpf_timer_set_callback(timer, tickless_timerfn);
		err = bpf_timer_start(timer, tick_interval_ns(), 0);
		if (err) {
			scx_bpf_error("Failed to arm tickless timer");
			return err;
		}
	}

	timer = bpf_map_lookup_elem(&throttle_timer, &key);
	if (!timer) {
		scx_bpf_error("Failed to lookup throttle timer");
		return -ESRCH;
	}

	/*
	 * Fire the throttle timer if CPU throttling is enabled.
	 */
	if (throttle_ns) {
		bpf_timer_init(timer, &throttle_timer, CLOCK_MONOTONIC);
		bpf_timer_set_callback(timer, throttle_timerfn);
		err = bpf_timer_start(timer, slice_max, 0);
		if (err) {
			scx_bpf_error("Failed to arm throttle timer");
			return err;
		}
	}

	/* Do not update NUMA statistics if there's only one node */
	if (numa_disabled || __COMPAT_scx_bpf_nr_node_ids() <= 1)
		return 0;

	timer = bpf_map_lookup_elem(&numa_timer, &key);
	if (!timer) {
		scx_bpf_error("Failed to lookup NUMA timer");
		return -ESRCH;
	}

	bpf_timer_init(timer, &numa_timer, CLOCK_MONOTONIC);
	bpf_timer_set_callback(timer, numa_timerfn);
	err = bpf_timer_start(timer, NSEC_PER_SEC, 0);
	if (err) {
		scx_bpf_error("Failed to start NUMA timer");
		return err;
	}

	return 0;
}

void BPF_STRUCT_OPS(labeled_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(labeled_ops,
	       .select_cpu = (void *)labeled_select_cpu,
	       .enqueue	    = (void *)labeled_enqueue,
	       .dispatch    = (void *)labeled_dispatch,
	       .running	    = (void *)labeled_running,
	       .stopping    = (void *)labeled_stopping,
	       .runnable    = (void *)labeled_runnable,
	       .quiescent   = (void *)labeled_quiescent,
	       .set_cpumask = (void *)labeled_set_cpumask,
	       .enable	    = (void *)labeled_enable,
	       .init_task   = (void *)labeled_init_task,
	       .init	    = (void *)labeled_init,
	       .exit	    = (void *)labeled_exit,
	       .timeout_ms = 5000, .name = "labeled");
