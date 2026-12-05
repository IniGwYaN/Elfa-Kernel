#ifndef _LINUX_SCHED_BORE_H
#define _LINUX_SCHED_BORE_H

#include <linux/types.h>

struct task_struct;

#define BORE_BC_TIMESTAMP_SHIFT 20

union bore_bc {
	u64 value;
	struct {
		u32 penalty;
		u32 timestamp;
	};
};

struct bore_ctx {
	u64 burst_time;
	u16 curr_penalty;
	u16 prev_penalty;
	u16 penalty;
	u8  score;
	bool stop_update;
	bool futex_waiting;
	union bore_bc group;
	union bore_bc subtree;
};

extern void update_curr_bore(struct task_struct *p, u64 delta_exec);
extern void task_fork_bore(struct task_struct *p, struct task_struct *parent, u64 clone_flags, u64 now);
extern void restart_burst_bore(struct task_struct *p);
extern void reset_task_bore(struct task_struct *p);
extern u8 effective_prio_bore(struct task_struct *p);
extern void sched_init_bore(void);

#endif /* _LINUX_SCHED_BORE_H */
