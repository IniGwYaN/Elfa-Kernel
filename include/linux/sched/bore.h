#ifndef _LINUX_SCHED_BORE_H
#define _LINUX_SCHED_BORE_H

#include <linux/types.h>

struct task_struct;

struct bore_ctx {
	u64 burst_time;
	u16 curr_penalty;
	u16 prev_penalty;
	u16 penalty;
};

extern unsigned int sysctl_sched_bore;
extern unsigned int sysctl_sched_burst_penalty_offset;
extern unsigned int sysctl_sched_burst_penalty_scale;
extern unsigned int sysctl_sched_burst_smoothness;
extern unsigned int sysctl_sched_burst_inherit_type;

void bore_fork(struct task_struct *p, struct task_struct *parent);
void bore_sleep(struct task_struct *p);
void bore_update(struct task_struct *p, u64 delta_exec);

static inline u16 bore_get_penalty(struct task_struct *p)
{
	return p->bore.penalty;
}

#endif /* _LINUX_SCHED_BORE_H */
