/*
 * CPUFreq helper exports for external governors.
 *
 * 4.9 keeps decay_load() and runnable_avg_yN_inv[] file-static inside
 * kernel/sched/fair.c, so the PELT decay is replicated here.
 */

#include <linux/cpufreq.h>
#include <linux/sched/cpufreq.h>
#include <linux/sched/topology.h>

#include "sched.h"

#define RFX_LOAD_AVG_PERIOD 32

/* Precomputed fixed inverse multiplies for multiplication by y^n */
static const u32 rfx_runnable_avg_yN_inv[] = {
	0xffffffff, 0xfa83b2da, 0xf5257d14, 0xefe4b99a, 0xeac0c6e6, 0xe5b906e6,
	0xe0ccdeeb, 0xdbfbb796, 0xd744fcc9, 0xd2a81d91, 0xce248c14, 0xc9b9bd85,
	0xc5672a10, 0xc12c4cc9, 0xbd08a39e, 0xb8fbaf46, 0xb504f333, 0xb123f581,
	0xad583ee9, 0xa9a15ab4, 0xa5fed6a9, 0xa2704302, 0x9ef5325f, 0x9b8d39b9,
	0x9837f050, 0x94f4efa8, 0x91c3d373, 0x8ea4398a, 0x8b95c1e3, 0x88980e80,
	0x85aac367, 0x82cd8698,
};

/*
 * Approximate:
 *   val * y^n,    where y^32 ~= 0.5 (~1 scheduling period)
 */
static u64 rfx_decay_load(u64 val, u64 n)
{
	unsigned int local_n;

	if (!n)
		return val;
	else if (unlikely(n > RFX_LOAD_AVG_PERIOD * 63))
		return 0;

	/* after bounds checking we can collapse to 32-bit */
	local_n = n;

	if (unlikely(local_n >= RFX_LOAD_AVG_PERIOD)) {
		val >>= local_n / RFX_LOAD_AVG_PERIOD;
		local_n %= RFX_LOAD_AVG_PERIOD;
	}

	return mul_u64_u32_shr(val, rfx_runnable_avg_yN_inv[local_n], 32);
}

u64 cpufreq_pelt_decay(u64 val, u64 delta_ns)
{
	return rfx_decay_load(val, delta_ns >> 20);
}
EXPORT_SYMBOL_GPL(cpufreq_pelt_decay);

unsigned long cpufreq_get_capacity_ref_freq(struct cpufreq_policy *policy)
{
	return policy->cpuinfo.max_freq;
}
EXPORT_SYMBOL_GPL(cpufreq_get_capacity_ref_freq);

void cpufreq_get_effective_util(int cpu, unsigned long boost,
			       unsigned long *out_util,
			       unsigned long *out_bw_min,
			       unsigned long *out_bw_max)
{
	unsigned long cap = arch_scale_cpu_capacity(NULL, cpu);
	unsigned long util = min(cpu_rq(cpu)->cfs.avg.util_avg, cap);

	util = max(util, boost);

	*out_bw_min = util;
	*out_bw_max = cap;
	*out_util = util;
}
EXPORT_SYMBOL_GPL(cpufreq_get_effective_util);

bool cpufreq_cpu_dl_bw_exceeded(int cpu, unsigned long bw_min)
{
	return false;
}
EXPORT_SYMBOL_GPL(cpufreq_cpu_dl_bw_exceeded);
