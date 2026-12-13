/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __THERMAL_CORE_DUMMY_H__
#define __THERMAL_CORE_DUMMY_H__
#include <linux/types.h>
#ifdef CONFIG_THERMAL_DUMMY
bool thermal_dummy_blocked(void);
#else
static inline bool thermal_dummy_blocked(void)
{
	return false;
}
#endif
#endif
