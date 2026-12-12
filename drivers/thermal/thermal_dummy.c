// SPDX-License-Identifier: GPL-2.0
/*
 * Real temperatures reported to userspace, cooling requests dropped.
 */

#include <linux/thermal.h>

#include "thermal_core.h"

bool thermal_dummy_temp(int *temp)
{
	return false;
}

bool thermal_dummy_blocked(void)
{
	return true;
}
