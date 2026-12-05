#!/vendor/bin/sh
# Maple I/O Scheduler Tuning
echo "maple" > /sys/block/sda/queue/scheduler
echo "128" > /sys/block/sda/queue/read_ahead_kb

# BORE Scheduler Tuning
echo "20" > /proc/sys/kernel/sched_burst_penalty_offset
echo "1024" > /proc/sys/kernel/sched_burst_penalty_scale

# Schedutil Governor Tuning
if [ -d /sys/devices/system/cpu/cpufreq/policy0 ]; then
    echo "10000" > /sys/devices/system/cpu/cpufreq/policy0/schedutil/rate_limit_us
    echo "10000" > /sys/devices/system/cpu/cpufreq/policy4/schedutil/rate_limit_us
fi

# Aggressive Hotplug Tuning (Hotplug Off)
# We disable standard hotplug to allow BORE/Schedutil to manage cores more naturally,
# but ensure min cores are online for instant response.
# Ensure all cores are online for performance consistency.
echo "1" > /sys/devices/system/cpu/cpu1/online
echo "1" > /sys/devices/system/cpu/cpu2/online
echo "1" > /sys/devices/system/cpu/cpu3/online
echo "1" > /sys/devices/system/cpu/cpu4/online
echo "1" > /sys/devices/system/cpu/cpu5/online
echo "1" > /sys/devices/system/cpu/cpu6/online
echo "1" > /sys/devices/system/cpu/cpu7/online
