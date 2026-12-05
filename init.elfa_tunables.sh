#!/vendor/bin/sh
# Maple I/O Scheduler Tuning
echo "maple" > /sys/block/sda/queue/scheduler
echo "128" > /sys/block/sda/queue/read_ahead_kb
# BORE Scheduler Tuning - More aggressive for responsiveness
echo "20" > /proc/sys/kernel/sched_burst_penalty_offset
echo "1024" > /proc/sys/kernel/sched_burst_penalty_scale
# Governor responsiveness (if schedutil)
if [ -d /sys/devices/system/cpu/cpufreq/policy0 ]; then
    echo "10000" > /sys/devices/system/cpu/cpufreq/policy0/schedutil/rate_limit_us
    echo "10000" > /sys/devices/system/cpu/cpufreq/policy4/schedutil/rate_limit_us
fi
