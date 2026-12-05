#!/vendor/bin/sh
# Maple I/O Scheduler Tuning
echo "maple" > /sys/block/sda/queue/scheduler
echo "128" > /sys/block/sda/queue/read_ahead_kb
# BORE Scheduler Tuning
echo "22" > /proc/sys/kernel/sched_burst_penalty_offset
echo "1280" > /proc/sys/kernel/sched_burst_penalty_scale
