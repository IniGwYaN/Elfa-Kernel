import os
base = os.path.join(os.getcwd(), "KernelSU", "kernel")
def rp(*p): return os.path.join(base, *p)

# 1. Gate KPM on CONFIG_KPM (4.9 can't compile kpm)
f = rp("kernel_compat.h")
s = open(f).read()
old = "#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)\n#define KSU_CAN_USE_KPM\n#endif"
new = "#if defined(CONFIG_KPM) && LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0)\n#define KSU_CAN_USE_KPM\n#endif"
assert old in s, "compat KPM anchor missing"
open(f, "w").write(s.replace(old, new))

# 2. symbol_resolver.c: linux/sched/signal.h absent on 4.9
f = rp("infra", "symbol_resolver.c")
s = open(f).read()
old = '#include <linux/sched/signal.h>\n'
new = ('#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 12, 0)\n'
       '#include <linux/sched/signal.h>\n'
       '#else\n#include <linux/sched.h>\n#endif\n')
assert old in s, "symbol_resolver include anchor missing"
open(f, "w").write(s.replace(old, new, 1))

# 3. kvcalloc shim in kernel_includes.h (4.9 lacks kvcalloc/kvmalloc)
f = rp("kernel_includes.h")
s = open(f).read()
marker = "#endif // __KSU_H_KERNEL_INCLUDES"
shim = ("\n/* 4.9 compat: kvcalloc absent */\n"
        "#ifndef kvcalloc\n"
        "#define kvcalloc(n, size, flags) kzalloc((n) * (size), (flags))\n"
        "#endif\n")
assert marker in s, "kernel_includes endif marker missing"
open(f, "w").write(s.replace(marker, shim + marker, 1))

# 4. current_sid() fallback in selinux.c (uses security_task_getsecid)
f = rp("selinux", "selinux.c")
s = open(f).read()
fb = ("#ifndef KSU_COMPAT_HAS_CURRENT_SID\n"
      "static inline u32 current_sid(void)\n{\n    u32 sid;\n"
      "    security_task_getsecid(current, &sid);\n    return sid;\n}\n"
      "#endif\n\n")
if s.startswith(fb):
    print("selinux fallback already present")
else:
    open(f, "w").write(fb + s)

print("sukisu 4.9 compat applied")
