#!/usr/bin/env bash
# Chimera V4 (4.9 Non-GKI) + KernelSU @43d8ce60 (shoey63, susfs v2.2.0 ABI-matching)
# Source ALREADY ships full SUSFS v2.2 + hooks matching this exact driver ABI.
# NO susfs patch applied (source has it), NO extra hook rewrite beyond selinux transition.
set -e
KROOT=$(pwd)
echo "[+] KernelSU (43d8ce60) driver drop-in"

# ---------- 1. KernelSU @ 43d8ce60 (ABI-matching commit) ----------
rm -rf /tmp/SukiSU drivers/kernelsu
git clone --filter=blob:none https://github.com/shoey63/KernelSU /tmp/SukiSU 2>/dev/null
git -C /tmp/SukiSU checkout 43d8ce603a2a61845aafa612efc2878ccbfe1618 2>/dev/null
mkdir -p drivers/kernelsu
cp -a /tmp/SukiSU/kernel/. drivers/kernelsu/
# top-level uapi/ (app_profile.h etc) lives outside kernel/ in this repo
cp -a /tmp/SukiSU/uapi drivers/kernelsu/

# ---------- 1b. 4.9 compatibility fixes in copied driver ----------
# syscall_fn_t does not exist pre-5.0; syscall hooks are non-SUSFS only,
# so exclude the header where it is included unconditionally.
python3 - <<'PY'
import os, re
D="drivers/kernelsu"
def patch(p, sub):
    f=os.path.join(D,p)
    if not os.path.exists(f): return
    s=open(f).read()
    if sub(s)!=s:
        open(f,"w").write(sub(s))
        print("patched",p)
# 1) guard syscall_hook.h includes with non-SUSFS
def g1(s):
    return s.replace('#include "hook/syscall_hook.h"',
        '#ifndef CONFIG_KSU_SUSFS\n#include "hook/syscall_hook.h"\n#endif')
for p in ["core/init.c","feature/sucompat.c","runtime/ksud_integration.c"]:
    patch(p,g1)
# 2) MODULE_IMPORT_NS fallback (4.9 lacks it)
# 3) 4.9 header mapping: newer kernel include names -> 4.9 equivalents
# 3b) missing-API fallbacks for 4.9
def api_fallback(p):
    f=os.path.join(D,p)
    if not os.path.exists(f): return
    s=open(f).read()
    if "strncpy_from_user_nofault" in s:
        s = s.replace("""#include <linux/uaccess.h>""","""#include <linux/uaccess.h>
#ifndef strncpy_from_user_nofault
#define strncpy_from_user_nofault(dst, src, cnt) strncpy_from_user(dst, src, cnt)
#endif""",1)
        open(f,"w").write(s)
        print("api fallback:",p)
api_fallback("feature/sucompat.c")
# 3c) rewrite lsm_hook.c for 4.9 (security_hook_heads uses list_head, not hlist)
LSM_49 = """#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/lsm_hooks.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/version.h>

#include "infra/symbol_resolver.h"
#include "hook/lsm_hook.h"
#include "hook/patch_memory.h"
#include "klog.h"

struct ksu_lsm_hook_entry {
    struct ksu_lsm_hook *hook;
};

static DEFINE_MUTEX(ksu_lsm_hook_lock);
static struct ksu_lsm_hook_entry ksu_lsm_hook_entries[16];
static int ksu_lsm_hook_count;

static bool ksu_lsm_hook_is_tracked(struct ksu_lsm_hook *hook)
{
    int i;
    for (i = 0; i < ksu_lsm_hook_count; i++)
        if (ksu_lsm_hook_entries[i].hook == hook)
            return true;
    return false;
}

static int ksu_lsm_hook_track(struct ksu_lsm_hook *hook)
{
    if (ksu_lsm_hook_is_tracked(hook))
        return 0;
    if (ksu_lsm_hook_count >= ARRAY_SIZE(ksu_lsm_hook_entries))
        return -ENOSPC;
    ksu_lsm_hook_entries[ksu_lsm_hook_count++].hook = hook;
    return 0;
}

static void ksu_lsm_hook_untrack(struct ksu_lsm_hook *hook)
{
    int i;
    for (i = 0; i < ksu_lsm_hook_count; i++) {
        if (ksu_lsm_hook_entries[i].hook != hook)
            continue;
        ksu_lsm_hook_entries[i] = ksu_lsm_hook_entries[--ksu_lsm_hook_count];
        return;
    }
}

static int ksu_lsm_hook_patch_slot(void **slot, void *value)
{
    int ret = ksu_patch_text(slot, &value, sizeof(value), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (!ret)
        smp_wmb();
    return ret;
}

int ksu_lsm_hook(struct ksu_lsm_hook *hook)
{
    int ret = 0;
    struct list_head *head;
    struct list_head *head_end;
    struct security_hook_list *entry;
    unsigned long heads_addr, heads_size;
    void *target;
    const char *target_name;
    struct security_hook_list *selected_entry = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;

    if (!hook || !hook->replacement)
        return -EINVAL;

    mutex_lock(&ksu_lsm_hook_lock);

    if (hook->entry) {
        ret = -EALREADY;
        goto out_unlock;
    }

    target_name = hook->target_name;
    if (!target_name) {
        ret = -EINVAL;
        goto out_unlock;
    }

    target = hook->original;
    if (!target) {
        target = ksu_resolve_symbol_for_functable_hook(target_name);
        if (!target) {
            ret = -ENOENT;
            goto out_unlock;
        }
    }

    heads_addr = find_kernel_symbol_exact("security_hook_heads");
    if (!heads_addr) {
        ret = -ENOENT;
        goto out_unlock;
    }
    heads_size = sizeof(struct security_hook_heads);
    if (!kallsyms_lookup_size_offset(heads_addr, &heads_size, NULL))
        pr_warn("lookup head size failed");

    head = (struct list_head *)heads_addr;
    head_end = (struct list_head *)(heads_addr + heads_size);

    for (; head < head_end; head++) {
        list_for_each_entry(entry, head, list) {
            void **slot = (void **)((char *)entry + hook->hook_offset);
            void *current_origin = READ_ONCE(*slot);
            int j;
            for (j = 0; j < ksu_lsm_hook_count; j++) {
                if (ksu_lsm_hook_entries[j].hook->replacement == current_origin) {
                    current_origin = ksu_lsm_hook_entries[j].hook->original;
                    break;
                }
            }
            if (current_origin == hook->replacement) {
                ret = -EALREADY;
                goto out_unlock;
            }
            if (current_origin == target) {
                selected_entry = entry;
                selected_slot = slot;
                selected_origin = current_origin;
                break;
            }
        }
        if (selected_entry)
            break;
    }

    if (!selected_entry) {
        ret = -ENOENT;
        goto out_unlock;
    }

    ret = ksu_lsm_hook_track(hook);
    if (ret)
        goto out_unlock;

    if (ksu_lsm_hook_patch_slot(selected_slot, hook->replacement)) {
        ret = -EFAULT;
        goto out_untrack;
    }

    hook->entry = selected_entry;
    hook->original = selected_origin;
    pr_info("lsm_hook: patched %s hook slot %px from %px to %px", hook->head_name ?: "unknown",
            selected_slot, selected_origin, hook->replacement);
    goto out_unlock;

out_untrack:
    ksu_lsm_hook_untrack(hook);
out_unlock:
    mutex_unlock(&ksu_lsm_hook_lock);
    return ret;
}

void ksu_lsm_unhook(struct ksu_lsm_hook *hook)
{
    void **slot;
    mutex_lock(&ksu_lsm_hook_lock);
    if (!hook->entry) {
        mutex_unlock(&ksu_lsm_hook_lock);
        return;
    }
    slot = (void **)((char *)hook->entry + hook->hook_offset);
    if (ksu_lsm_hook_patch_slot(slot, hook->original)) {
        pr_err("lsm_hook: failed to restore %s", hook->head_name ?: "unknown");
        mutex_unlock(&ksu_lsm_hook_lock);
        return;
    }
    synchronize_rcu();
    ksu_lsm_hook_untrack(hook);
    hook->entry = NULL;
    mutex_unlock(&ksu_lsm_hook_lock);
}

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook)
{
    return ksu_lsm_hook(hook);
}

void ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook)
{
    ksu_lsm_unhook(hook);
}

void __init ksu_lsm_hook_init(void)
{
    pr_info("lsm_hook: init, tracked hooks=%d", READ_ONCE(ksu_lsm_hook_count));
}

void __exit ksu_lsm_hook_exit(void)
{
    struct ksu_lsm_hook *hooks[ARRAY_SIZE(ksu_lsm_hook_entries)];
    int count, i;
    mutex_lock(&ksu_lsm_hook_lock);
    count = ksu_lsm_hook_count;
    for (i = 0; i < count; i++)
        hooks[i] = ksu_lsm_hook_entries[i].hook;
    mutex_unlock(&ksu_lsm_hook_lock);
    for (i = count - 1; i >= 0; i--)
        ksu_lsm_unhook(hooks[i]);
}
"""
open(os.path.join(D,"hook/lsm_hook.c"),"w").write(LSM_49)
print("lsm_hook.c rewritten for 4.9")
# 3d) rewrite arm64 patch_memory.c for 4.9 (4-level paging, no p4d)
PM_49 = """/* SPDX-License-Identifier: GPL-2.0-only */
#ifdef __aarch64__

#include "../patch_memory.h"
#include "klog.h"
#include "linux/cpumask.h"
#include "linux/gfp.h"
#include "linux/uaccess.h"
#include "linux/stop_machine.h"
#include "asm/cacheflush.h"
#include "asm-generic/fixmap.h"

unsigned long phys_from_virt(unsigned long addr, int *err)
{
    struct mm_struct *mm = &init_mm;
    pgd_t *pgd;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *pte;

    *err = 0;

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        goto fail;
    pr_debug("pgd of 0x%lx p=0x%lx v=0x%lx", addr, (uintptr_t)pgd, (uintptr_t)pgd_val(*pgd));

    pud = pud_offset(pgd, addr);
    if (pud_none(*pud) || pud_bad(*pud))
        goto fail;
    pr_debug("pud of 0x%lx p=0x%lx v=0x%lx", addr, (uintptr_t)pud, (uintptr_t)pud_val(*pud));
#if defined(pud_leaf)
    if (pud_leaf(*pud)) {
        pr_debug("Address 0x%lx maps to a PUD-level huge page", addr);
        return __pud_to_phys(*pud) + ((addr & ~PUD_MASK));
    }
#endif

    pmd = pmd_offset(pud, addr);
    pr_debug("pmd of 0x%lx p=0x%lx v=0x%lx", addr, (uintptr_t)pmd, (uintptr_t)pmd_val(*pmd));
#if defined(pmd_leaf)
    if (pmd_leaf(*pmd)) {
        pr_debug("Address 0x%lx maps to a PMD-level huge page", addr);
        return __pmd_to_phys(*pmd) + ((addr & ~PMD_MASK));
    }
#endif

    if (pmd_none(*pmd) || pmd_bad(*pmd))
        goto fail;

    pte = pte_offset_kernel(pmd, addr);
    if (!pte || !pte_present(*pte))
        goto fail;

    return (pte_pfn(*pte) << PAGE_SHIFT) + ((addr & ~PAGE_MASK));

fail:
    *err = -ENOENT;
    return 0;
}

#if KSU_NEW_DCACHE_FLUSH
#define ksu_flush_dcache(start, sz)                                                                                    \
    ({                                                                                                                 \
        unsigned long __start = (start);                                                                               \
        unsigned long __end = __start + (sz);                                                                          \
        dcache_clean_inval_poc(__start, __end);                                                                        \
    })
#define ksu_flush_icache(start, end) caches_clean_inval_pou
#else
#define ksu_flush_dcache(start, sz) __flush_dcache_area((void *)start, sz)
#define ksu_flush_icache(start, end) flush_icache_range((unsigned long)(start), (unsigned long)(end))
#endif

struct patch_text_info {
    void *dst;
    void *src;
    size_t len;
    atomic_t cpu_count;
    int flags;
};

static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags)
{
    pr_debug("patch dst=0x%lx src=0x%lx len=%ld", (unsigned long)dst, (unsigned long)src, len);

    unsigned long p = (unsigned long)dst;
    int ret;

    int phy_err;
    unsigned long phy = phys_from_virt(p, &phy_err);
    if (phy_err) {
        ret = phy_err;
        pr_err("failed to find phy addr for patch dst addr 0x%lx", p);
        goto err;
    }
    pr_debug("phy addr for patch 0x%lx: 0x%lx", p, phy);

    void *map = set_fixmap_offset(FIX_TEXT_POKE0, phy);
    pr_debug("fixmap addr for patch 0x%lx: 0x%lx", p, (unsigned long)map);

    memcpy(map, src, len);
    ret = 0;

    clear_fixmap(FIX_TEXT_POKE0);

    if (!ret) {
        if (flags & KSU_PATCH_TEXT_FLUSH_ICACHE)
            ksu_flush_icache((uintptr_t)dst, (uintptr_t)dst + len);
        if (flags & KSU_PATCH_TEXT_FLUSH_DCACHE)
            ksu_flush_dcache(dst, len);
    }

err:
    pr_debug("patch result=%d", ret);
    return ret;
}

static int ksu_patch_text_cb(void *arg)
{
    struct patch_text_info *pp = arg;
    void *dst = pp->dst, *src = pp->src;
    size_t len = pp->len;
    int flags = pp->flags;

    int ret = 0;

    if (atomic_inc_return(&pp->cpu_count) == num_online_cpus()) {
        ret = ksu_patch_text_nosync(dst, src, len, flags);
        atomic_inc(&pp->cpu_count);
    } else {
        while (atomic_read(&pp->cpu_count) <= num_online_cpus())
            cpu_relax();
        isb();
    }

    return ret;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
    struct patch_text_info info = {
        .dst = dst,
        .src = src,
        .len = len,
        .cpu_count = ATOMIC_INIT(0),
        .flags = flags,
    };

    return stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);
}

#endif /* __aarch64__ */
"""
open(os.path.join(D,"hook/arm64/patch_memory.c"),"w").write(PM_49)
print("patch_memory.c rewritten for 4.9")
MAP = {
  "<linux/compiler_types.h>": "<linux/compiler.h>",
  "<linux/pgtable.h>": "<asm/pgtable.h>",
  "<linux/sched/signal.h>": "<linux/sched.h>",
  "<linux/sched/task.h>": "<linux/sched.h>",
  "<linux/sched/task_stack.h>": "<linux/sched.h>",
  "<linux/sched/user.h>": "<linux/sched.h>",
  "<linux/minmax.h>": "<linux/kernel.h>",
  "<linux/hex.h>": "<linux/kernel.h>",
  "<linux/input-event-codes.h>": "<linux/input.h>",
}
for root,_,fs in os.walk(D):
    for f in fs:
        if f.endswith((".c",".h")):
            fp=os.path.join(root,f)
            s=open(fp).read(); ns=s
            for a,b in MAP.items():
                ns=ns.replace("#include "+a, "#include "+b)
            if ns!=s:
                open(fp,"w").write(ns)
                print("header mapped:", os.path.relpath(fp,D))
def g2(s):
    return s.replace("""#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif""",
"""#if defined(MODULE_IMPORT_NS) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#endif""")
patch("core/init.c",g2)
PY
rm -f drivers/kernelsu/setup.sh

# wiring (idempotent)
grep -q 'CONFIG_KSU) +=' drivers/Makefile || printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || sed -i '/endmenu/i\source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. selinux transition hook (missing in source, not part of susfs) ----------
python3 - <<'PY'
p="security/selinux/hooks.c"
s=open(p).read()
if "is_ksu_transition" not in s:
    anchor="static int check_nnp_nosuid("
    ins=('#ifdef CONFIG_KSU\n'
         'extern bool is_ksu_transition(const struct task_security_struct *old_tsec,\n'
         '\t\t\t      const struct task_security_struct *new_tsec);\n'
         '#endif\n')
    s=s.replace(anchor, ins+anchor, 1)
    anchor2="\tif (new_tsec->sid == old_tsec->sid)\n\t\treturn 0; /* No change in credentials */\n"
    ins2=anchor2+"\n#ifdef CONFIG_KSU\n\tif (is_ksu_transition(old_tsec, new_tsec))\n\t\treturn 0;\n#endif\n"
    if anchor2 in s:
        s=s.replace(anchor2, ins2, 1)
    open(p,"w").write(s)
    print("selinux hooks patched")
else:
    print("selinux hook already present")
PY

# ---------- 3. Wifi fix + defconfig tweaks ----------
CFG=arch/arm64/configs/chimera_defconfig
curl -sL -o /tmp/wifi_fix.py https://raw.githubusercontent.com/IniGwYaN/Elfa-Kernel/main/scripts/chimera_wifi_fix.py
python3 /tmp/wifi_fix.py "$CFG"

# KernelSU Kconfig: KSU depends on KPROBES || SUSFS. SUSFS is not a real symbol,
# so KPROBES must be enabled or CONFIG_KSU gets dropped by kconfig sync.
grep -q "^CONFIG_KPROBES=y" "$CFG" || {
  sed -i "/^# CONFIG_KPROBES is not set/c\CONFIG_KPROBES=y" "$CFG"
  grep -q "^CONFIG_KPROBES=y" "$CFG" || echo "CONFIG_KPROBES=y" >> "$CFG"
}

echo "[+] KSU/SUSFS/KPROBES defconfig lines:"
grep -nE "CONFIG_KSU|CONFIG_KPROBES" "$CFG" | head -30
echo "[+] done"
