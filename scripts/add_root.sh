#!/usr/bin/env bash
# Legacy 4.9 Non-GKI + KernelSU @43d8ce60 (shoey63, susfs v2.2.0 ABI-matching)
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
api_fallback("sulog/event.c")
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
# 3e) rewrite infra/file_wrapper.c for 4.9 (no iopoll/remap_file_range/fadvise/mmap_supported_flags)
FW_49 = """#include <linux/gfp.h>
#include <linux/fdtable.h>
#include <linux/export.h>
#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/mount.h>

#include "objsec.h"
#include "klog.h"
#include "selinux/selinux.h"

#include "infra/file_wrapper.h"

struct ksu_file_wrapper {
    struct file *orig;
    struct file_operations ops;
};

static struct ksu_file_wrapper *ksu_create_file_wrapper(struct file *fp);

static int ksu_wrapper_open(struct inode *ino, struct file *fp)
{
    struct path *orig_path = fp->f_path.dentry->d_fsdata;
    struct file *orig_file = dentry_open(orig_path, fp->f_flags, current_cred());
    if (IS_ERR(orig_file)) {
        return PTR_ERR(orig_file);
    }
    struct ksu_file_wrapper *wrapper = ksu_create_file_wrapper(orig_file);
    if (IS_ERR(wrapper)) {
        filp_close(orig_file, current->files);
        return PTR_ERR(wrapper);
    }
    fp->private_data = wrapper;
    const struct file_operations *new_fops = fops_get(&wrapper->ops);
    replace_fops(fp, new_fops);
    return 0;
}

static const struct file_operations ksu_file_wrapper_inode_fops = { .owner = THIS_MODULE, .open = ksu_wrapper_open };

static loff_t ksu_wrapper_llseek(struct file *fp, loff_t off, int flags)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->llseek(data->orig, off, flags);
}

static ssize_t ksu_wrapper_read(struct file *fp, char __user *ptr, size_t sz, loff_t *off)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->read(data->orig, ptr, sz, off);
}

static ssize_t ksu_wrapper_write(struct file *fp, const char __user *ptr, size_t sz, loff_t *off)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->write(data->orig, ptr, sz, off);
}

static ssize_t ksu_wrapper_read_iter(struct kiocb *iocb, struct iov_iter *iovi)
{
    struct ksu_file_wrapper *data = iocb->ki_filp->private_data;
    struct file *orig = data->orig;
    iocb->ki_filp = orig;
    return orig->f_op->read_iter(iocb, iovi);
}

static ssize_t ksu_wrapper_write_iter(struct kiocb *iocb, struct iov_iter *iovi)
{
    struct ksu_file_wrapper *data = iocb->ki_filp->private_data;
    struct file *orig = data->orig;
    iocb->ki_filp = orig;
    return orig->f_op->write_iter(iocb, iovi);
}

static int ksu_wrapper_iterate(struct file *fp, struct dir_context *dc)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->iterate(data->orig, dc);
}

static int ksu_wrapper_iterate_shared(struct file *fp, struct dir_context *dc)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->iterate_shared(data->orig, dc);
}

static unsigned int ksu_wrapper_poll(struct file *fp, struct poll_table_struct *pts)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->poll(data->orig, pts);
}

static long ksu_wrapper_unlocked_ioctl(struct file *fp, unsigned int cmd, unsigned long arg)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->unlocked_ioctl(data->orig, cmd, arg);
}

static long ksu_wrapper_compat_ioctl(struct file *fp, unsigned int cmd, unsigned long arg)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->compat_ioctl(data->orig, cmd, arg);
}

static int ksu_wrapper_mmap(struct file *fp, struct vm_area_struct *vma)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->mmap(data->orig, vma);
}

static int ksu_wrapper_flush(struct file *fp, fl_owner_t id)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->flush(data->orig, id);
}

static int ksu_wrapper_fsync(struct file *fp, loff_t off1, loff_t off2, int datasync)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->fsync(data->orig, off1, off2, datasync);
}

static int ksu_wrapper_fasync(int arg, struct file *fp, int arg2)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->fasync(arg, data->orig, arg2);
}

static int ksu_wrapper_lock(struct file *fp, int arg1, struct file_lock *fl)
{
    struct ksu_file_wrapper *data = fp->private_data;
    return data->orig->f_op->lock(data->orig, arg1, fl);
}

static ssize_t ksu_wrapper_sendpage(struct file *fp, struct page *pg, int arg1, size_t sz, loff_t *off, int arg2)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->sendpage) {
        return orig->f_op->sendpage(orig, pg, arg1, sz, off, arg2);
    }
    return -EINVAL;
}

static unsigned long ksu_wrapper_get_unmapped_area(struct file *fp, unsigned long arg1, unsigned long arg2,
                                                   unsigned long arg3, unsigned long arg4)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->get_unmapped_area) {
        return orig->f_op->get_unmapped_area(orig, arg1, arg2, arg3, arg4);
    }
    return -EINVAL;
}

static int ksu_wrapper_flock(struct file *fp, int arg1, struct file_lock *fl)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->flock) {
        return orig->f_op->flock(orig, arg1, fl);
    }
    return -EINVAL;
}

static ssize_t ksu_wrapper_splice_write(struct pipe_inode_info *pii, struct file *fp, loff_t *off, size_t sz,
                                        unsigned int arg1)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->splice_write) {
        return orig->f_op->splice_write(pii, orig, off, sz, arg1);
    }
    return -EINVAL;
}

static ssize_t ksu_wrapper_splice_read(struct file *fp, loff_t *off, struct pipe_inode_info *pii, size_t sz,
                                       unsigned int arg1)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->splice_read) {
        return orig->f_op->splice_read(orig, off, pii, sz, arg1);
    }
    return -EINVAL;
}

static int ksu_wrapper_setlease(struct file *fp, long arg1, struct file_lock **fl, void **p)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->setlease) {
        return orig->f_op->setlease(orig, arg1, fl, p);
    }
    return -EINVAL;
}

static long ksu_wrapper_fallocate(struct file *fp, int mode, loff_t offset, loff_t len)
{
    struct ksu_file_wrapper *data = fp->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->fallocate) {
        return orig->f_op->fallocate(orig, mode, offset, len);
    }
    return -EINVAL;
}

static void ksu_wrapper_show_fdinfo(struct seq_file *m, struct file *f)
{
    struct ksu_file_wrapper *data = f->private_data;
    struct file *orig = data->orig;
    if (orig->f_op->show_fdinfo) {
        orig->f_op->show_fdinfo(m, orig);
    }
}

static ssize_t ksu_wrapper_copy_file_range(struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out,
                                           size_t len, unsigned int flags)
{
    struct ksu_file_wrapper *data = file_out->private_data;
    struct file *orig = data->orig;
    return orig->f_op->copy_file_range(file_in, pos_in, orig, pos_out, len, flags);
}

static int ksu_wrapper_release(struct inode *inode, struct file *filp)
{
    fops_put(filp->f_op);
    filp->f_op = NULL;
    struct ksu_file_wrapper *data = filp->private_data;
    fput((struct file *)data->orig);
    kfree(data);
    return 0;
}

static struct ksu_file_wrapper *ksu_create_file_wrapper(struct file *fp)
{
    struct ksu_file_wrapper *p = kcalloc(1, sizeof(struct ksu_file_wrapper), GFP_KERNEL);
    if (!p) {
        return ERR_PTR(-ENOMEM);
    }

    get_file(fp);
    p->orig = fp;
    p->ops.owner = THIS_MODULE;
    p->ops.llseek = fp->f_op->llseek ? ksu_wrapper_llseek : NULL;
    p->ops.read = fp->f_op->read ? ksu_wrapper_read : NULL;
    p->ops.write = fp->f_op->write ? ksu_wrapper_write : NULL;
    p->ops.read_iter = fp->f_op->read_iter ? ksu_wrapper_read_iter : NULL;
    p->ops.write_iter = fp->f_op->write_iter ? ksu_wrapper_write_iter : NULL;
    p->ops.iterate = fp->f_op->iterate ? ksu_wrapper_iterate : NULL;
    p->ops.iterate_shared = fp->f_op->iterate_shared ? ksu_wrapper_iterate_shared : NULL;
    p->ops.poll = fp->f_op->poll ? ksu_wrapper_poll : NULL;
    p->ops.unlocked_ioctl = fp->f_op->unlocked_ioctl ? ksu_wrapper_unlocked_ioctl : NULL;
    p->ops.compat_ioctl = fp->f_op->compat_ioctl ? ksu_wrapper_compat_ioctl : NULL;
    p->ops.mmap = fp->f_op->mmap ? ksu_wrapper_mmap : NULL;
    p->ops.flush = fp->f_op->flush ? ksu_wrapper_flush : NULL;
    p->ops.release = ksu_wrapper_release;
    p->ops.fsync = fp->f_op->fsync ? ksu_wrapper_fsync : NULL;
    p->ops.fasync = fp->f_op->fasync ? ksu_wrapper_fasync : NULL;
    p->ops.lock = fp->f_op->lock ? ksu_wrapper_lock : NULL;
    p->ops.sendpage = fp->f_op->sendpage ? ksu_wrapper_sendpage : NULL;
    p->ops.get_unmapped_area = fp->f_op->get_unmapped_area ? ksu_wrapper_get_unmapped_area : NULL;
    p->ops.check_flags = fp->f_op->check_flags;
    p->ops.flock = fp->f_op->flock ? ksu_wrapper_flock : NULL;
    p->ops.splice_write = fp->f_op->splice_write ? ksu_wrapper_splice_write : NULL;
    p->ops.splice_read = fp->f_op->splice_read ? ksu_wrapper_splice_read : NULL;
    p->ops.setlease = fp->f_op->setlease ? ksu_wrapper_setlease : NULL;
    p->ops.fallocate = fp->f_op->fallocate ? ksu_wrapper_fallocate : NULL;
    p->ops.show_fdinfo = fp->f_op->show_fdinfo ? ksu_wrapper_show_fdinfo : NULL;
    p->ops.copy_file_range = fp->f_op->copy_file_range ? ksu_wrapper_copy_file_range : NULL;

    return p;
}

static char *ksu_wrapper_d_dname(struct dentry *dentry, char *buffer, int buflen)
{
    struct path *orig_path = dentry->d_fsdata;
    return d_path(orig_path, buffer, buflen);
}

static void ksu_wrapper_d_release(struct dentry *dentry)
{
    struct path *orig_path = dentry->d_fsdata;
    path_put(orig_path);
    kfree(orig_path);
}

static const struct dentry_operations ksu_file_wrapper_d_ops = { .d_dname = ksu_wrapper_d_dname,
                                                                 .d_release = ksu_wrapper_d_release };

static struct vfsmount *anon_inode_mnt __read_mostly;

static struct file *ksu_anon_inode_create_getfile_compat(const char *name, const struct file_operations *fops,
                                                         void *priv, int flags, const struct inode *context_inode)
{
    return anon_inode_getfile(name, fops, priv, flags);
}

int ksu_install_file_wrapper(int fd)
{
    int out_fd, ret;
    struct file *orig_file = fget(fd);
    if (!orig_file) {
        return -EBADF;
    }

    out_fd = get_unused_fd_flags(O_CLOEXEC);
    if (out_fd < 0) {
        ret = out_fd;
        goto done;
    }

    struct ksu_file_wrapper *file_wrapper_data = ksu_create_file_wrapper(orig_file);
    if (IS_ERR(file_wrapper_data)) {
        ret = PTR_ERR(file_wrapper_data);
        goto out_put_fd;
    }

    struct file *wrapper_file = ksu_anon_inode_create_getfile_compat("[ksu_fdwrapper]", &file_wrapper_data->ops,
                                                                     file_wrapper_data, orig_file->f_flags, NULL);
    if (IS_ERR(wrapper_file)) {
        pr_err("ksu_fdwrapper: getfile failed: %ld", PTR_ERR(wrapper_file));
        ret = PTR_ERR(wrapper_file);
        goto out_release_wrapper;
    }

    struct inode *wrapper_inode = file_inode(wrapper_file);
    wrapper_inode->i_mode = file_inode(orig_file)->i_mode;
    wrapper_inode->i_fop = &ksu_file_wrapper_inode_fops;

    struct path *orig_path = kmalloc(sizeof(struct path), GFP_KERNEL);
    if (!orig_path) {
        ret = -ENOMEM;
        goto out_put_wrapper_file;
    }
    *orig_path = orig_file->f_path;
    path_get(orig_path);
    wrapper_file->f_path.dentry->d_fsdata = orig_path;
    wrapper_file->f_path.dentry->d_op = &ksu_file_wrapper_d_ops;

    fd_install(out_fd, wrapper_file);
    ret = out_fd;
    goto done;

out_put_wrapper_file:
    fput(wrapper_file);
    goto out_put_fd;
out_release_wrapper:
    kfree(file_wrapper_data);
out_put_fd:
    put_unused_fd(out_fd);
done:
    fput(orig_file);

    return ret;
}

void __init ksu_file_wrapper_init(void)
{
    static const struct file_operations tmp = { .owner = THIS_MODULE };
    struct file *dummy = anon_inode_getfile("dummy", &tmp, NULL, 0);
    if (IS_ERR(dummy)) {
        pr_err("file_wrapper: initialize anon_inode_mnt failed: %ld", PTR_ERR(dummy));
        return;
    }
    anon_inode_mnt = dummy->f_path.mnt;
    if (unlikely(!anon_inode_mnt)) {
        pr_err("file_wrapper: initialize anon_inode_mnt failed, got NULL");
    }
    fput(dummy);
}
"""
open(os.path.join(D,"infra/file_wrapper.c"),"w").write(FW_49)
print("file_wrapper.c rewritten for 4.9")
# 3f) event_queue: __poll_t -> unsigned int, EPOLL* -> POLL*
for _f in ["infra/event_queue.h", "infra/event_queue.c", "sulog/fd.c"]:
    _p = os.path.join(D, _f)
    _c = open(_p).read()
    _c = _c.replace("__poll_t", "unsigned int")
    _c = _c.replace("EPOLLHUP", "POLLHUP")
    _c = _c.replace("EPOLLRDNORM", "POLLRDNORM")
    _c = _c.replace("EPOLLIN", "POLLIN")
    open(_p, "w").write(_c)
print("event_queue poll-fixed for 4.9")
# 3g) seccomp_cache.c: define SECCOMP_ARCH_NATIVE_NR fallback for 4.9
_p = os.path.join(D, "infra/seccomp_cache.c")
_c = open(_p).read()
if "SECCOMP_ARCH_NATIVE_NR" in _c and "#ifndef SECCOMP_ARCH_NATIVE_NR" not in _c:
    _c = _c.replace('#include "klog.h"',
        '#include "klog.h"\n#ifndef SECCOMP_ARCH_NATIVE_NR\n#define SECCOMP_ARCH_NATIVE_NR __NR_syscalls\n#endif', 1)
    open(_p, "w").write(_c)
print("seccomp_cache.c native-nr fallback added")
# 3h) su_mount_ns.c: use <linux/mount.h> + local MS_* fallback
_p = os.path.join(D, "infra/su_mount_ns.c")
_c = open(_p).read()
if "#include <uapi/linux/mount.h>" in _c:
    _c = _c.replace("#include <uapi/linux/mount.h>", "#include <linux/mount.h>", 1)
    _fallback = "\n#ifndef MS_PRIVATE\n#define MS_PRIVATE (1UL << 18)\n#endif\n#ifndef MS_REC\n#define MS_REC (1UL << 14)\n#endif\n"
    _c = _c.replace("#include <linux/mount.h>", "#include <linux/mount.h>" + _fallback, 1)
    open(_p, "w").write(_c)
print("su_mount_ns.c mount include fixed")
# 3i) su_mount_ns.c: ksys_close/ksys_unshare -> sys_close/sys_unshare (4.9)
_p = os.path.join(D, "infra/su_mount_ns.c")
_c = open(_p).read()
_c = _c.replace("ksys_close(", "sys_close(")
_c = _c.replace("ksys_unshare(", "sys_unshare(")
open(_p, "w").write(_c)
print("su_mount_ns.c ksys->sys fixed")
# 3j) util.h: ksu_close_fd -> sys_close for 4.9 (ksys_close no prototype)
_p = os.path.join(D, "include/util.h")
_c = open(_p).read()
_c = _c.replace("#define ksu_close_fd ksys_close", "#define ksu_close_fd sys_close")
open(_p, "w").write(_c)
print("util.h ksu_close_fd->sys_close fixed")
# 3k) rewrite manager/pkg_observer.c for 4.9 fsnotify (handle_event API)
OB_49 = """// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/fsnotify_backend.h>
#include <linux/slab.h>
#include <linux/rculist.h>
#include <linux/version.h>
#include "klog.h"
#include "manager/throne_tracker.h"

#define MASK_SYSTEM (FS_CREATE | FS_MOVE | FS_EVENT_ON_CHILD)

struct watch_dir {
    const char *path;
    u32 mask;
    struct path kpath;
    struct inode *inode;
    struct fsnotify_mark *mark;
};

static struct fsnotify_group *g;

static int ksu_handle_event(struct fsnotify_group *group, struct inode *inode,
                            struct fsnotify_mark *inode_mark,
                            struct fsnotify_mark *vfsmount_mark,
                            u32 mask, void *data, int data_type,
                            const unsigned char *file_name, u32 cookie)
{
    if (!file_name)
        return 0;
    if (mask & FS_ISDIR)
        return 0;
    if (file_name[0] == 'p' && !strcmp(file_name, "packages.list")) {
        pr_info("packages.list detected: %d", mask);
        track_throne(false);
    }
    return 0;
}

static const struct fsnotify_ops ksu_ops = {
    .handle_event = ksu_handle_event,
};

static void ksu_free_mark(struct fsnotify_mark *mark)
{
    kfree(mark);
}

static int add_mark_on_inode(struct inode *inode, u32 mask, struct fsnotify_mark **out)
{
    struct fsnotify_mark *m;

    m = kzalloc(sizeof(*m), GFP_KERNEL);
    if (!m)
        return -ENOMEM;

    fsnotify_init_mark(m, ksu_free_mark);
    m->mask = mask;

    if (fsnotify_add_mark(m, g, inode, NULL, 0)) {
        fsnotify_put_mark(m);
        return -EINVAL;
    }
    *out = m;
    return 0;
}

static int watch_one_dir(struct watch_dir *wd)
{
    int ret = kern_path(wd->path, LOOKUP_FOLLOW, &wd->kpath);
    if (ret) {
        pr_info("path not ready: %s (%d)", wd->path, ret);
        return ret;
    }
    wd->inode = d_inode(wd->kpath.dentry);
    ihold(wd->inode);

    ret = add_mark_on_inode(wd->inode, wd->mask, &wd->mark);
    if (ret) {
        pr_err("Add mark failed for %s (%d)", wd->path, ret);
        path_put(&wd->kpath);
        iput(wd->inode);
        wd->inode = NULL;
        return ret;
    }
    pr_info("watching %s", wd->path);
    return 0;
}

static void unwatch_one_dir(struct watch_dir *wd)
{
    if (wd->mark) {
        fsnotify_destroy_mark(wd->mark, g);
        fsnotify_put_mark(wd->mark);
        wd->mark = NULL;
    }
    if (wd->inode) {
        iput(wd->inode);
        wd->inode = NULL;
    }
    if (wd->kpath.dentry) {
        path_put(&wd->kpath);
        memset(&wd->kpath, 0, sizeof(wd->kpath));
    }
}

static struct watch_dir g_watch = { .path = "/data/system", .mask = MASK_SYSTEM };

int ksu_observer_init(void)
{
    int ret = 0;

    g = fsnotify_alloc_group(&ksu_ops);
    if (IS_ERR(g))
        return PTR_ERR(g);

    ret = watch_one_dir(&g_watch);
    pr_info("observer init done");
    return 0;
}

void __exit ksu_observer_exit(void)
{
    unwatch_one_dir(&g_watch);
    fsnotify_put_group(g);
    pr_info("observer exit done");
}
"""
open(os.path.join(D,"manager/pkg_observer.c"),"w").write(OB_49)
print("pkg_observer.c rewritten for 4.9")
# 3l) allowlist.c: kernel_write const char*, task_work_add bool, fallthrough
_p = os.path.join(D, "policy/allowlist.c")
_c = open(_p).read()
_c = _c.replace("kernel_write(fp, &magic, sizeof(magic), &off)", "kernel_write(fp, (const char *)&magic, sizeof(magic), &off)")
_c = _c.replace("kernel_write(fp, &version, sizeof(version), &off)", "kernel_write(fp, (const char *)&version, sizeof(version), &off)")
_c = _c.replace("kernel_write(fp, &p->profile, sizeof(p->profile), &off)", "kernel_write(fp, (const char *)&p->profile, sizeof(p->profile), &off)")
_c = _c.replace("task_work_add(tsk, cb, TWA_RESUME)", "task_work_add(tsk, cb, true)")
_c = _c.replace("        fallthrough;", "        /* fall through */")
open(_p, "w").write(_c)
print("allowlist.c 4.9 fixes applied")
# 3m) app_profile.c: drop seccomp.filter_count (not in 4.9)
_p = os.path.join(D, "policy/app_profile.c")
_c = open(_p).read()
_c = _c.replace("    atomic_set(&current->seccomp.filter_count, 0);\n", "")
open(_p, "w").write(_c)
print("app_profile.c filter_count dropped")
# 3n) selinux.c: backport to 4.9
_p = os.path.join(D, "selinux/selinux.c")
_c = open(_p).read()
_inc = '#include "ksu.h"\n'
_compat = '''#include "ksu.h"
#include <linux/security.h>

#ifndef CONFIG_KSU_4_9_SELINUX_COMPAT
#define CONFIG_KSU_4_9_SELINUX_COMPAT
#ifdef selinux_cred
#undef selinux_cred
#endif
#define selinux_cred(cred) ((struct task_security_struct *)(cred)->security)

static inline u32 ksu_current_sid(void)
{
    const struct task_security_struct *tsec =
        (const struct task_security_struct *)current_cred()->security;
    return tsec ? tsec->sid : 0;
}

#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
extern int selinux_enforcing;
#endif
#ifdef CONFIG_SECURITY_SELINUX_DISABLE
extern int selinux_enabled;
#endif
#endif /* CONFIG_KSU_4_9_SELINUX_COMPAT */
'''
assert _inc in _c
_c = _c.replace(_inc, _compat, 1)
_c = _c.replace("current_sid()", "ksu_current_sid()")
_c = _c.replace("selinux_state.enforcing = enforce;", "selinux_enforcing = enforce;")
_c = _c.replace("return selinux_state.enforcing;", "return selinux_enforcing;")
_c = _c.replace("if (selinux_state.disabled) {", "if (!selinux_enabled) {")
open(_p, "w").write(_c)
print("selinux.c 4.9 backport applied")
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
# ---------- 3o) sepolicy.c / rules.c: rewrite for 4.9 (flex_array + global policydb) ----------
python3 - <<'PY'
import os
D="drivers/kernelsu"
SEPOLICY_49 = r'''#include "ss/avtab.h"
#include "ss/constraint.h"
#include "ss/ebitmap.h"
#include "ss/hashtab.h"
#include "ss/policydb.h"
#include "ss/services.h"
#include <linux/flex_array.h>
#include <linux/gfp.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "sepolicy.h"
#include "klog.h" // IWYU pragma: keep
#include "ss/symtab.h"

#define KSU_SUPPORT_ADD_TYPE

//////////////////////////////////////////////////////
// Declaration
//////////////////////////////////////////////////////

static struct avtab_node *get_avtab_node(struct policydb *db, struct avtab_key *key,
                                         struct avtab_extended_perms *xperms);

static bool is_redundant_avtab_node(struct avtab_node *node);

static bool remove_avtab_node(struct policydb *db, struct avtab_node *node);

static bool add_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *p, int effect,
                     bool invert);

static bool add_rule_raw(struct policydb *db, struct type_datum *src, struct type_datum *tgt, struct class_datum *cls,
                         struct perm_datum *perm, int effect, bool invert);

static void add_xperm_rule_raw(struct policydb *db, struct type_datum *src, struct type_datum *tgt,
                               struct class_datum *cls, uint16_t low, uint16_t high, int effect, bool invert);
static bool add_xperm_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *range,
                           int effect, bool invert);

static bool add_type_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *d, int effect);

static bool add_filename_trans(struct policydb *db, const char *s, const char *t, const char *c, const char *d,
                               const char *o);

static bool add_genfscon(struct policydb *db, const char *fs_name, const char *path, const char *context);

static bool add_type(struct policydb *db, const char *type_name, bool attr);

static bool set_type_state(struct policydb *db, const char *type_name, bool permissive);

static void add_typeattribute_raw(struct policydb *db, struct type_datum *type, struct type_datum *attr);

static bool add_typeattribute(struct policydb *db, const char *type, const char *attr);

//////////////////////////////////////////////////////
// Implementation
//////////////////////////////////////////////////////

// Invert is adding rules for auditdeny; in other cases, invert is removing
// rules
#define strip_av(effect, invert) ((effect == AVTAB_AUDITDENY) == !invert)

#define ksu_hash_for_each(node_ptr, n_slot, cur)                                                                       \
    int i;                                                                                                             \
    for (i = 0; i < n_slot; ++i)                                                                                       \
        for (cur = node_ptr[i]; cur; cur = cur->next)

#define ksu_hashtab_for_each(htab, cur) ksu_hash_for_each(htab->htable, htab->size, cur)

#define symtab_search(s, name) hashtab_search((s)->table, name)
#define symtab_insert(s, name, datum) hashtab_insert((s)->table, name, datum)

#define avtab_for_each(avtab, cur) ksu_hash_for_each(avtab.htable, avtab.nslot, cur);

static struct avtab_node *get_avtab_node(struct policydb *db, struct avtab_key *key,
                                         struct avtab_extended_perms *xperms)
{
    struct avtab_node *node;

    /* AVTAB_XPERMS entries are not necessarily unique */
    if (key->specified & AVTAB_XPERMS) {
        bool match = false;
        node = avtab_search_node(&db->te_avtab, key);
        while (node) {
            if ((node->datum.u.xperms->specified == xperms->specified) &&
                (node->datum.u.xperms->driver == xperms->driver)) {
                match = true;
                break;
            }
            node = avtab_search_node_next(node, key->specified);
        }
        if (!match)
            node = NULL;
    } else {
        node = avtab_search_node(&db->te_avtab, key);
    }

    if (!node) {
        struct avtab_datum avdatum = {};
        /*
     * AUDITDENY, aka DONTAUDIT, are &= assigned, versus |= for
     * others. Initialize the data accordingly.
     */
        if (key->specified & AVTAB_XPERMS) {
            avdatum.u.xperms = xperms;
        } else {
            avdatum.u.data = key->specified == AVTAB_AUDITDENY ? ~0U : 0U;
        }
        /* this is used to get the node - insertion is actually unique */
        node = avtab_insert_nonunique(&db->te_avtab, key, &avdatum);
        if (!node)
            return NULL;

        int grow_size = sizeof(struct avtab_key);
        grow_size += sizeof(struct avtab_datum);
        if (key->specified & AVTAB_XPERMS) {
            grow_size += sizeof(u8);
            grow_size += sizeof(u8);
            grow_size += sizeof(u32) * ARRAY_SIZE(avdatum.u.xperms->perms.p);
        }
        db->len += grow_size;
    }

    return node;
}

static bool is_redundant_avtab_node(struct avtab_node *node)
{
    if (node->key.specified & AVTAB_XPERMS)
        return node->datum.u.xperms == NULL;
    if (!(node->key.specified & AVTAB_AV))
        return false;
    if (node->key.specified & AVTAB_AUDITDENY)
        return node->datum.u.data == ~0U;
    return node->datum.u.data == 0U;
}

static bool remove_avtab_node(struct policydb *db, struct avtab_node *node)
{
    int i;
    int ret;
    int shrink_size = sizeof(struct avtab_key) + sizeof(struct avtab_datum);
    struct avtab removed = {};
    struct avtab_node *n;
    struct avtab_node *prev;

    ret = avtab_alloc(&removed, 1);
    if (ret < 0)
        return false;

    for (i = 0; i < db->te_avtab.nslot; i++) {
        prev = NULL;
        for (n = (struct avtab_node *)flex_array_get_ptr(db->te_avtab.htable, i); n; prev = n, n = n->next) {
            if (n != node)
                continue;

            if (prev)
                prev->next = n->next;
            else
                flex_array_put_ptr(db->te_avtab.htable, i, n->next, GFP_KERNEL);

            if (db->te_avtab.nel > 0)
                db->te_avtab.nel--;

            if ((n->key.specified & AVTAB_XPERMS) && n->datum.u.xperms) {
                shrink_size += sizeof(u8) + sizeof(u8) + sizeof(u32) * ARRAY_SIZE(n->datum.u.xperms->perms.p);
            }
            n->next = NULL;
            flex_array_put_ptr(removed.htable, 0, n, GFP_KERNEL);
            removed.nel = 1;
            avtab_destroy(&removed);
            if (db->len >= shrink_size)
                db->len -= shrink_size;
            return true;
        }
    }

    avtab_destroy(&removed);
    return false;
}

static bool add_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *p, int effect,
                     bool invert)
{
    struct type_datum *src = NULL, *tgt = NULL;
    struct class_datum *cls = NULL;
    struct perm_datum *perm = NULL;

    if (s) {
        src = symtab_search(&db->p_types, s);
        if (src == NULL) {
            pr_info("source type %s does not exist\n", s);
            return false;
        }
    }

    if (t) {
        tgt = symtab_search(&db->p_types, t);
        if (tgt == NULL) {
            pr_info("target type %s does not exist\n", t);
            return false;
        }
    }

    if (c) {
        cls = symtab_search(&db->p_classes, c);
        if (cls == NULL) {
            pr_info("class %s does not exist\n", c);
            return false;
        }
    }

    if (p) {
        if (c == NULL) {
            pr_info("No class is specified, cannot add perm [%s] \n", p);
            return false;
        }

        perm = symtab_search(&cls->permissions, p);
        if (perm == NULL && cls->comdatum != NULL) {
            perm = symtab_search(&cls->comdatum->permissions, p);
        }
        if (perm == NULL) {
            pr_info("perm %s does not exist in class %s\n", p, c);
            return false;
        }
    }
    return add_rule_raw(db, src, tgt, cls, perm, effect, invert);
}

static bool add_rule_raw(struct policydb *db, struct type_datum *src, struct type_datum *tgt, struct class_datum *cls,
                         struct perm_datum *perm, int effect, bool invert)
{
    bool success = true;

    if (src == NULL) {
        struct hashtab_node *node;
        if (strip_av(effect, invert)) {
            ksu_hashtab_for_each(db->p_types.table, node)
            {
                success &= add_rule_raw(db, (struct type_datum *)node->datum, tgt, cls, perm, effect, invert);
            };
        } else {
            ksu_hashtab_for_each(db->p_types.table, node)
            {
                struct type_datum *type = (struct type_datum *)(node->datum);
                if (type->attribute) {
                    success &= add_rule_raw(db, type, tgt, cls, perm, effect, invert);
                }
            };
        }
    } else if (tgt == NULL) {
        struct hashtab_node *node;
        if (strip_av(effect, invert)) {
            ksu_hashtab_for_each(db->p_types.table, node)
            {
                success &= add_rule_raw(db, src, (struct type_datum *)node->datum, cls, perm, effect, invert);
            };
        } else {
            ksu_hashtab_for_each(db->p_types.table, node)
            {
                struct type_datum *type = (struct type_datum *)(node->datum);
                if (type->attribute) {
                    success &= add_rule_raw(db, src, type, cls, perm, effect, invert);
                }
            };
        }
    } else if (cls == NULL) {
        struct hashtab_node *node;
        ksu_hashtab_for_each(db->p_classes.table, node)
        {
            success &= add_rule_raw(db, src, tgt, (struct class_datum *)node->datum, perm, effect, invert);
        }
    } else {
        struct avtab_key key;
        struct avtab_node *node;

        key.source_type = src->value;
        key.target_type = tgt->value;
        key.target_class = cls->value;
        key.specified = effect;

        if (invert && effect != AVTAB_AUDITDENY) {
            node = avtab_search_node(&db->te_avtab, &key);
            if (!node)
                return true;
        } else {
            node = get_avtab_node(db, &key, NULL);
            if (!node)
                return false;
        }

        if (invert) {
            if (perm)
                node->datum.u.data &= ~(1U << (perm->value - 1));
            else
                node->datum.u.data = 0U;
        } else {
            if (perm)
                node->datum.u.data |= 1U << (perm->value - 1);
            else
                node->datum.u.data = ~0U;
        }
        if (is_redundant_avtab_node(node))
            return remove_avtab_node(db, node);
    }

    return success;
}

#define ioctl_driver(x) (x >> 8 & 0xFF)
#define ioctl_func(x) (x & 0xFF)

#define xperm_test(x, p) (1 & (p[x >> 5] >> (x & 0x1f)))
#define xperm_set(x, p) (p[x >> 5] |= (1 << (x & 0x1f)))
#define xperm_clear(x, p) (p[x >> 5] &= ~(1 << (x & 0x1f)))

static void add_xperm_rule_raw(struct policydb *db, struct type_datum *src, struct type_datum *tgt,
                               struct class_datum *cls, uint16_t low, uint16_t high, int effect, bool invert)
{
    if (src == NULL) {
        struct hashtab_node *node;
        ksu_hashtab_for_each(db->p_types.table, node)
        {
            struct type_datum *type = (struct type_datum *)(node->datum);
            if (type->attribute) {
                add_xperm_rule_raw(db, type, tgt, cls, low, high, effect, invert);
            }
        };
    } else if (tgt == NULL) {
        struct hashtab_node *node;
        ksu_hashtab_for_each(db->p_types.table, node)
        {
            struct type_datum *type = (struct type_datum *)(node->datum);
            if (type->attribute) {
                add_xperm_rule_raw(db, src, type, cls, low, high, effect, invert);
            }
        };
    } else if (cls == NULL) {
        struct hashtab_node *node;
        ksu_hashtab_for_each(db->p_classes.table, node)
        {
            add_xperm_rule_raw(db, src, tgt, (struct class_datum *)(node->datum), low, high, effect, invert);
        };
    } else {
        struct avtab_key key;
        key.source_type = src->value;
        key.target_type = tgt->value;
        key.target_class = cls->value;
        key.specified = effect;

        struct avtab_datum *datum;
        struct avtab_node *node;
        struct avtab_extended_perms xperms;

        memset(&xperms, 0, sizeof(xperms));
        if (ioctl_driver(low) != ioctl_driver(high)) {
            xperms.specified = AVTAB_XPERMS_IOCTLDRIVER;
            xperms.driver = 0;
        } else {
            xperms.specified = AVTAB_XPERMS_IOCTLFUNCTION;
            xperms.driver = ioctl_driver(low);
        }
        int i;
        if (xperms.specified == AVTAB_XPERMS_IOCTLDRIVER) {
            for (i = ioctl_driver(low); i <= ioctl_driver(high); ++i) {
                if (invert)
                    xperm_clear(i, xperms.perms.p);
                else
                    xperm_set(i, xperms.perms.p);
            }
        } else {
            for (i = ioctl_func(low); i <= ioctl_func(high); ++i) {
                if (invert)
                    xperm_clear(i, xperms.perms.p);
                else
                    xperm_set(i, xperms.perms.p);
            }
        }

        node = get_avtab_node(db, &key, &xperms);
        if (!node) {
            pr_warn("add_xperm_rule_raw cannot found node!\n");
            return;
        }
        datum = &node->datum;

        if (datum->u.xperms == NULL) {
            datum->u.xperms = (struct avtab_extended_perms *)(kzalloc(sizeof(xperms), GFP_KERNEL));
            if (!datum->u.xperms) {
                pr_err("alloc xperms failed\n");
                return;
            }
            memcpy(datum->u.xperms, &xperms, sizeof(xperms));
        }
    }
}

static bool add_xperm_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *range,
                           int effect, bool invert)
{
    struct type_datum *src = NULL, *tgt = NULL;
    struct class_datum *cls = NULL;

    if (s) {
        src = symtab_search(&db->p_types, s);
        if (src == NULL) {
            pr_info("source type %s does not exist\n", s);
            return false;
        }
    }

    if (t) {
        tgt = symtab_search(&db->p_types, t);
        if (tgt == NULL) {
            pr_info("target type %s does not exist\n", t);
            return false;
        }
    }

    if (c) {
        cls = symtab_search(&db->p_classes, c);
        if (cls == NULL) {
            pr_info("class %s does not exist\n", c);
            return false;
        }
    }

    u16 low, high;

    if (range) {
        if (strchr(range, '-')) {
            sscanf(range, "%hx-%hx", &low, &high);
        } else {
            sscanf(range, "%hx", &low);
            high = low;
        }
    } else {
        low = 0;
        high = 0xFFFF;
    }

    add_xperm_rule_raw(db, src, tgt, cls, low, high, effect, invert);
    return true;
}

static bool add_type_rule(struct policydb *db, const char *s, const char *t, const char *c, const char *d, int effect)
{
    struct type_datum *src, *tgt, *def;
    struct class_datum *cls;

    src = symtab_search(&db->p_types, s);
    if (src == NULL) {
        pr_info("source type %s does not exist\n", s);
        return false;
    }
    tgt = symtab_search(&db->p_types, t);
    if (tgt == NULL) {
        pr_info("target type %s does not exist\n", t);
        return false;
    }
    cls = symtab_search(&db->p_classes, c);
    if (cls == NULL) {
        pr_info("class %s does not exist\n", c);
        return false;
    }
    def = symtab_search(&db->p_types, d);
    if (def == NULL) {
        pr_info("default type %s does not exist\n", d);
        return false;
    }

    struct avtab_key key;
    key.source_type = src->value;
    key.target_type = tgt->value;
    key.target_class = cls->value;
    key.specified = effect;

    struct avtab_node *node = get_avtab_node(db, &key, NULL);
    if (!node)
        return false;
    node->datum.u.data = def->value;

    return true;
}

// 4.9: each filename_trans entry is keyed by (stype, ttype, tclass, name) and
// carries a single otype. No stypes ebitmap, no compat_filename_trans_count.
static bool add_filename_trans(struct policydb *db, const char *s, const char *t, const char *c, const char *d,
                               const char *o)
{
    struct type_datum *src, *tgt, *def;
    struct class_datum *cls;
    int rc;

    src = symtab_search(&db->p_types, s);
    if (src == NULL) {
        pr_warn("source type %s does not exist\n", s);
        return false;
    }
    tgt = symtab_search(&db->p_types, t);
    if (tgt == NULL) {
        pr_warn("target type %s does not exist\n", t);
        return false;
    }
    cls = symtab_search(&db->p_classes, c);
    if (cls == NULL) {
        pr_warn("class %s does not exist\n", c);
        return false;
    }
    def = symtab_search(&db->p_types, d);
    if (def == NULL) {
        pr_warn("default type %s does not exist\n", d);
        return false;
    }

    struct filename_trans key;
    key.stype = src->value;
    key.ttype = tgt->value;
    key.tclass = cls->value;
    key.name = (char *)o;

    struct filename_trans_datum *trans = hashtab_search(db->filename_trans, &key);
    if (trans) {
        // Duplicate, overwrite existing data and return
        trans->otype = def->value;
        return true;
    }

    struct filename_trans *new_key = kzalloc(sizeof(*new_key), GFP_KERNEL);
    if (!new_key) {
        pr_err("add_filename_trans: alloc filename_trans_key failed\n");
        return false;
    }
    struct filename_trans_datum *new_trans = kzalloc(sizeof(*new_trans), GFP_KERNEL);
    if (!new_trans) {
        pr_err("add_filename_trans: alloc filename_trans_datum failed\n");
        kfree(new_key);
        return false;
    }
    *new_key = key;
    new_key->name = kstrdup(key.name, GFP_KERNEL);
    if (!new_key->name) {
        pr_err("add_filename_trans: kstrdup name failed\n");
        kfree(new_key);
        kfree(new_trans);
        return false;
    }
    new_trans->otype = def->value;
    rc = hashtab_insert(db->filename_trans, new_key, new_trans);
    if (rc) {
        pr_err("add_filename_trans: hashtab_insert failed: %d\n", rc);
        kfree(new_key->name);
        kfree(new_key);
        kfree(new_trans);
        return false;
    }
    return true;
}

static bool add_genfscon(struct policydb *db, const char *fs_name, const char *path, const char *context)
{
    return false;
}

// 4.9: sym_val_to_name / type_val_to_struct_array / type_attr_map_array are
// struct flex_array*. Grow them by copying into a freshly allocated, larger
// flex array (flex_array cannot be resized in place).
static struct flex_array *ksu_flex_grow(struct flex_array *old, int elem_size, unsigned int old_nr,
                                        unsigned int new_nr, gfp_t flags)
{
    struct flex_array *fa = flex_array_alloc(elem_size, new_nr, flags);
    void *zero;
    int i;

    if (!fa)
        return NULL;

    if (flex_array_prealloc(fa, 0, new_nr, flags))
        goto out_free;

    zero = kzalloc(elem_size, flags);
    if (!zero)
        goto out_free;

    for (i = 0; i < old_nr; i++) {
        void *src = flex_array_get(old, i);
        if (flex_array_put(fa, i, src ? src : zero, flags))
            goto out_free_zero;
    }
    kfree(zero);
    return fa;

out_free_zero:
    kfree(zero);
out_free:
    flex_array_free(fa);
    return NULL;
}

static bool add_type(struct policydb *db, const char *type_name, bool attr)
{
    struct type_datum *type = symtab_search(&db->p_types, type_name);
    if (type) {
        pr_warn("Type %s already exists\n", type_name);
        return true;
    }

    u32 value = ++db->p_types.nprim;
    type = (struct type_datum *)kzalloc(sizeof(struct type_datum), GFP_KERNEL);
    if (!type) {
        pr_err("add_type: alloc type_datum failed.\n");
        return false;
    }

    type->primary = 1;
    type->value = value;
    type->attribute = attr;

    char *key = kstrdup(type_name, GFP_KERNEL);
    if (!key) {
        pr_err("add_type: alloc key failed.\n");
        return false;
    }

    if (symtab_insert(&db->p_types, key, type)) {
        pr_err("add_type: insert symtab failed.\n");
        return false;
    }

    struct flex_array *new_type_attr_map_array = ksu_flex_grow(
        db->type_attr_map_array, sizeof(struct ebitmap), value - 1, value, GFP_KERNEL);
    struct flex_array *new_type_val_to_struct = ksu_flex_grow(
        db->type_val_to_struct_array, sizeof(struct type_datum *), value - 1, value, GFP_KERNEL);
    struct flex_array *new_val_to_name_types = ksu_flex_grow(
        db->sym_val_to_name[SYM_TYPES], sizeof(char *), value - 1, value, GFP_KERNEL);

    if (!new_type_attr_map_array || !new_type_val_to_struct || !new_val_to_name_types) {
        pr_err("add_type: grow flex_array failed\n");
        if (new_type_attr_map_array)
            flex_array_free(new_type_attr_map_array);
        if (new_type_val_to_struct)
            flex_array_free(new_type_val_to_struct);
        if (new_val_to_name_types)
            flex_array_free(new_val_to_name_types);
        return false;
    }

    flex_array_free(db->type_attr_map_array);
    db->type_attr_map_array = new_type_attr_map_array;
    struct ebitmap *e = flex_array_get(db->type_attr_map_array, value - 1);
    ebitmap_init(e);
    ebitmap_set_bit(e, value - 1, 1);

    flex_array_free(db->type_val_to_struct_array);
    db->type_val_to_struct_array = new_type_val_to_struct;
    flex_array_put(db->type_val_to_struct_array, value - 1, &type, GFP_KERNEL);

    flex_array_free(db->sym_val_to_name[SYM_TYPES]);
    db->sym_val_to_name[SYM_TYPES] = new_val_to_name_types;
    flex_array_put(db->sym_val_to_name[SYM_TYPES], value - 1, &key, GFP_KERNEL);

    int i;
    for (i = 0; i < db->p_roles.nprim; ++i) {
        ebitmap_set_bit(&db->role_val_to_struct[i]->types, value - 1, 1);
    }

    return true;
}

static bool set_type_state(struct policydb *db, const char *type_name, bool permissive)
{
    struct type_datum *type;
    if (type_name == NULL) {
        struct hashtab_node *node;
        ksu_hashtab_for_each(db->p_types.table, node)
        {
            type = (struct type_datum *)(node->datum);
            if (ebitmap_set_bit(&db->permissive_map, type->value, permissive))
                pr_info("Could not set bit in permissive map\n");
        };
    } else {
        type = (struct type_datum *)symtab_search(&db->p_types, type_name);
        if (type == NULL) {
            pr_info("type %s does not exist\n", type_name);
            return false;
        }
        if (ebitmap_set_bit(&db->permissive_map, type->value, permissive)) {
            pr_info("Could not set bit in permissive map\n");
            return false;
        }
    }
    return true;
}

static void add_typeattribute_raw(struct policydb *db, struct type_datum *type, struct type_datum *attr)
{
    struct ebitmap *sattr = flex_array_get(db->type_attr_map_array, type->value - 1);
    ebitmap_set_bit(sattr, attr->value - 1, 1);

    struct hashtab_node *node;
    struct constraint_node *n;
    struct constraint_expr *e;
    ksu_hashtab_for_each(db->p_classes.table, node)
    {
        struct class_datum *cls = (struct class_datum *)(node->datum);
        for (n = cls->constraints; n; n = n->next) {
            for (e = n->expr; e; e = e->next) {
                if (e->expr_type == CEXPR_NAMES && ebitmap_get_bit(&e->type_names->types, attr->value - 1)) {
                    ebitmap_set_bit(&e->names, type->value - 1, 1);
                }
            }
        }
    };
}

static bool add_typeattribute(struct policydb *db, const char *type, const char *attr)
{
    struct type_datum *type_d = symtab_search(&db->p_types, type);
    if (type_d == NULL) {
        pr_info("type %s does not exist\n", type);
        return false;
    } else if (type_d->attribute) {
        pr_info("type %s is an attribute\n", attr);
        return false;
    }

    struct type_datum *attr_d = symtab_search(&db->p_types, attr);
    if (attr_d == NULL) {
        pr_info("attribute %s does not exist\n", type);
        return false;
    } else if (!attr_d->attribute) {
        pr_info("type %s is not an attribute \n", attr);
        return false;
    }

    add_typeattribute_raw(db, type_d, attr_d);
    return true;
}

//////////////////////////////////////////////////////////////////////////

// Operation on types
bool ksu_type(struct policydb *db, const char *name, const char *attr)
{
    return add_type(db, name, false) && add_typeattribute(db, name, attr);
}

bool ksu_attribute(struct policydb *db, const char *name)
{
    return add_type(db, name, true);
}

bool ksu_permissive(struct policydb *db, const char *type)
{
    return set_type_state(db, type, true);
}

bool ksu_enforce(struct policydb *db, const char *type)
{
    return set_type_state(db, type, false);
}

bool ksu_typeattribute(struct policydb *db, const char *type, const char *attr)
{
    return add_typeattribute(db, type, attr);
}

bool ksu_exists(struct policydb *db, const char *type)
{
    return symtab_search(&db->p_types, type) != NULL;
}

// Access vector rules
bool ksu_allow(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return add_rule(db, src, tgt, cls, perm, AVTAB_ALLOWED, false);
}

bool ksu_deny(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return add_rule(db, src, tgt, cls, perm, AVTAB_ALLOWED, true);
}

bool ksu_auditallow(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return add_rule(db, src, tgt, cls, perm, AVTAB_AUDITALLOW, false);
}
bool ksu_dontaudit(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return add_rule(db, src, tgt, cls, perm, AVTAB_AUDITDENY, true);
}

// Extended permissions access vector rules
bool ksu_allowxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return add_xperm_rule(db, src, tgt, cls, range, AVTAB_XPERMS_ALLOWED, false);
}

bool ksu_auditallowxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return add_xperm_rule(db, src, tgt, cls, range, AVTAB_XPERMS_AUDITALLOW, false);
}

bool ksu_dontauditxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return add_xperm_rule(db, src, tgt, cls, range, AVTAB_XPERMS_DONTAUDIT, false);
}

// Type rules
bool ksu_type_transition(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def,
                         const char *obj)
{
    if (obj) {
        return add_filename_trans(db, src, tgt, cls, def, obj);
    } else {
        return add_type_rule(db, src, tgt, cls, def, AVTAB_TRANSITION);
    }
}

bool ksu_type_change(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def)
{
    return add_type_rule(db, src, tgt, cls, def, AVTAB_CHANGE);
}

bool ksu_type_member(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def)
{
    return add_type_rule(db, src, tgt, cls, def, AVTAB_MEMBER);
}

// File system labeling
bool ksu_genfscon(struct policydb *db, const char *fs_name, const char *path, const char *ctx)
{
    return add_genfscon(db, fs_name, path, ctx);
}
'''
RULES_49 = r'''#include "security.h"
#include <linux/uaccess.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/vmalloc.h>

#include "uapi/selinux.h"
#include "klog.h" // IWYU pragma: keep
#include "selinux.h"
#include "sepolicy.h"
#include "ss/services.h"
#include "linux/lsm_audit.h" // IWYU pragma: keep
#include "xfrm.h"

// 4.9: policy is the global &policydb (services.h). No selinux_state, no
// duplication/swap. Serialize our edits with a local mutex; the kernel's static
// policy_rwlock in ss/services.c is intentionally left untouched.
static DEFINE_MUTEX(ksu_sepolicy_mutex);

#define SELINUX_POLICY_INSTEAD_SELINUX_SS

#define ALL NULL

extern int avc_ss_reset(u32 seqno);

// reset avc cache table, otherwise the new rules will not take effect if already denied
static void reset_avc_cache(void)
{
    avc_ss_reset(0);
    selnl_notify_policyload(0);
    selinux_status_update_policyload(0);
    selinux_xfrm_notify_policyload();
}

void apply_kernelsu_rules(void)
{
    struct policydb *db = &policydb;

    if (!getenforce()) {
        pr_info("SELinux permissive or disabled, apply rules!\n");
    }

    mutex_lock(&ksu_sepolicy_mutex);

    ksu_type(db, KERNEL_SU_DOMAIN, "domain");
    ksu_permissive(db, KERNEL_SU_DOMAIN);
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "mlstrustedsubject");
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "netdomain");
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "bluetoothdomain");

    // Create unconstrained file type
    ksu_type(db, KERNEL_SU_FILE, "file_type");
    ksu_typeattribute(db, KERNEL_SU_FILE, "mlstrustedobject");
    ksu_allow(db, "domain", KERNEL_SU_FILE, ALL, ALL);

    // allow all!
    ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);

    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "write");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "connectto");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getopt");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getattr");

    // allow us do any ioctl
    if (db->policyvers >= POLICYDB_VERSION_XPERMS_IOCTL) {
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "blk_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "fifo_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "chr_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "file", ALL);
    }

    // our ksud triggered by init
    ksu_allow(db, "init", KERNEL_SU_DOMAIN, ALL, ALL);

    // copied from Magisk rules
    // suRights
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "read");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "process", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "process", "sigchld");

    // allowLog
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "getattr");

    // dumpsys, send fd
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fd", "use");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "write");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "open");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "write");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "connectto");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getopt");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getattr");

    // use memfd created by su domain
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "execute");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "map");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "write");

    // bootctl
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "process", "getattr");

    // Allow all binder transactions
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "binder", ALL);

    // Allow system server kill su process
    ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "getpgid");
    ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");

    reset_avc_cache();

#ifdef CONFIG_KSU_SUSFS
    susfs_set_batch_sid();
#endif

    mutex_unlock(&ksu_sepolicy_mutex);
}

#define KSU_SEPOLICY_MAX_BATCH_SIZE (8U * 1024U * 1024U)
#define KSU_SEPOLICY_MAX_ARGS 5

struct sepol_data {
    u32 cmd;
    u32 subcmd;
};

struct sepol_batch_cursor {
    const u8 *cur;
    const u8 *end;
};

static size_t sepol_remaining(const struct sepol_batch_cursor *cursor)
{
    return (size_t)(cursor->end - cursor->cur);
}

static int sepol_read_cmd_header(struct sepol_batch_cursor *cursor, struct sepol_data *header)
{
    if (sepol_remaining(cursor) < sizeof(*header)) {
        return -EINVAL;
    }

    memcpy(header, cursor->cur, sizeof(*header));
    cursor->cur += sizeof(*header);

    return 0;
}

static int sepol_read_string(struct sepol_batch_cursor *cursor, const char **out)
{
    u32 len;
    const char *str;

    if (sepol_remaining(cursor) < sizeof(len)) {
        return -EINVAL;
    }

    memcpy(&len, cursor->cur, sizeof(len));
    cursor->cur += sizeof(len);

    if (len >= sepol_remaining(cursor)) {
        return -EINVAL;
    }

    str = (const char *)cursor->cur;
    if (memchr(str, '\0', len) != NULL || str[len] != '\0') {
        return -EINVAL;
    }

    cursor->cur += len + 1;
    if (len == 0) {
        *out = ALL;
        return 0;
    }

    *out = str;
    return 0;
}

static int sepol_require_not_all(const char *value, const char *name)
{
    if (value != ALL) {
        return 0;
    }

    pr_err("sepol: %s cannot be ALL.\n", name);
    return -EINVAL;
}

static int sepol_expected_argc(u32 cmd)
{
    switch (cmd) {
    case KSU_SEPOLICY_CMD_NORMAL_PERM:
        return 4;
    case KSU_SEPOLICY_CMD_XPERM:
        return 5;
    case KSU_SEPOLICY_CMD_TYPE_STATE:
        return 1;
    case KSU_SEPOLICY_CMD_TYPE:
    case KSU_SEPOLICY_CMD_TYPE_ATTR:
        return 2;
    case KSU_SEPOLICY_CMD_ATTR:
        return 1;
    case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
        return 5;
    case KSU_SEPOLICY_CMD_TYPE_CHANGE:
        return 4;
    case KSU_SEPOLICY_CMD_GENFSCON:
        return 3;
    default:
        return -EINVAL;
    }
}

static int apply_one_sepolicy_cmd(struct policydb *db, const struct sepol_data *header, const char **args)
{
    bool success = false;
    int ret;

    switch (header->cmd) {
    case KSU_SEPOLICY_CMD_NORMAL_PERM:
        if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW) {
            success = ksu_allow(db, args[0], args[1], args[2], args[3]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY) {
            success = ksu_deny(db, args[0], args[1], args[2], args[3]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW) {
            success = ksu_auditallow(db, args[0], args[1], args[2], args[3]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT) {
            success = ksu_dontaudit(db, args[0], args[1], args[2], args[3]);
        } else {
            pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
        }
        return success ? 0 : -EINVAL;

    case KSU_SEPOLICY_CMD_XPERM:
        ret = sepol_require_not_all(args[3], "operation");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[4], "perm_set");
        if (ret < 0) {
            return ret;
        }

        if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_ALLOW) {
            success = ksu_allowxperm(db, args[0], args[1], args[2], args[4]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW) {
            success = ksu_auditallowxperm(db, args[0], args[1], args[2], args[4]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT) {
            success = ksu_dontauditxperm(db, args[0], args[1], args[2], args[4]);
        } else {
            pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
        }
        return success ? 0 : -EINVAL;

    case KSU_SEPOLICY_CMD_TYPE_STATE:
        ret = sepol_require_not_all(args[0], "type");
        if (ret < 0) {
            return ret;
        }

        if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE) {
            success = ksu_permissive(db, args[0]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE) {
            success = ksu_enforce(db, args[0]);
        } else {
            pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
        }
        return success ? 0 : -EINVAL;

    case KSU_SEPOLICY_CMD_TYPE:
    case KSU_SEPOLICY_CMD_TYPE_ATTR:
        ret = sepol_require_not_all(args[0], "type");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[1], "attribute");
        if (ret < 0) {
            return ret;
        }

        if (header->cmd == KSU_SEPOLICY_CMD_TYPE) {
            success = ksu_type(db, args[0], args[1]);
        } else {
            success = ksu_typeattribute(db, args[0], args[1]);
        }
        if (!success) {
            pr_err("sepol: %d failed.\n", header->cmd);
            return -EINVAL;
        }
        return 0;

    case KSU_SEPOLICY_CMD_ATTR:
        ret = sepol_require_not_all(args[0], "attribute");
        if (ret < 0) {
            return ret;
        }

        if (!ksu_attribute(db, args[0])) {
            pr_err("sepol: %d failed.\n", header->cmd);
            return -EINVAL;
        }
        return 0;

    case KSU_SEPOLICY_CMD_TYPE_TRANSITION: {
        const char *object = ALL;

        ret = sepol_require_not_all(args[0], "src");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[1], "tgt");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[2], "cls");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[3], "default_type");
        if (ret < 0) {
            return ret;
        }

        object = args[4];

        success = ksu_type_transition(db, args[0], args[1], args[2], args[3], object);
        return success ? 0 : -EINVAL;
    }

    case KSU_SEPOLICY_CMD_TYPE_CHANGE:
        ret = sepol_require_not_all(args[0], "src");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[1], "tgt");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[2], "cls");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[3], "default_type");
        if (ret < 0) {
            return ret;
        }

        if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE) {
            success = ksu_type_change(db, args[0], args[1], args[2], args[3]);
        } else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER) {
            success = ksu_type_member(db, args[0], args[1], args[2], args[3]);
        } else {
            pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
        }
        return success ? 0 : -EINVAL;

    case KSU_SEPOLICY_CMD_GENFSCON:
        ret = sepol_require_not_all(args[0], "name");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[1], "path");
        if (ret < 0) {
            return ret;
        }
        ret = sepol_require_not_all(args[2], "context");
        if (ret < 0) {
            return ret;
        }

        if (!ksu_genfscon(db, args[0], args[1], args[2])) {
            pr_err("sepol: %d failed.\n", header->cmd);
            return -EINVAL;
        }
        return 0;

    default:
        pr_err("sepol: unknown cmd: %d\n", header->cmd);
        return -EINVAL;
    }
}

int handle_sepolicy(void __user *user_data, u64 data_len)
{
    struct policydb *db = &policydb;
    struct sepol_batch_cursor cursor;
    u8 *payload;
    int ret;
    int success_cmd_count;
    u32 cmd_index;

    if (!user_data || !data_len) {
        return -EINVAL;
    }

    if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE) {
        return -E2BIG;
    }

    // 4.9 has no kvmalloc; use vmalloc for large userspace batch.
    payload = vmalloc((size_t)data_len);
    if (!payload) {
        return -ENOMEM;
    }

    if (copy_from_user(payload, user_data, (size_t)data_len)) {
        ret = -EFAULT;
        goto out_free;
    }

    if (!getenforce()) {
        pr_info("SELinux permissive or disabled when handle policy!\n");
    }

    mutex_lock(&ksu_sepolicy_mutex);

    cursor.cur = payload;
    cursor.end = payload + (size_t)data_len;

    ret = 0;
    success_cmd_count = 0;
    cmd_index = 0;
    while (cursor.cur < cursor.end) {
        struct sepol_data header;
        const char *args[KSU_SEPOLICY_MAX_ARGS] = { 0 };
        int expected_argc;
        u32 arg_index;

        ret = sepol_read_cmd_header(&cursor, &header);
        if (ret < 0) {
            pr_err("sepol: failed to read cmd header #%u.\n", cmd_index);
            goto out_unlock;
        }

        expected_argc = sepol_expected_argc(header.cmd);
        if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
            ret = -EINVAL;
            pr_err("sepol: invalid cmd header #%u.\n", cmd_index);
            goto out_unlock;
        }

        for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
            ret = sepol_read_string(&cursor, &args[arg_index]);
            if (ret < 0) {
                pr_err("sepol: failed to read cmd #%u arg #%u.\n", cmd_index, arg_index);
                goto out_unlock;
            }
        }

        ret = apply_one_sepolicy_cmd(db, &header, args);
        if (ret < 0) {
            pr_err("sepol: cmd #%u failed, cmd=%u subcmd=%u.\n", cmd_index, header.cmd, header.subcmd);
        } else {
            success_cmd_count++;
        }
        cmd_index++;
    }

    reset_avc_cache();
    ret = success_cmd_count;

out_unlock:
    mutex_unlock(&ksu_sepolicy_mutex);
out_free:
    vfree(payload);

    return ret;
}
'''
open(os.path.join(D,"selinux/sepolicy.c"),"w").write(SEPOLICY_49)
open(os.path.join(D,"selinux/rules.c"),"w").write(RULES_49)
# sepolicy.h: drop obsolete dup/destroy prototypes (rewrite has no dup/swap)
_p = os.path.join(D, "selinux/sepolicy.h")
_c = open(_p).read()
_c = _c.replace("struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol);\n", "")
_c = _c.replace("void ksu_destroy_sepolicy(struct selinux_policy *orig);\n", "")
open(_p, "w").write(_c)
print("sepolicy.c / rules.c rewritten for 4.9")
# 3p) dispatch.c: drop dead do_get_hook_mode/do_get_version_tag (structs missing in 43d8ce60 uapi)
_p = os.path.join(D, "supercall/dispatch.c")
_c = open(_p).read()
import re as _re
_pat = _re.compile(r"static int do_get_hook_mode\(void __user \*arg\)\n.*?\n}\n\nstatic int do_get_version_tag\(void __user \*arg\)\n.*?\n}\n\n", _re.S)
_c2, _n = _pat.subn("", _c)
if _n:
    open(_p, "w").write(_c2)
    print("dispatch.c dead hook_mode/version_tag removed:", _n)
else:
    print("dispatch.c: dead block not found (check)")
# 3q) supercall.c: 4.9 fixes (utsname via init_uts_ns.name, magic defines, drop missing compat dump)
_p = os.path.join(D, "supercall/supercall.c")
_c = open(_p).read()
if "#include <linux/utsname.h>" not in _c:
    _c = _c.replace("#include <linux/version.h>", "#include <linux/version.h>\n#include <linux/utsname.h>", 1)
_defs = """
#ifndef CHANGE_MANAGER_UID
#define CHANGE_MANAGER_UID 0x10001
#endif
#ifndef CHANGE_KSUVER
#define CHANGE_KSUVER 0x10002
#endif
#ifndef GET_SULOG_DUMP_V2
#define GET_SULOG_DUMP_V2 0x10003
#endif
#ifndef CHANGE_SPOOF_UNAME
#define CHANGE_SPOOF_UNAME 0x10004
#endif
"""
if "CHANGE_MANAGER_UID" not in _c.splitlines()[0] and "CHANGE_MANAGER_UID" not in _c[:2000]:
    _c = _c.replace("uint32_t ksuver_override = 0;", "uint32_t ksuver_override = 0;" + _defs, 1)
# drop GET_SULOG_DUMP_V2 block (ksu_sulog_handle_compat_dump missing in 43d8ce60)
_dump_block = """    if (magic2 == GET_SULOG_DUMP_V2) {
        /* only root is allowed for this command */
        if (current_uid().val != 0)
            return -EPERM;

        int ret = ksu_sulog_handle_compat_dump(arg);
        if (ret)
            return ret;

        if (copy_to_user(arg, &reply, sizeof(reply)))
            return -EFAULT;
        return 0;
    }

"""
if _dump_block in _c:
    _c = _c.replace(_dump_block, "")
    print("dispatch supercall.c: drop compat dump block (literal)")
else:
    print("dispatch supercall.c: dump block literal not found")
import re as _re2
_pat2 = _re2.compile(r"    if \(magic2 == GET_SULOG_DUMP_V2\) \n.*?\n    }\n\n", _re2.S)
_c, _n2 = _pat2.subn("", _c)
if _n2:
    print("dispatch supercall.c: drop compat dump block")
# utsname()/uts_sem -> init_uts_ns.name (4.9 has no exported uts_sem)
_c = _c.replace("struct new_utsname *u = utsname();", "struct new_utsname *u = &init_uts_ns.name;")
_c = _c.replace("struct new_utsname *u_curr = utsname();", "struct new_utsname *u_curr = &init_uts_ns.name;")
_c = _c.replace("        down_write(&uts_sem);\n", "")
_c = _c.replace("        up_write(&uts_sem);\n", "")
# TWA_RESUME -> true (4.9 task_work_add)
_c = _c.replace("TWA_RESUME", "true")
open(_p, "w").write(_c)
print("supercall.c 4.9 patched")
# 3r) selinux_hide.c: replace with no-op stubs (internal SELinux 6.x API absent in 4.9)
_hide_49 = """// 4.9 backport: SELinux hide relied on internal selinux_state/selinux_policy (6.x)
// APIs absent in 4.9 -> provide no-op stubs so the driver links.
#include <linux/types.h>
#include "feature/selinux_hide.h"

bool ksu_selinux_hide_running = false;
bool ksu_selinux_hide_enabled = false;

void ksu_selinux_hide_init(void) {}
void ksu_selinux_hide_exit(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}
void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}
"""
open(os.path.join(D,"feature/selinux_hide.c"),"w").write(_hide_49)
print("selinux_hide.c replaced with 4.9 stubs")
# 3s) full 4.9 link fixes (avc_spoof, seccomp, path_mount/umount, is_ksu_transition) + setns
_hide_49_full = """// 4.9 backport: SELinux hide relied on internal selinux_state/selinux_policy (6.x)
// APIs absent in 4.9 -> provide linking stubs + transition helper.
#include <linux/types.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/path.h>
#include <linux/security.h>
#include "feature/selinux_hide.h"
#include "selinux/selinux.h"
#include "../../../security/selinux/include/objsec.h"

bool ksu_selinux_hide_running = false;
bool ksu_selinux_hide_enabled = false;

void ksu_selinux_hide_init(void) {}
void ksu_selinux_hide_exit(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}
void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}

/* avc spoof stubs (6.x SELinux internals absent in 4.9) */
bool ksu_avc_spoof_enabled = false;
void ksu_avc_spoof_init(void) {}
void ksu_avc_spoof_late_init(void) {}
void ksu_avc_spoof_exit(void) {}
void ksu_avc_spoof_disable(void) { ksu_avc_spoof_enabled = false; }

/* seccomp filter release stub: 4.9 frees filters inline; nothing needed */
void seccomp_filter_release(struct task_struct *tsk) {}

/* path_mount/path_umount: VFS internals changed post-4.9; disable per-app module
 * unmount and make-root-private (non-critical) while keeping the driver linking. */
int path_mount(const char *dev_name, struct path *path, const char *type_page,
               unsigned long flags, void *data_page) { return -EINVAL; }
int path_umount(struct path *path, int flags) { return -EINVAL; }

/* allow transiting into the KSU selinux domain (hook inserted in hooks.c) */
bool is_ksu_transition(const struct task_security_struct *old_tsec,
                       const struct task_security_struct *new_tsec)
{
    u32 ksu_sid = 0;
    if (!old_tsec || !new_tsec) return false;
    if (security_secctx_to_secid(KERNEL_SU_CONTEXT, strlen(KERNEL_SU_CONTEXT),
                                  &ksu_sid))
        return false;
    return new_tsec->sid == ksu_sid && old_tsec->sid != ksu_sid;
}
"""
open(os.path.join(D,"feature/selinux_hide.c"),"w").write(_hide_49_full)
print("selinux_hide.c full 4.9 stubs written")

# 4.9: sys_setns exists (syscalls.h); replace modern wrapper call.
_mn = os.path.join(D,"infra/su_mount_ns.c")
_ms = open(_mn).read()
if "extern long sys_setns" not in _ms:
    _ms = _ms.replace("extern long __arm64_sys_setns(const struct pt_regs *regs);",
                      "extern long __arm64_sys_setns(const struct pt_regs *regs);\n" +
                      "extern long sys_setns(int fd, int nstype);\n", 1)
    _ms = _ms.replace("return __arm64_sys_setns(&regs);", "return sys_setns(fd, flags);")
    _ms = _ms.replace("return __x64_sys_setns(&regs);", "return sys_setns(fd, flags);")
    open(_mn,"w").write(_ms)
    print("su_mount_ns.c: setns -> sys_setns")
PY
grep -q '#define KSU_SPOLICY_4_9' drivers/kernelsu/selinux/rules.c || echo "[+] sepolicy 4.9 rewrite installed"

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
CFG=arch/arm64/configs/vendor/xiaomi/mi845_defconfig
curl -sL -o /tmp/wifi_fix.py https://raw.githubusercontent.com/IniGwYaN/Elfa-Kernel/main/scripts/wifi_fix.py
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