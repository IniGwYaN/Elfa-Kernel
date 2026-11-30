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
for _f in ["infra/event_queue.h", "infra/event_queue.c"]:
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
