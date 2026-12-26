// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/xarray.h>

#include "hk.h"
#include "hk_inline.h"
#include "hk_kretprobe.h"
#include "hidedir.h"

#define HD_MAX		16
#define HD_NAME_MAX	256
#define HD_DRAIN_STEPS	200
#define HD_DRAIN_MS	5

struct hd_entry {
	char name[HD_NAME_MAX];
	size_t len;
	pid_t pid;
};

struct hd_ctx_entry {
	struct dir_context *ctx;
	filldir_t orig_actor;
};

static DEFINE_SPINLOCK(hd_lock);
static DEFINE_XARRAY_FLAGS(hd_actors, XA_FLAGS_LOCK_IRQ);
static bool hd_active;
static atomic_t hd_inflight = ATOMIC_INIT(0);
static struct hd_entry hd_entries[HD_MAX];
static int hd_count;

static struct hk_kretprobe hd_krp;

#ifndef HK_NO_INLINE
typedef struct dentry *(*hd_lookup_fn)(struct inode *dir, struct dentry *dentry,
				       unsigned int flags);
typedef int (*hd_reval_fn)(struct dentry *dentry, unsigned int flags);

static struct hk_inline hd_hk_lookup;
static struct hk_inline hd_hk_reval;
static hd_lookup_fn hd_orig_lookup;
static hd_reval_fn hd_orig_reval;
static bool hd_lookup_hooked;
static bool hd_reval_hooked;
#endif

static bool hd_match(const char *name, int namelen)
{
	unsigned long flags;
	bool hidden = false;
	pid_t self_tgid;
	int i;

	if (!name || namelen <= 0) {
		return false;
	}
	self_tgid = current->tgid;

	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if ((size_t)namelen != hd_entries[i].len) {
			continue;
		}
		if (strncmp(name, hd_entries[i].name, namelen)) {
			continue;
		}
		if (hd_entries[i].pid > 0 && self_tgid == hd_entries[i].pid) {
			continue;
		}
		hidden = true;
		break;
	}
	spin_unlock_irqrestore(&hd_lock, flags);
	return hidden;
}

#ifndef HK_NO_INLINE
static struct dentry *__nocfi hd_proc_root_lookup(struct inode *dir,
						  struct dentry *dentry,
						  unsigned int flags)
{
	if (READ_ONCE(hd_active) && dentry &&
	    hd_match(dentry->d_name.name, (int)dentry->d_name.len)) {
		return ERR_PTR(-ENOENT);
	}
	return hd_orig_lookup(dir, dentry, flags);
}

static int __nocfi hd_pid_revalidate(struct dentry *dentry, unsigned int flags)
{
	if (READ_ONCE(hd_active) && dentry &&
	    hd_match(dentry->d_name.name, (int)dentry->d_name.len)) {
		return 0;
	}
	return hd_orig_reval(dentry, flags);
}
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
static int hd_filldir(struct dir_context *ctx, const char *name, int namelen,
		      loff_t offset, u64 ino, unsigned int d_type)
#else
static bool hd_filldir(struct dir_context *ctx, const char *name, int namelen,
		       loff_t offset, u64 ino, unsigned int d_type)
#endif
{
	filldir_t orig_actor;
	bool hidden;

	rcu_read_lock();
	orig_actor = (filldir_t)xa_load(&hd_actors, (unsigned long)ctx);
	rcu_read_unlock();

	hidden = hd_match(name, namelen);

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	if (hidden) {
		return 0;
	}
	if (!orig_actor) {
		return -EINVAL;
	}
#else
	if (hidden) {
		return true;
	}
	if (!orig_actor) {
		return false;
	}
#endif
	return orig_actor(ctx, name, namelen, offset, ino, d_type);
}

static int hd_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct dir_context *ctx = (struct dir_context *)regs->regs[1];
	struct hd_ctx_entry *e = (struct hd_ctx_entry *)ri->data;
	filldir_t orig_actor;
	unsigned long flags;
	void *prev;

	if (!READ_ONCE(hd_active)) {
		return 1;
	}
	if (!ctx || !ctx->actor || ctx->actor == hd_filldir ||
	    ((unsigned long)ctx->actor & 3UL)) {
		return 1;
	}

	orig_actor = ctx->actor;
	/*
	 * Android 5.10 GKI trims __xa_store out of KMI; xa_store is
	 * exported, so disable local irqs around it to preserve irq safety.
	 */
	local_irq_save(flags);
	prev = xa_store(&hd_actors, (unsigned long)ctx,
			(void *)orig_actor, GFP_ATOMIC);
	local_irq_restore(flags);
	if (xa_is_err(prev)) {
		return 1;
	}

	e->ctx = ctx;
	e->orig_actor = orig_actor;
	ctx->actor = hd_filldir;
	atomic_inc(&hd_inflight);
	return 0;
}

static int hd_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct hd_ctx_entry *e = (struct hd_ctx_entry *)ri->data;
	unsigned long flags;

	(void)regs;
	/* Android 5.10 GKI trims __xa_erase out of KMI; xa_erase is exported. */
	local_irq_save(flags);
	xa_erase(&hd_actors, (unsigned long)e->ctx);
	local_irq_restore(flags);
	e->ctx->actor = e->orig_actor;
	atomic_dec(&hd_inflight);
	return 0;
}

int hidedir_init(void)
{
	return 0;
}

void hidedir_exit(void)
{
	hidedir_stop();
	if (atomic_read(&hd_inflight) == 0) {
		xa_destroy(&hd_actors);
	}
}

static int hd_add_entry(const char *name, pid_t pid)
{
	unsigned long flags;
	size_t len;
	int ret = 0;
	int i;

	if (!name || !*name) {
		return -EINVAL;
	}
	len = strlen(name);
	if (len >= HD_NAME_MAX) {
		return -E2BIG;
	}

	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if (!strcmp(hd_entries[i].name, name)) {
			hd_entries[i].pid = pid;
			goto out;
		}
	}
	if (hd_count >= HD_MAX) {
		ret = -ENOSPC;
		goto out;
	}
	strscpy(hd_entries[hd_count].name, name, HD_NAME_MAX);
	hd_entries[hd_count].len = len;
	hd_entries[hd_count].pid = pid;
	hd_count++;
out:
	spin_unlock_irqrestore(&hd_lock, flags);
	return ret;
}

int hidedir_add(const char *name)
{
	return hd_add_entry(name, 0);
}

int hidedir_remove(const char *name)
{
	unsigned long flags;
	int ret = -ENOENT;
	int i;

	if (!name || !*name) {
		return -EINVAL;
	}

	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if (!strcmp(hd_entries[i].name, name)) {
			if (i + 1 < hd_count) {
				memmove(&hd_entries[i], &hd_entries[i + 1],
					(hd_count - i - 1) *
					sizeof(hd_entries[0]));
			}
			hd_count--;
			ret = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&hd_lock, flags);
	return ret;
}

int hidedir_add_pid(pid_t pid)
{
	char buf[16];

	if (pid <= 0) {
		return -EINVAL;
	}
	snprintf(buf, sizeof(buf), "%d", pid);
	return hd_add_entry(buf, pid);
}

int hidedir_remove_pid(pid_t pid)
{
	char buf[16];

	if (pid <= 0) {
		return -EINVAL;
	}
	snprintf(buf, sizeof(buf), "%d", pid);
	return hidedir_remove(buf);
}

bool hidedir_is_hidden(const char *name)
{
	unsigned long flags;
	bool found = false;
	int i;

	if (!name || !*name) {
		return false;
	}
	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if (!strcmp(hd_entries[i].name, name)) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&hd_lock, flags);
	return found;
}

void hidedir_clear(void)
{
	unsigned long flags;

	spin_lock_irqsave(&hd_lock, flags);
	hd_count = 0;
	spin_unlock_irqrestore(&hd_lock, flags);
}

int hidedir_start(void)
{
	int ret;

	WRITE_ONCE(hd_active, true);
	ret = hk_kretprobe_install_ex(&hd_krp, "proc_root_readdir", hd_entry,
				     hd_ret, sizeof(struct hd_ctx_entry));
	if (ret) {
		WRITE_ONCE(hd_active, false);
		return ret;
	}

#ifndef HK_NO_INLINE
	{
		struct hk_inline_cfg lcfg = HK_INLINE_CFG_INIT;
		struct hk_inline_cfg rcfg = HK_INLINE_CFG_INIT;

		lcfg.sym = "proc_root_lookup";
		lcfg.wrapper_addr = (unsigned long)hd_proc_root_lookup;
		lcfg.orig_out = (void **)&hd_orig_lookup;
		if (!hk_inline_install(&hd_hk_lookup, &lcfg)) {
			hd_lookup_hooked = true;
		} else {
			pr_warn("[hidedir] proc_root_lookup hook unavailable\n");
		}

		rcfg.sym = "pid_revalidate";
		rcfg.wrapper_addr = (unsigned long)hd_pid_revalidate;
		rcfg.orig_out = (void **)&hd_orig_reval;
		if (!hk_inline_install(&hd_hk_reval, &rcfg)) {
			hd_reval_hooked = true;
		} else {
			pr_warn("[hidedir] pid_revalidate hook unavailable\n");
		}
	}
#endif
	return 0;
}

void hidedir_stop(void)
{
	int i;

	WRITE_ONCE(hd_active, false);
	for (i = 0; i < HD_DRAIN_STEPS && atomic_read(&hd_inflight) > 0; i++) {
		msleep(HD_DRAIN_MS);
	}
#ifndef HK_NO_INLINE
	if (hd_reval_hooked) {
		hk_inline_remove(&hd_hk_reval);
		hd_reval_hooked = false;
	}
	if (hd_lookup_hooked) {
		hk_inline_remove(&hd_hk_lookup);
		hd_lookup_hooked = false;
	}
#endif
	hk_kretprobe_remove(&hd_krp);
}
