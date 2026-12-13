// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/kprobes.h>
#include <linux/rcupdate.h>
#include <linux/xarray.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/version.h>

#include "hk.h"
#include "hk_kretprobe.h"
#include "hidedir.h"

#define HD_MAX		16
#define HD_NAME_MAX	256
#define HD_DRAIN_STEPS	200
#define HD_DRAIN_MS	5

struct hd_ctx_entry {
	struct dir_context *ctx;
	filldir_t orig_actor;
};

static DEFINE_SPINLOCK(hd_lock);
static DEFINE_XARRAY_FLAGS(hd_actors, XA_FLAGS_LOCK_IRQ);
static bool hd_active;
static atomic_t hd_inflight = ATOMIC_INIT(0);
static char hd_names[HD_MAX][HD_NAME_MAX];
static int hd_count;

static struct hk_kretprobe hd_krp;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
static int hd_filldir(struct dir_context *ctx, const char *name, int namelen,
		      loff_t offset, u64 ino, unsigned int d_type)
#else
static bool hd_filldir(struct dir_context *ctx, const char *name, int namelen,
		       loff_t offset, u64 ino, unsigned int d_type)
#endif
{
	filldir_t orig_actor;
	unsigned long flags;
	bool hidden = false;
	int i;

	rcu_read_lock();
	orig_actor = (filldir_t)xa_load(&hd_actors, (unsigned long)ctx);
	rcu_read_unlock();

	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if (namelen == (int)strlen(hd_names[i]) &&
		    !strncmp(name, hd_names[i], namelen)) {
			hidden = true;
			break;
		}
	}
	spin_unlock_irqrestore(&hd_lock, flags);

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

int hidedir_add(const char *name)
{
	unsigned long flags;
	int ret = 0;
	int i;

	if (!name || !*name) {
		return -EINVAL;
	}
	if (strlen(name) >= HD_NAME_MAX) {
		return -E2BIG;
	}

	spin_lock_irqsave(&hd_lock, flags);
	for (i = 0; i < hd_count; i++) {
		if (!strcmp(hd_names[i], name)) {
			goto out;
		}
	}
	if (hd_count >= HD_MAX) {
		ret = -ENOSPC;
		goto out;
	}
	strscpy(hd_names[hd_count], name, HD_NAME_MAX);
	hd_count++;
out:
	spin_unlock_irqrestore(&hd_lock, flags);
	return ret;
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
		if (!strcmp(hd_names[i], name)) {
			memmove(hd_names[i], hd_names[i + 1],
				(hd_count - i - 1) * HD_NAME_MAX);
			hd_count--;
			ret = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&hd_lock, flags);
	return ret;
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
	}
	return ret;
}

void hidedir_stop(void)
{
	int i;

	WRITE_ONCE(hd_active, false);
	for (i = 0; i < HD_DRAIN_STEPS && atomic_read(&hd_inflight) > 0; i++) {
		msleep(HD_DRAIN_MS);
	}
	hk_kretprobe_remove(&hd_krp);
}
