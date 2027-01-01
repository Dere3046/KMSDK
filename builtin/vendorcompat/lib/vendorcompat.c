// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "hk.h"
#include "hk_inline.h"
#include "hk_kprobe.h"
#include "hk_patch.h"
#include "hk_redir.h"
#include "vendorcompat.h"

static const char *const g_route_names[] = {
	"none",
	"text",
	"kprobe",
	"slot",
};

struct vc_entry {
	struct list_head list;
	enum vc_route route;
	char *sym;
	struct hk_redir redir;
	bool removing;
	bool stuck;
};

static LIST_HEAD(g_vc_list);
static unsigned int g_vc_active;
static DEFINE_MUTEX(g_vc_lock);
static DEFINE_SPINLOCK(g_vc_list_lock);

const char *vc_route_name(enum vc_route route)
{
	if ((unsigned int)route >= ARRAY_SIZE(g_route_names)) {
		return "?";
	}
	return g_route_names[route];
}

static bool vc_kprobe_ok(unsigned long addr, const char *sym,
			 const struct vc_opts *opts)
{
	enum hk_kprobe_state state;

	hk_kprobe_probe_gates(addr, sym, NULL, &state, NULL);
	return state == HK_KPROBE_OK ||
	       (opts && opts->adjust && state == HK_KPROBE_PATCHSITE);
}

static bool vc_opts_valid(const struct vc_opts *opts)
{
	if (!opts) {
		return true;
	}
	if (opts->guard != HK_REDIR_GUARD_TASK &&
	    opts->guard != HK_REDIR_GUARD_CALLER) {
		return false;
	}
	return (unsigned int)opts->ret_mode <= HK_INLINE_BR_X17;
}

static int vc_check_opts_pin(const struct vc_opts *opts, struct vc_result *out)
{
	if (!vc_opts_valid(opts)) {
		out->ret = -EINVAL;
		return -EINVAL;
	}
	if (opts && opts->pin && !hk_resolve("unregister_kretprobe")) {
		out->ret = -ENODATA;
		return -ENODATA;
	}
	return 0;
}

static void vc_list_add(struct vc_entry *e)
{
	unsigned long flags;

	spin_lock_irqsave(&g_vc_list_lock, flags);
	list_add_tail(&e->list, &g_vc_list);
	spin_unlock_irqrestore(&g_vc_list_lock, flags);
}

static void vc_list_del(struct vc_entry *e)
{
	unsigned long flags;

	spin_lock_irqsave(&g_vc_list_lock, flags);
	list_del(&e->list);
	spin_unlock_irqrestore(&g_vc_list_lock, flags);
}

static enum vc_route vc_pick(const char *sym, unsigned long addr,
			     const struct vc_opts *opts, struct vc_result *out)
{
	struct hk_route facts;

	if (hk_route_probe(addr, &facts)) {
		return VC_ROUTE_NONE;
	}
	out->writable = facts.writable;
	out->block_map = facts.block_map;

#ifndef HK_NO_INLINE
	/* text writes need a page entry, even on a read only page */
	if (!facts.block_map && (facts.kind == HK_VA_IMAGE_TEXT ||
				 facts.kind == HK_VA_VMALLOC)) {
		return VC_ROUTE_TEXT;
	}
#endif

	if (vc_kprobe_ok(addr, sym, opts)) {
		return VC_ROUTE_KPROBE;
	}
	return VC_ROUTE_NONE;
}

static void vc_apply_opts(struct hk_redir *redir, enum vc_route route,
			  const struct vc_opts *opts)
{
	if (!opts) {
		return;
	}
	if (route == VC_ROUTE_TEXT) {
		redir->ret_mode = opts->ret_mode;
		return;
	}
	redir->adjust = opts->adjust;
	redir->adjust_arg = opts->adjust_arg;
	redir->guard = opts->guard;
	redir->pin = opts->pin;
}

int vc_install_ex(const char *sym, const char *repl_sym,
		  const struct vc_opts *opts, struct vc_result *out)
{
	struct vc_entry *e, *pos;
	unsigned long addr;
	enum vc_route route;
	int ret;

	if (!sym || !*sym || !repl_sym || !*repl_sym || !out) {
		return -EINVAL;
	}
	memset(out, 0, sizeof(*out));
	out->route = VC_ROUTE_NONE;
	ret = vc_check_opts_pin(opts, out);
	if (ret) {
		return ret;
	}

	addr = hk_resolve(sym);
	if (!addr) {
		out->ret = -ENODATA;
		return -ENODATA;
	}
	route = vc_pick(sym, addr, opts, out);
	if (route == VC_ROUTE_NONE) {
		out->ret = -EOPNOTSUPP;
		return -EOPNOTSUPP;
	}

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		out->ret = -ENOMEM;
		return -ENOMEM;
	}
	e->sym = kstrdup(sym, GFP_KERNEL);
	if (!e->sym) {
		out->ret = -ENOMEM;
		kfree(e);
		return -ENOMEM;
	}

	mutex_lock(&g_vc_lock);
	list_for_each_entry(pos, &g_vc_list, list) {
		if (pos->sym && !strcmp(pos->sym, sym) &&
		    (READ_ONCE(pos->redir.live) ||
		     READ_ONCE(pos->redir.pending))) {
			out->ret = -EEXIST;
			mutex_unlock(&g_vc_lock);
			kfree(e->sym);
			kfree(e);
			return -EEXIST;
		}
	}
	e->route = route;
	vc_list_add(e);
	vc_apply_opts(&e->redir, route, opts);
	ret = hk_redir_install(&e->redir, e->sym, repl_sym,
			       route == VC_ROUTE_TEXT ? HK_REDIR_TEXT :
			       HK_REDIR_KPROBE);
	/* retry a refused text route when the breakpoint gates allow it */
	if (ret && route == VC_ROUTE_TEXT && vc_kprobe_ok(addr, sym, opts)) {
		route = VC_ROUTE_KPROBE;
		e->route = route;
		memset(&e->redir, 0, sizeof(e->redir));
		vc_apply_opts(&e->redir, route, opts);
		ret = hk_redir_install(&e->redir, e->sym, repl_sym,
				       HK_REDIR_KPROBE);
	}
	if (ret) {
		vc_list_del(e);
		out->ret = ret;
		mutex_unlock(&g_vc_lock);
		kfree(e->sym);
		kfree(e);
		pr_warn("[vendorcompat] %s on the %s route refused %d\n", sym,
			vc_route_name(route), ret);
		return ret;
	}
	WRITE_ONCE(g_vc_active, g_vc_active + 1);
	mutex_unlock(&g_vc_lock);
	out->route = route;
	out->ret = 0;
	pr_info("[vendorcompat] %s on the %s route\n", sym,
		vc_route_name(route));
	return 0;
}

int vc_install(const char *sym, const char *repl_sym, struct vc_result *out)
{
	return vc_install_ex(sym, repl_sym, NULL, out);
}

int vc_install_at_ex(unsigned long addr, unsigned long repl,
		     const struct vc_opts *opts, struct vc_result *out)
{
	struct vc_entry *e;
	struct hk_route facts;
	int ret;

	if (!addr || !repl || !out) {
		return -EINVAL;
	}
	memset(out, 0, sizeof(*out));
	out->route = VC_ROUTE_NONE;
	ret = vc_check_opts_pin(opts, out);
	if (ret) {
		return ret;
	}
	if (!hk_route_probe(addr, &facts)) {
		out->writable = facts.writable;
		out->block_map = facts.block_map;
	}
	if (!vc_kprobe_ok(addr, NULL, opts)) {
		out->ret = -EOPNOTSUPP;
		return -EOPNOTSUPP;
	}

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		out->ret = -ENOMEM;
		return -ENOMEM;
	}
	mutex_lock(&g_vc_lock);
	e->route = VC_ROUTE_KPROBE;
	vc_list_add(e);
	if (!opts) {
		e->redir.guard = HK_REDIR_GUARD_CALLER;
	}
	vc_apply_opts(&e->redir, VC_ROUTE_KPROBE, opts);
	ret = hk_redir_install_at(&e->redir, addr, repl, HK_REDIR_KPROBE);
	if (ret) {
		vc_list_del(e);
		out->ret = ret;
		mutex_unlock(&g_vc_lock);
		kfree(e);
		return ret;
	}
	WRITE_ONCE(g_vc_active, g_vc_active + 1);
	mutex_unlock(&g_vc_lock);
	out->route = VC_ROUTE_KPROBE;
	out->ret = 0;
	return 0;
}

int vc_install_at(unsigned long addr, unsigned long repl, struct vc_result *out)
{
	return vc_install_at_ex(addr, repl, NULL, out);
}

void vc_exit(void)
{
	struct vc_entry *e, *tmp;
	int ret;

	mutex_lock(&g_vc_lock);
	list_for_each_entry_safe_reverse(e, tmp, &g_vc_list, list) {
		if (READ_ONCE(e->stuck)) {
			continue;
		}
		if (!READ_ONCE(e->redir.live) && !READ_ONCE(e->redir.pending)) {
			ret = 0;
		} else {
			WRITE_ONCE(e->removing, true);
			ret = hk_redir_remove(&e->redir);
			if (ret) {
				WRITE_ONCE(e->removing, false);
			}
		}
		if (ret) {
			if (ret != -EBUSY) {
				WRITE_ONCE(e->stuck, true);
			}
			if (e->sym) {
				pr_warn("[vendorcompat] remove %s: %d\n",
					e->sym, ret);
			} else {
				pr_warn("[vendorcompat] remove 0x%lx: %d\n",
					e->redir.addr, ret);
			}
			continue;
		}
		vc_list_del(e);
		WRITE_ONCE(g_vc_active, g_vc_active - 1);
		kfree(e->sym);
		kfree(e);
	}
	mutex_unlock(&g_vc_lock);
}

unsigned int vc_active(void)
{
	return READ_ONCE(g_vc_active);
}

struct hk_redir *vc_handle(const char *sym)
{
	struct hk_redir *redir = NULL;
	struct vc_entry *e;
	unsigned long flags;

	if (!sym || !*sym) {
		return NULL;
	}
	spin_lock_irqsave(&g_vc_list_lock, flags);
	list_for_each_entry(e, &g_vc_list, list) {
		if (e->sym && !strcmp(e->sym, sym) &&
		    (READ_ONCE(e->redir.live) || READ_ONCE(e->removing) ||
		     READ_ONCE(e->redir.pending))) {
			redir = &e->redir;
			break;
		}
	}
	spin_unlock_irqrestore(&g_vc_list_lock, flags);
	return redir;
}

static int vc_remove_entry_locked(struct vc_entry *e)
{
	int ret;

	if (READ_ONCE(e->stuck)) {
		return -EBUSY;
	}
	if (!READ_ONCE(e->redir.live) && !READ_ONCE(e->redir.pending)) {
		ret = 0;
	} else {
		WRITE_ONCE(e->removing, true);
		ret = hk_redir_remove(&e->redir);
		if (ret) {
			WRITE_ONCE(e->removing, false);
		}
	}
	if (ret) {
		if (ret != -EBUSY) {
			WRITE_ONCE(e->stuck, true);
		}
		if (e->sym) {
			pr_warn("[vendorcompat] remove %s: %d\n", e->sym, ret);
		} else {
			pr_warn("[vendorcompat] remove 0x%lx: %d\n",
				e->redir.addr, ret);
		}
		return ret;
	}
	vc_list_del(e);
	WRITE_ONCE(g_vc_active, g_vc_active - 1);
	kfree(e->sym);
	kfree(e);
	return 0;
}

struct hk_redir *vc_handle_at(unsigned long addr)
{
	struct hk_redir *redir = NULL;
	struct vc_entry *e;
	unsigned long flags;

	if (!addr) {
		return NULL;
	}
	spin_lock_irqsave(&g_vc_list_lock, flags);
	list_for_each_entry(e, &g_vc_list, list) {
		if (e->redir.addr == addr &&
		    (READ_ONCE(e->redir.live) || READ_ONCE(e->removing) ||
		     READ_ONCE(e->redir.pending))) {
			redir = &e->redir;
			break;
		}
	}
	spin_unlock_irqrestore(&g_vc_list_lock, flags);
	return redir;
}

int vc_remove(const char *sym)
{
	struct vc_entry *e;
	int ret = -ENOENT;

	if (!sym || !*sym) {
		return -EINVAL;
	}
	mutex_lock(&g_vc_lock);
	list_for_each_entry_reverse(e, &g_vc_list, list) {
		if (e->sym && !strcmp(e->sym, sym)) {
			ret = vc_remove_entry_locked(e);
			break;
		}
	}
	mutex_unlock(&g_vc_lock);
	return ret;
}

int vc_remove_at(unsigned long addr)
{
	struct vc_entry *e;
	int ret = -ENOENT;

	if (!addr) {
		return -EINVAL;
	}
	mutex_lock(&g_vc_lock);
	list_for_each_entry_reverse(e, &g_vc_list, list) {
		if (e->redir.addr == addr) {
			ret = vc_remove_entry_locked(e);
			break;
		}
	}
	mutex_unlock(&g_vc_lock);
	return ret;
}
