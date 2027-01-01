// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <asm/current.h>

#include "kmiguard.h"

const char *kmiguard_reg_name(enum kmiguard_reg reg)
{
	switch (reg) {
	case KMIGUARD_REG_SP_EL0:
		return "sp_el0";
	case KMIGUARD_REG_TPIDRRO_EL0:
		return "tpidrro_el0";
	default:
		return "none";
	}
}

/*
 * verify arm64 current sysreg ABI before any stack protector prologue runs
 * kg6 sets sp_el0 to overflow_stack so test bit 55 on tpidrro_el0 directly
 */
KMIGUARD_NO_STACK_PROTECTOR noinline bool kmiguard_probe(struct kmiguard_info *out)
{
	unsigned long sp_el0 = 0;
	unsigned long tpidrro = 0;
	unsigned long cur = 0;
	enum kmiguard_reg built = KMIGUARD_REG_NONE;
	enum kmiguard_reg live = KMIGUARD_REG_NONE;
	bool ok = true;

#ifdef __aarch64__
	{
		bool live_tpidrro;
		bool built_tpidrro;

		asm volatile("mrs %0, sp_el0" : "=r"(sp_el0));
		asm volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
		cur = (unsigned long)get_current();

		live_tpidrro = (tpidrro & BIT_ULL(55)) != 0;
		built_tpidrro = (cur == tpidrro && cur != sp_el0);
		built = built_tpidrro ? KMIGUARD_REG_TPIDRRO_EL0 :
					KMIGUARD_REG_SP_EL0;
		live = live_tpidrro ? KMIGUARD_REG_TPIDRRO_EL0 :
				      KMIGUARD_REG_SP_EL0;
		ok = ((cur & BIT_ULL(55)) != 0) && (live_tpidrro == built_tpidrro);
	}
#endif

	if (out) {
		out->sp_el0 = sp_el0;
		out->tpidrro_el0 = tpidrro;
		out->current_val = cur;
		out->built = built;
		out->live = live;
		out->matched = ok;
	}
	return ok;
}

KMIGUARD_NO_STACK_PROTECTOR noinline bool kmiguard_check(const char *mod)
{
	struct kmiguard_info info;

	if (kmiguard_probe(&info)) {
		return true;
	}

	pr_err("[E] [%s] kmi current reg mismatch built=%s live=%s sp_el0=0x%lx tpidrro=0x%lx refusing load\n",
	       mod ? mod : "lkm",
	       kmiguard_reg_name(info.built),
	       kmiguard_reg_name(info.live),
	       info.sp_el0, info.tpidrro_el0);
	return false;
}
