// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef KMIGUARD_H
#define KMIGUARD_H

#include <linux/errno.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/types.h>

#ifdef __has_attribute
#if __has_attribute(no_stack_protector)
#define KMIGUARD_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#endif
#endif
#ifndef KMIGUARD_NO_STACK_PROTECTOR
#define KMIGUARD_NO_STACK_PROTECTOR
#endif

enum kmiguard_reg {
	KMIGUARD_REG_NONE = 0,
	KMIGUARD_REG_SP_EL0,
	KMIGUARD_REG_TPIDRRO_EL0,
};

struct kmiguard_info {
	unsigned long sp_el0;
	unsigned long tpidrro_el0;
	unsigned long current_val;
	enum kmiguard_reg built;
	enum kmiguard_reg live;
	bool matched;
};

const char *kmiguard_reg_name(enum kmiguard_reg reg);
bool kmiguard_probe(struct kmiguard_info *out);
bool kmiguard_check(const char *mod);

#define KMIGUARD_MODULE_INIT(initfn)					\
static KMIGUARD_NO_STACK_PROTECTOR int __init				\
__kmiguard_entry_##initfn(void)						\
{									\
	if (!kmiguard_check(KBUILD_MODNAME)) {				\
		return -ENOEXEC;					\
	}								\
	return initfn();						\
}									\
module_init(__kmiguard_entry_##initfn)

#endif
