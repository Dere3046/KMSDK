// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/irqflags.h>
#include <linux/uaccess.h>
#include <linux/pgtable.h>
#include <asm/pgtable.h>
#include <asm/sysreg.h>
#include <asm/cacheflush.h>

#include "atmm.h"

#define ATMM_PAR_FST_MASK	0x3f
#define ATMM_PAR_PA_MASK	0x000FFFFFFFFFF000ULL
#define ATMM_PAGE_OFF_MASK	0xfffULL

static int atmm_safe_read(void *dst, const void *src, size_t sz)
{
	return copy_from_kernel_nofault(dst, src, sz);
}

static int atmm_soft_walk(struct mm_struct *mm, unsigned long va,
			  unsigned long *pa)
{
	pgd_t pgdv;
	p4d_t p4dv;
	pud_t pudv;
	pmd_t pmdv;
	pte_t ptev;
	unsigned long phys;

	if (!mm || !mm->pgd) {
		return -EINVAL;
	}

	if (atmm_safe_read(&pgdv, (void *)pgd_offset(mm, va), sizeof(pgdv))) {
		return -EFAULT;
	}
	if (pgd_none(pgdv) || pgd_bad(pgdv)) {
		return -ENOENT;
	}

	if (atmm_safe_read(&p4dv, (void *)p4d_offset(&pgdv, va), sizeof(p4dv))) {
		return -EFAULT;
	}
	if (p4d_none(p4dv) || p4d_bad(p4dv)) {
		return -ENOENT;
	}

	if (atmm_safe_read(&pudv, (void *)pud_offset(&p4dv, va), sizeof(pudv))) {
		return -EFAULT;
	}
	if (!pud_present(pudv)) {
		return -ENOENT;
	}
	if (pud_leaf(pudv)) {
		phys = PFN_PHYS(pud_pfn(pudv)) | (va & ~PUD_MASK);
		*pa = phys;
		return 0;
	}
	if (pud_bad(pudv)) {
		return -ENOENT;
	}

	if (atmm_safe_read(&pmdv, (void *)pmd_offset(&pudv, va), sizeof(pmdv))) {
		return -EFAULT;
	}
	if (!pmd_present(pmdv)) {
		return -ENOENT;
	}
	if (pmd_leaf(pmdv)) {
		phys = PFN_PHYS(pmd_pfn(pmdv)) | (va & ~PMD_MASK);
		*pa = phys;
		return 0;
	}
	if (pmd_bad(pmdv)) {
		return -ENOENT;
	}

	if (atmm_safe_read(&ptev,
			   (void *)pte_offset_kernel(&pmdv, va), sizeof(ptev))) {
		return -EFAULT;
	}
	if (!pte_present(ptev)) {
		return -ENOENT;
	}

	phys = page_to_phys(pte_page(ptev)) | (va & ~PAGE_MASK);
	*pa = phys;
	return 0;
}

/*
 * FST shares the ESR_ELx_FSC encoding, the level in bits [1:0] is
 * folded into the fault type
 */
static enum atmm_fault atmm_decode_fst(u32 fst)
{
	switch (fst) {
	case 0x00 ... 0x03:
	case 0x25:
	case 0x29:
		return ATMM_FAULT_ADDR_SIZE;
	case 0x04 ... 0x07:
	case 0x2b:
	case 0x2c:
		return ATMM_FAULT_TRANSLATION;
	case 0x08 ... 0x0b:
		return ATMM_FAULT_ACCESS_FLAG;
	case 0x0c ... 0x0f:
		return ATMM_FAULT_PERMISSION;
	case 0x10:
	case 0x11:
	case 0x13 ... 0x17:
		return ATMM_FAULT_SYNC_EXTERNAL;
	case 0x18:
	case 0x1b ... 0x1f:
		return ATMM_FAULT_SYNC_PARITY;
	case 0x21:
		return ATMM_FAULT_ALIGNMENT;
	case 0x30:
		return ATMM_FAULT_TLB_CONFLICT;
	case 0x31:
		return ATMM_FAULT_ATOMIC_UNSUPPORTED;
	}
	return ATMM_FAULT_UNKNOWN;
}

int atmm_translate_fault(pid_t pid, unsigned long va, unsigned long *pa,
			 enum atmm_fault *fault)
{
	struct pid *pid_struct;
	struct task_struct *task;
	struct mm_struct *mm;
	u64 ttbr0;
	u64 new_ttbr0;
	u64 par;
	unsigned long flags;
	unsigned long out;
	int ret;

	if (!pa) {
		return -EINVAL;
	}
	if (fault) {
		*fault = ATMM_FAULT_NONE;
	}

	pid_struct = find_get_pid(pid);
	if (!pid_struct) {
		return -ESRCH;
	}
	task = get_pid_task(pid_struct, PIDTYPE_PID);
	put_pid(pid_struct);
	if (!task) {
		return -ESRCH;
	}
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		return -ESRCH;
	}

	if (!mm->pgd) {
		mmput(mm);
		return -EINVAL;
	}

	local_irq_save(flags);
	ttbr0 = read_sysreg_s(SYS_TTBR0_EL1);
	new_ttbr0 = ((u64)ASID(mm) << 48) |
		    phys_to_ttbr(virt_to_phys(mm->pgd)) | (ttbr0 & 1ULL);
	dsb(ish);
	asm volatile("msr ttbr0_el1, %0" : : "r"(new_ttbr0));
	dsb(ish);
	isb();
	asm volatile("at s1e0r, %0" : : "r"(va));
	isb();
	par = read_sysreg_s(SYS_PAR_EL1);
	dsb(ish);
	asm volatile("msr ttbr0_el1, %0" : : "r"(ttbr0));
	dsb(ish);
	isb();
	local_irq_restore(flags);

	if (par & 1) {
		if (fault) {
			*fault = atmm_decode_fst((par >> 1) & ATMM_PAR_FST_MASK);
		}
		mmap_read_lock(mm);
		ret = atmm_soft_walk(mm, va, &out);
		mmap_read_unlock(mm);
		mmput(mm);
		if (ret) {
			return ret;
		}
	} else {
		out = (par & ATMM_PAR_PA_MASK) | (va & ATMM_PAGE_OFF_MASK);
		mmput(mm);
	}

	*pa = out;
	return 0;
}

int atmm_translate(pid_t pid, unsigned long va, unsigned long *pa)
{
	return atmm_translate_fault(pid, va, pa, NULL);
}
