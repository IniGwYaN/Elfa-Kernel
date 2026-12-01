/* SPDX-License-Identifier: GPL-2.0 */
/*
 * MGLRU-bootported page table walker (mm_walk_ops framework, from 5.15).
 * Kept separate from the legacy mm/pagewalk.c to avoid symbol collisions.
 */
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/sched.h>
#include <linux/hugetlb.h>
#include <linux/pagewalk.h>

static int walk_pte_range_inner(pte_t *pte, unsigned long addr,
				unsigned long end, struct lrugen_mm_walk *walk)
{
	const struct mm_walk_ops *ops = walk->ops;

	for (;;) {
		int err = ops->pte_entry(pte, addr, addr + PAGE_SIZE, walk);
		if (err)
			return err;
		if (addr >= end - PAGE_SIZE)
			break;
		addr += PAGE_SIZE;
		pte++;
	}
	return 0;
}

static int walk_pte_range(pmd_t *pmd, unsigned long addr, unsigned long end,
			  struct lrugen_mm_walk *walk)
{
	pte_t *pte;
	int err = 0;
	spinlock_t *ptl;

	if (walk->no_vma) {
		pte = pte_offset_map(pmd, addr);
		if (!pte)
			return -EINVAL;
		err = walk_pte_range_inner(pte, addr, end, walk);
		pte_unmap(pte);
		return err;
	}

	if (walk->ops->pte_entry) {
		pte = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
		err = walk_pte_range_inner(pte, addr, end, walk);
		pte_unmap_unlock(pte, ptl);
	}
	return err;
}

static int walk_pmd_range(pud_t *pud, unsigned long addr, unsigned long end,
			  struct lrugen_mm_walk *walk)
{
	pmd_t *pmd;
	unsigned long next;
	int err = 0;

	pmd = pmd_offset(pud, addr);
	do {
		next = pmd_addr_end(addr, end);
		if (pmd_none(*pmd) || !walk->vma) {
			if (walk->ops->pte_hole && (pmd_none(*pmd) ||
			    walk->vma == NULL))
				err = walk->ops->pte_hole(addr, next, 3, walk);
			if (err)
				break;
			continue;
		}
		if (walk->ops->pmd_entry) {
			err = walk->ops->pmd_entry(pmd, addr, next, walk);
			if (err)
				break;
			continue;
		}
		if (pmd_leaf(*pmd)) {
			if (walk->ops->pmd_entry)
				err = walk->ops->pmd_entry(pmd, addr, next, walk);
			else if (walk->ops->pte_hole)
				err = walk->ops->pte_hole(addr, next, 3, walk);
			if (err)
				break;
			continue;
		}
		err = walk_pte_range(pmd, addr, next, walk);
		if (err)
			break;
	} while (pmd++, addr = next, addr != end);

	return err;
}

static int walk_pud_range(p4d_t *p4d, unsigned long addr, unsigned long end,
			  struct lrugen_mm_walk *walk)
{
	pud_t *pud;
	unsigned long next;
	int err = 0;

	pud = pud_offset(p4d, addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_none(*pud) || !walk->vma) {
			if (walk->ops->pte_hole && (pud_none(*pud) ||
			    walk->vma == NULL))
				err = walk->ops->pte_hole(addr, next, 2, walk);
			if (err)
				break;
			continue;
		}
		if (walk->ops->pud_entry) {
			err = walk->ops->pud_entry(pud, addr, next, walk);
			if (err)
				break;
			continue;
		}
		if (pud_leaf(*pud)) {
			if (walk->ops->pud_entry)
				err = walk->ops->pud_entry(pud, addr, next, walk);
			else if (walk->ops->pte_hole)
				err = walk->ops->pte_hole(addr, next, 2, walk);
			if (err)
				break;
			continue;
		}
		err = walk_pmd_range(pud, addr, next, walk);
		if (err)
			break;
	} while (pud++, addr = next, addr != end);

	return err;
}

static int walk_p4d_range(pgd_t *pgd, unsigned long addr, unsigned long end,
			  struct lrugen_mm_walk *walk)
{
	p4d_t *p4d;
	unsigned long next;
	int err = 0;

	p4d = p4d_offset(pgd, addr);
	do {
		next = p4d_addr_end(addr, end);
		if (p4d_none(*p4d) || !walk->vma) {
			if (walk->ops->pte_hole && (p4d_none(*p4d) ||
			    walk->vma == NULL))
				err = walk->ops->pte_hole(addr, next, 1, walk);
			if (err)
				break;
			continue;
		}
		if (walk->ops->p4d_entry) {
			err = walk->ops->p4d_entry(p4d, addr, next, walk);
			if (err)
				break;
			continue;
		}
		if (p4d_leaf(*p4d)) {
			if (walk->ops->p4d_entry)
				err = walk->ops->p4d_entry(p4d, addr, next, walk);
			else if (walk->ops->pte_hole)
				err = walk->ops->pte_hole(addr, next, 1, walk);
			if (err)
				break;
			continue;
		}
		err = walk_pud_range(p4d, addr, next, walk);
		if (err)
			break;
	} while (p4d++, addr = next, addr != end);

	return err;
}

static int walk_pgd_range(unsigned long addr, unsigned long end,
			  struct lrugen_mm_walk *walk)
{
	pgd_t *pgd;
	unsigned long next;
	int err = 0;

	pgd = pgd_offset(walk->mm, addr);
	do {
		next = pgd_addr_end(addr, end);
		if (pgd_none(*pgd) || !walk->vma) {
			if (walk->ops->pte_hole && (pgd_none(*pgd) ||
			    walk->vma == NULL))
				err = walk->ops->pte_hole(addr, next, 0, walk);
			if (err)
				break;
			continue;
		}
		if (walk->ops->pgd_entry) {
			err = walk->ops->pgd_entry(pgd, addr, next, walk);
			if (err)
				break;
			continue;
		}
		err = walk_p4d_range(pgd, addr, next, walk);
		if (err)
			break;
	} while (pgd++, addr = next, addr != end);

	return err;
}

static int walk_hugetlb_range_mglru(unsigned long addr, unsigned long end,
				    struct lrugen_mm_walk *walk)
{
	struct vm_area_struct *vma = walk->vma;
	struct hstate *h = hstate_vma(vma);
	unsigned long next;
	unsigned long hmask = huge_page_mask(h);
	pte_t *pte;
	int err = 0;

	do {
		next = hugetlb_entry_end(h, addr, end);
		pte = huge_pte_offset(walk->mm, addr & hmask);

		if (pte)
			err = walk->ops->hugetlb_entry(pte, hmask, addr, next, walk);
		else if (walk->ops->pte_hole)
			err = walk->ops->pte_hole(addr, next, -1, walk);

		if (err)
			break;
	} while (addr = next, addr != end);

	return err;
}

static int walk_page_range_test(unsigned long start, unsigned long end,
				struct lrugen_mm_walk *walk)
{
	const struct mm_walk_ops *ops = walk->ops;
	int err;

	if (!ops->test_walk)
		return 0;
	err = ops->test_walk(start, end, walk);
	if (err > 0)
		return 1;	/* skip this vma */
	if (err < 0)
		return err;	/* abort the walk */
	return 0;
}

static int __walk_page_range_mglru(unsigned long start, unsigned long end,
				   struct lrugen_mm_walk *walk)
{
	int err = 0;
	struct vm_area_struct *vma = walk->vma;

	if (vma && is_vm_hugetlb_page(vma)) {
		if (walk->ops->hugetlb_entry)
			err = walk_hugetlb_range_mglru(start, end, walk);
	} else {
		err = walk_pgd_range(start, end, walk);
	}

	return err;
}

int lrugen_walk_page_range(struct mm_struct *mm, unsigned long start,
		    unsigned long end, const struct mm_walk_ops *ops,
		    void *private)
{
	int err = 0;
	unsigned long next;
	struct vm_area_struct *vma;
	struct lrugen_mm_walk walk = {
		.ops		= ops,
		.mm		= mm,
		.private	= private,
	};

	if (start >= end)
		return -EINVAL;

	if (!mm)
		return -EINVAL;

	VM_BUG_ON_MM(!rwsem_is_locked(&mm->mmap_sem), mm);

	vma = find_vma(mm, start);
	do {
		if (!vma) {	/* after the last vma */
			walk.vma = NULL;
			next = end;
		} else if (start < vma->vm_start) {	/* outside vma */
			walk.vma = NULL;
			next = min(end, vma->vm_start);
		} else {	/* inside vma */
			walk.vma = vma;
			next = min(end, vma->vm_end);
			vma = vma->vm_next;

			if (ops->pre_vma) {
				err = ops->pre_vma(start, next, &walk);
				if (err)
					break;
			}

			err = walk_page_range_test(start, next, &walk);
			if (err > 0) {
				/* skip this vma */
				if (ops->post_vma)
					ops->post_vma(&walk);
				continue;
			}
			if (err < 0)
				break;
		}
		if (walk.vma || walk.ops->pte_hole)
			err = __walk_page_range_mglru(start, next, &walk);
		if (err)
			break;
		if (ops->post_vma && walk.vma)
			ops->post_vma(&walk);
	} while (start = next, start < end);

	return err;
}

int walk_page_range_novma(struct mm_struct *mm, unsigned long start,
			  unsigned long end, const struct mm_walk_ops *ops,
			  pgd_t *pgd, void *private)
{
	struct lrugen_mm_walk walk = {
		.ops		= ops,
		.mm		= mm,
		.pgd		= pgd,
		.no_vma		= true,
		.private	= private,
	};

	walk_pgd_range(start, end, &walk);
	return 0;
}

int lrugen_walk_page_vma(struct vm_area_struct *vma, const struct mm_walk_ops *ops,
		  void *private)
{
	struct lrugen_mm_walk walk = {
		.ops		= ops,
		.mm		= vma->vm_mm,
		.vma		= vma,
		.private	= private,
	};
	unsigned long start = vma->vm_start;
	unsigned long end = vma->vm_end;
	int err;

	if (ops->pre_vma) {
		err = ops->pre_vma(start, end, &walk);
		if (err)
			return err;
	}
	err = walk_page_range_test(start, end, &walk);
	if (err)
		return err;
	err = __walk_page_range_mglru(start, end, &walk);
	if (ops->post_vma)
		ops->post_vma(&walk);
	return err;
}
