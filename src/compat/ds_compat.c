// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "core.h"
#include "hint.h"
#include "ds_compat.h"
#include "hk_patch.h"

#define DS_COMPAT_NONGKI_SCAN_BACK	(8UL * 1024 * 1024)
#define DS_COMPAT_NONGKI_SCAN_FWD	(8UL * 1024 * 1024)

static const char *ds_compat_module = "samspaces_lkm";
static const char *ds_compat_own_prefix = "";

#define ds_compat_info(fmt, ...)                                               \
	pr_info("[I] [%s] " fmt, ds_compat_module, ##__VA_ARGS__)
#define ds_compat_warn(fmt, ...)                                               \
	pr_warn("[W] [%s] " fmt, ds_compat_module, ##__VA_ARGS__)

int ds_compat_init(const char *module, const char *own_prefix)
{
	if (module)
		ds_compat_module = module;
	if (own_prefix)
		ds_compat_own_prefix = own_prefix;

	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		enum kallrecon_fail reason = kallrecon_fail_reason();

		if (reason == KALLRECON_NO_OFFSETS ||
		    (reason == KALLRECON_OK && !kloffs_addr && kltable_addr)) {
			struct kallrecon_hint hint = {
				.scan_back = DS_COMPAT_NONGKI_SCAN_BACK,
				.scan_fwd = DS_COMPAT_NONGKI_SCAN_FWD,
			};

			ds_compat_warn("kallsyms default scan failed (reason=%d), suspect non-GKI kernel, widening scan window to 8MiB\n",
				       reason);
			kallrecon_supply(&hint);
			kallrecon_retry();
		}
	}
	if (!klnum_val || !kallrecon_klp) {
		ds_compat_warn("kallsyms recovery failed, nothing can be resolved\n");
		return -ENODATA;
	}

	ds_compat_info("kallsyms recovered, klnum=%u\n", klnum_val);
	return 0;
}

__nocfi noinline unsigned long ds_compat_sym(const char *name)
{
	unsigned long addr;

	if (!name || !kallrecon_klp)
		return 0;

	addr = kallrecon_klp(name);
	/*
	 * kallrecon_klp is the kernel's own kallsyms_lookup_name. a kernel that
	 * hides an address from it, _text being the image base, still has the
	 * symbol in its table, so the library's own walk answers that case
	 */
	if (!addr)
		addr = kallsyms_name_to_addr(name);
	/*
	 * the shims in a module are defined under the kernel's own names, and the
	 * lookup searches the module tables too, so a kernel that does not carry the
	 * name hands back the shim instead. that is not the kernel symbol: a shim
	 * whose body calls the resolved pointer calls itself. a wrapper carries the
	 * module prefix and is the one kind of symbol that is expected here
	 */
	if (addr && within_module(addr, THIS_MODULE) && ds_compat_own_prefix[0] &&
	    strncmp(name, ds_compat_own_prefix, strlen(ds_compat_own_prefix)))
		return 0;
	return addr;
}

int ds_compat_bind(const struct ds_compat_sym *tab, unsigned int count)
{
	unsigned int i, missing = 0;

	for (i = 0; i < count; i++) {
		unsigned long addr = ds_compat_sym(tab[i].name);

		*tab[i].slot = (void *)addr;
		if (!addr)
			missing++;
	}
	if (!missing)
		return 0;

	/*
	 * a name the kernel does not carry is the only way an entry stays empty,
	 * the features that need one stay off and the names are what says which
	 */
	ds_compat_info("%u/%u kernel symbols absent:", missing, count);
	for (i = 0; i < count; i++) {
		if (!*tab[i].slot)
			pr_cont(" %s", tab[i].name);
	}
	pr_cont("\n");
	return missing;
}

int ds_compat_write(void *dst, unsigned long val)
{
	/*
	 * one entry for data writes: the kernel fixmap slot first then the library
	 * slot and the caller hears about it when neither lands
	 */
	struct hk_write w = { .nofault = true, .verify = true };
	int ret;

	w.slot = HK_SLOT_KERNEL;
	ret = hk_write_run(dst, &val, sizeof(val), &w);
	if (!ret)
		return 0;

	w.slot = HK_SLOT_LIBRARY;
	return hk_write_run(dst, &val, sizeof(val), &w);
}
