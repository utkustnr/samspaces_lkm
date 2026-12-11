// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/bitops.h>
#include <linux/kernel.h>
#include <linux/printk.h>

#include "btf.h"
#include "ds_compat.h"
#include "type_info.h"

#define ds_layout_info(l, fmt, ...) \
	pr_info("[I] [%s] " fmt, (l)->module ? (l)->module : "samspaces_lkm", ##__VA_ARGS__)
#define ds_layout_warn(l, fmt, ...) \
	pr_warn("[W] [%s] " fmt, (l)->module ? (l)->module : "samspaces_lkm", ##__VA_ARGS__)

const char *ds_compat_state_name(u8 state)
{
	switch (state) {
	case DS_COMPAT_OK:
		return "ok";
	case DS_COMPAT_NO_TYPE:
		return "no-type";
	case DS_COMPAT_NO_MEMBER:
		return "no-member";
	case DS_COMPAT_DIFFERS:
		return "differs";
	case DS_COMPAT_UNVERIFIED:
		return "unverified";
	case DS_COMPAT_ANCHORED:
		return "anchored";
	case DS_COMPAT_VERIFIED:
		return "verified";
	case DS_COMPAT_MANUAL:
		return "manual";
	case DS_COMPAT_BUILD:
		return "build";
	default:
		return "?";
	}
}

/* the layout engine reads BTF through the type info reader */
static void ds_compat_layout_unverified(struct ds_compat_layout *l)
{
	unsigned int i;

	for (i = 0; i < l->nfields; i++) {
		l->fields[i].live = 0;
		l->fields[i].state = DS_COMPAT_UNVERIFIED;
	}
	for (i = 0; i < l->ntypes; i++) {
		l->types[i].live = 0;
		l->types[i].state = DS_COMPAT_UNVERIFIED;
	}
}

bool ds_compat_layout_init(struct ds_compat_layout *l)
{
	struct ti_resolver res = { .name_to_addr = ds_compat_sym };
	unsigned int ok = 0, missing = 0, differ = 0;
	unsigned int i;

	if (!l || !l->fields || !l->types)
		return false;

	ds_compat_layout_unverified(l);

	if (!ti_ready() && ti_init(&res)) {
		ds_layout_warn(l, "layout: type info refused to start, every offset is refused\n");
		return false;
	}
	if (!ti_btf_available())
		return ds_compat_layout_anchor(l);

	for (i = 0; i < l->nfields; i++) {
		struct ds_compat_field *f = &l->fields[i];
		u32 type_id, member_type, bit_off, bit_sz;

		if (ti_type_by_name(ti_base(), f->type, BIT(BTF_KIND_STRUCT),
				    &type_id)) {
			f->state = DS_COMPAT_NO_TYPE;
			missing++;
			continue;
		}
		if (ti_member_info(ti_base(), type_id, f->member, &member_type,
				   &bit_off, &bit_sz)) {
			f->state = DS_COMPAT_NO_MEMBER;
			missing++;
			continue;
		}

		f->live = bit_off / 8;
		/*
		 * a bitfield is the only width btf carries, everything else
		 * comes from the member's type through its typedefs
		 */
		if (!bit_sz && !ti_follow(ti_base(), member_type, &member_type))
			f->live_size = ti_type_size(ti_base(), member_type);
		else
			f->live_size = bit_sz / 8;
		f->state = DS_COMPAT_OK;
		if (f->build_size && f->live_size != f->build_size) {
			f->state = DS_COMPAT_DIFFERS;
			differ++;
		}
		ok++;
	}

	for (i = 0; i < l->ntypes; i++) {
		struct ds_compat_type *t = &l->types[i];
		u32 type_id;

		if (ti_type_by_name(ti_base(), t->name, BIT(BTF_KIND_STRUCT),
				    &type_id)) {
			t->state = DS_COMPAT_NO_TYPE;
			missing++;
			continue;
		}
		t->live = ti_type_size(ti_base(), type_id);
		if (!t->live) {
			t->state = DS_COMPAT_NO_TYPE;
			missing++;
			continue;
		}
		t->state = DS_COMPAT_OK;
	}

	ds_layout_info(l, "layout: BTF %u/%u fields live, %u not in BTF, %u differ\n",
		       ok, l->nfields, missing, differ);

	for (i = 0; i < l->nfields; i++) {
		struct ds_compat_field *f = &l->fields[i];

		if (f->state == DS_COMPAT_DIFFERS)
			ds_layout_warn(l, "%s.%s width %u, this build uses %u\n",
				       f->type, f->member, f->live_size,
				       f->build_size);
	}

	return !missing;
}

void ds_compat_layout_exit(void)
{
	ti_exit();
}

void ds_compat_layout_fallback(struct ds_compat_layout *l)
{
	unsigned int i;

	if (!l)
		return;

	for (i = 0; i < l->nfields; i++) {
		struct ds_compat_field *f = &l->fields[i];

		if (f->state == DS_COMPAT_OK || f->state == DS_COMPAT_VERIFIED ||
		    f->state == DS_COMPAT_ANCHORED || f->state == DS_COMPAT_BUILD ||
		    f->state == DS_COMPAT_MANUAL || f->state == DS_COMPAT_DIFFERS)
			continue;
		f->live = f->build;
		f->live_size = f->build_size;
		f->state = DS_COMPAT_BUILD;
		ds_layout_warn(l, "layout fallback: %s.%s uses build %u\n",
			       f->type, f->member, f->build);
	}
	for (i = 0; i < l->ntypes; i++) {
		struct ds_compat_type *t = &l->types[i];

		if (t->state == DS_COMPAT_OK || t->state == DS_COMPAT_VERIFIED ||
		    t->state == DS_COMPAT_ANCHORED || t->state == DS_COMPAT_BUILD ||
		    t->state == DS_COMPAT_MANUAL || t->state == DS_COMPAT_DIFFERS)
			continue;
		t->live = t->build;
		t->state = DS_COMPAT_BUILD;
		ds_layout_warn(l, "layout fallback: sizeof(%s) uses build %u\n",
			       t->name, t->build);
	}
}

void ds_compat_layout_force_build(struct ds_compat_layout *l)
{
	unsigned int i;

	if (!l)
		return;

	for (i = 0; i < l->nfields; i++) {
		l->fields[i].live = l->fields[i].build;
		l->fields[i].live_size = l->fields[i].build_size;
		l->fields[i].state = DS_COMPAT_BUILD;
	}
	for (i = 0; i < l->ntypes; i++) {
		l->types[i].live = l->types[i].build;
		l->types[i].state = DS_COMPAT_BUILD;
	}
	ds_layout_warn(l, "layout: forced to the build offsets for every field\n");
}

void ds_compat_layout_report(struct ds_compat_layout *l)
{
	unsigned int btf = 0, anchor = 0, manual = 0, build = 0, i;

	if (!l)
		return;

	for (i = 0; i < l->nfields; i++) {
		if (l->fields[i].state == DS_COMPAT_OK)
			btf++;
		else if (l->fields[i].state == DS_COMPAT_ANCHORED ||
			 l->fields[i].state == DS_COMPAT_VERIFIED)
			anchor++;
		else if (l->fields[i].state == DS_COMPAT_MANUAL)
			manual++;
		else if (l->fields[i].state == DS_COMPAT_BUILD)
			build++;
	}

	for (i = 0; i < l->ntypes; i++) {
		if (l->types[i].state == DS_COMPAT_DIFFERS)
			ds_layout_warn(l, "sizeof(struct %s) is %u in the running kernel, this build uses %u\n",
				       l->types[i].name, l->types[i].live,
				       l->types[i].build);
	}

	ds_layout_info(l, "layout: %u/%u offsets verified (%u btf, %u anchor, %u manual, %u build)\n",
		       btf + anchor + manual + build, l->nfields, btf, anchor,
		       manual, build);

	for (i = 0; i < l->nfields; i++) {
		const struct ds_compat_field *f = &l->fields[i];

		ds_layout_info(l, "layout: %s.%s %s live=%u build=%u\n",
			       f->type, f->member,
			       ds_compat_state_name(f->state),
			       f->live, f->build);
	}
	for (i = 0; i < l->ntypes; i++) {
		const struct ds_compat_type *t = &l->types[i];

		ds_layout_info(l, "layout: sizeof(%s) %s live=%u build=%u\n",
			       t->name, ds_compat_state_name(t->state),
			       t->live, t->build);
	}
}
