// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#ifndef SAMSPACES_LKM_NSOPS_H
#define SAMSPACES_LKM_NSOPS_H

#include <linux/types.h>
#include <linux/ns_common.h>
#include <linux/proc_ns.h>

const struct proc_ns_operations *samspaces_lkm_ns_ops_alias(const char *name, int type);

int samspaces_lkm_ns_ops_host_init(void);
struct ns_common *samspaces_lkm_ns_ops_host_pid_ns(void);
const struct proc_ns_operations *samspaces_lkm_ns_ops_host_pid(void);
const struct proc_ns_operations *samspaces_lkm_ns_ops_host_pid_for_children(void);

void samspaces_lkm_ns_neutralize(struct ns_common *ns, const struct proc_ns_operations *ops);

#define SAMSPACES_LKM_NS_LEAK_REFCOUNT 0x40000000

#endif
