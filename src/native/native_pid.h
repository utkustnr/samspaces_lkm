// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */
#ifndef SAMSPACES_LKM_NATIVE_PID_H
#define SAMSPACES_LKM_NATIVE_PID_H

struct pid_namespace;
struct user_namespace;

int samspaces_native_pidns_init(void);
void samspaces_native_pidns_exit(void);
struct pid_namespace *samspaces_native_create_pid_namespace(
	struct user_namespace *user_ns, struct pid_namespace *parent);
struct pid_namespace *samspaces_native_get_pid_ns(struct pid_namespace *ns);
void samspaces_native_put_pid_ns(struct pid_namespace *ns);

#endif
