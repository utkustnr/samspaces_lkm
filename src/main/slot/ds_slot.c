// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <linux/nsproxy.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/reboot.h>
#include <linux/string.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include <linux/uaccess.h>
#include <linux/capability.h>
#include <linux/user_namespace.h>

#include "ds.h"
#include "ds_caps.h"
#include "ds_ksym.h"
#include "ds_ipcns.h"
#include "ds_pidns.h"
#include "ds_slot.h"
#include "ds_ipc_compat.h"
#include "ipc_mqueue_compat.h"
#include "sc.h"
#include "hk_patch.h"
#include "ds_hook.h"

/* 6.18 builds with -Wmissing-prototypes */
struct samspaces_lkm_clone_ctx;
__nocfi noinline int samspaces_lkm_clone_ctx_enter(unsigned long flags, struct samspaces_lkm_clone_ctx *ctx);
__nocfi noinline void samspaces_lkm_clone_ctx_leave(struct samspaces_lkm_clone_ctx *ctx);
SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_free_nsproxy_wrap(struct nsproxy *ns);
SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_exit_ns_wrap(struct task_struct *p);
SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_do_exit_wrap(long code);
SAMSPACES_LKM_ENTRY __nocfi noinline pid_t samspaces_lkm_kernel_clone_wrap(struct kernel_clone_args *kargs);
SAMSPACES_LKM_ENTRY __nocfi noinline struct nsproxy *samspaces_lkm_cnn_wrap(unsigned long flags, struct task_struct *tsk, struct user_namespace *user_ns, struct fs_struct *fs);
SAMSPACES_LKM_ENTRY __nocfi noinline int samspaces_lkm_cn_wrap(unsigned long flags, struct task_struct *tsk);

typedef long (*samspaces_lkm_syscall_fn)(const struct pt_regs *regs);

asmlinkage long __arm64_sys_mq_open(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_unlink(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedsend(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedreceive(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_notify(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_getsetattr(const struct pt_regs *regs);

asmlinkage long __arm64_sys_msgget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgrcv(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgsnd(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semtimedop(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semop(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmat(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmdt(const struct pt_regs *regs);

/* 32 bit entry points, the ones arch/arm64/kernel/sys32.c names in the table */
#ifdef CONFIG_COMPAT
asmlinkage long __arm64_compat_sys_mq_open(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_mq_notify(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_mq_getsetattr(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_msgctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_msgrcv(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_msgsnd(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_semctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_shmctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_shmat(const struct pt_regs *regs);
#endif

#ifdef CONFIG_COMPAT_32BIT_TIME
asmlinkage long __arm64_sys_mq_timedsend_time32(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedreceive_time32(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semtimedop_time32(const struct pt_regs *regs);
#endif

static bool samspaces_lkm_world_task(struct task_struct *t)
{
	struct nsproxy *nsp;

	if (!t)
		return false;
	if (samspaces_lkm_pidns_is_ours(task_active_pid_ns(t)))
		return true;

	nsp = samspaces_lkm_task_nsproxy(t);
	if (!nsp)
		return false;
	if (samspaces_lkm_pidns_is_ours(samspaces_lkm_nsproxy_pid_ns_for_children(nsp)))
		return true;

	{
		struct ipc_namespace *ins = samspaces_lkm_nsproxy_ipc_ns(nsp);

		if (ins && !samspaces_lkm_ipcns_is_host(ins) &&
		    samspaces_lkm_ipcns_is_ours(ins))
			return true;
	}
	return false;
}

static bool samspaces_lkm_is_droidspaces(void)
{
	struct mm_struct *mm;
	struct file *exe_file;
	bool match = false;

	if (samspaces_lkm_task_flags(current) & PF_KTHREAD)
		return false;
	mm = samspaces_lkm_task_mm(current);
	if (!mm)
		return false;
	if (strncmp(samspaces_lkm_task_comm(current), "droidspaces", 11) != 0 &&
	    strcmp(samspaces_lkm_task_comm(current), "[ds-monitor]") != 0)
		return false;

	rcu_read_lock();
	exe_file = rcu_dereference(mm->exe_file);
	if (exe_file && exe_file->f_path.dentry) {
		const char *exe = exe_file->f_path.dentry->d_name.name;

		match = exe && strstr(exe, "droidspaces") != NULL;
	}
	rcu_read_unlock();
	return match;
}

static bool samspaces_lkm_gate_enabled;
module_param_named(gate, samspaces_lkm_gate_enabled, bool, 0444);
MODULE_PARM_DESC(gate,
	"1 = only serve the droidspaces world (host keeps stock EINVAL/ENOSYS); 0 = full/complete (default)");

static bool samspaces_lkm_gate_allow(void)
{
	if (!samspaces_lkm_gate_enabled)
		return true;
	return samspaces_lkm_world_task(current) || samspaces_lkm_is_droidspaces();
}

/*
 * One row per syscall the module serves. The 64 bit and the 32 bit table are
 * both patched from this list, so the two sides cannot drift apart. nr is the
 * build's asm/unistd.h number, nr32 is the arm EABI number from
 * arch/arm64/include/asm/unistd32.h (same on 5.10 through 6.12), and sym32 is
 * the entry point the kernel itself puts in compat_sys_call_table, see
 * arch/arm64/kernel/sys32.c. Following the kernel keeps the 32 bit ABI on the
 * old/compat/time32 variants it expects.
 */
#define SAMSPACES_LKM_IPC_ROWS(X, X32)						\
	X(mq_open, __NR_mq_open, 274, compat_sys_mq_open, 1)			\
	X(mq_unlink, __NR_mq_unlink, 275, sys_mq_unlink, 1)			\
	X32(mq_timedsend, __NR_mq_timedsend, 276, sys_mq_timedsend_time32, 1)	\
	X32(mq_timedreceive, __NR_mq_timedreceive, 277,				\
	    sys_mq_timedreceive_time32, 1)					\
	X(mq_notify, __NR_mq_notify, 278, compat_sys_mq_notify, 1)		\
	X(mq_getsetattr, __NR_mq_getsetattr, 279, compat_sys_mq_getsetattr, 1)	\
	X(msgget, __NR_msgget, 303, sys_msgget, 0)				\
	X(msgctl, __NR_msgctl, 304, compat_sys_old_msgctl, 0)			\
	X(msgrcv, __NR_msgrcv, 302, compat_sys_msgrcv, 0)			\
	X(msgsnd, __NR_msgsnd, 301, compat_sys_msgsnd, 0)			\
	X(semget, __NR_semget, 299, sys_semget, 0)				\
	X(semctl, __NR_semctl, 300, compat_sys_old_semctl, 0)			\
	X32(semtimedop, __NR_semtimedop, 312, sys_semtimedop_time32, 0)		\
	X(semop, __NR_semop, 298, sys_semop, 0)					\
	X(shmget, __NR_shmget, 307, sys_shmget, 0)				\
	X(shmctl, __NR_shmctl, 308, compat_sys_old_shmctl, 0)			\
	X(shmat, __NR_shmat, 305, compat_sys_shmat, 0)				\
	X(shmdt, __NR_shmdt, 306, sys_shmdt, 0)

static __nocfi noinline long samspaces_lkm_ipc_orig_call(samspaces_lkm_syscall_fn *orig,
				    const struct pt_regs *regs)
{
	samspaces_lkm_syscall_fn fn = orig ? READ_ONCE(*orig) : NULL;
	long ret;

	if (!fn)
		return -ENOSYS;
	ret = fn(regs);
	asm volatile("" : "+r"(ret) : : "memory");
	return ret;
}

/*
 * gate=0 serves everyone, gate=1 only our world, everything else keeps what the
 * kernel had in the slot (ENOSYS on a kernel without the feature).
 */
#define SAMSPACES_LKM_IPC_THUNK(name)						\
	static samspaces_lkm_syscall_fn samspaces_lkm_orig_##name;			\
	static SAMSPACES_LKM_ENTRY long samspaces_lkm_thunk_##name(const struct pt_regs *regs) \
	{									\
		if (samspaces_lkm_gate_allow())					\
			return __arm64_sys_##name(regs);			\
		return samspaces_lkm_ipc_orig_call(&samspaces_lkm_orig_##name, regs);	\
	}

/*
 * The 32 bit table gets its own thunk per syscall, it has to fall back to the
 * original 32 bit entry and not to the 64 bit one.
 */
#ifdef CONFIG_COMPAT
#define SAMSPACES_LKM_IPC_THUNK32(name, sym32)					\
	static samspaces_lkm_syscall_fn samspaces_lkm_orig32_##name;			\
	static SAMSPACES_LKM_ENTRY long samspaces_lkm_thunk32_##name(const struct pt_regs *regs) \
	{									\
		if (samspaces_lkm_gate_allow())					\
			return __arm64_##sym32(regs);				\
		return samspaces_lkm_ipc_orig_call(&samspaces_lkm_orig32_##name, regs);	\
	}
#else
#define SAMSPACES_LKM_IPC_THUNK32(name, sym32)
#endif

#define SAMSPACES_LKM_IPC_DECL(name, nr, nr32, sym32, mq)				\
	SAMSPACES_LKM_IPC_THUNK(name)						\
	SAMSPACES_LKM_IPC_THUNK32(name, sym32)

/*
 * mq_timedsend, mq_timedreceive and semtimedop take a 32 bit timespec, their
 * entry points only exist with both CONFIG_COMPAT and CONFIG_COMPAT_32BIT_TIME.
 */
#if defined(CONFIG_COMPAT) && defined(CONFIG_COMPAT_32BIT_TIME)
#define SAMSPACES_LKM_IPC_DECL32(name, nr, nr32, sym32, mq)				\
	SAMSPACES_LKM_IPC_DECL(name, nr, nr32, sym32, mq)
#else
#define SAMSPACES_LKM_IPC_DECL32(name, nr, nr32, sym32, mq)				\
	SAMSPACES_LKM_IPC_THUNK(name)
#endif

SAMSPACES_LKM_IPC_ROWS(SAMSPACES_LKM_IPC_DECL, SAMSPACES_LKM_IPC_DECL32)

struct samspaces_lkm_ipc_slot {
	int nr;
	int nr32;			/* 0: no 32 bit entry for this syscall */
	samspaces_lkm_syscall_fn fn;
	samspaces_lkm_syscall_fn fn32;	/* NULL when nr32 is 0 */
	samspaces_lkm_syscall_fn *orig;
	samspaces_lkm_syscall_fn *orig32;
	const char *name;
	const char *name32;
	bool needs_mqueue;
};

#ifdef CONFIG_COMPAT
#define SAMSPACES_LKM_IPC_ROW(name, nr, nr32, sym32, mq)				\
	{ nr, nr32, samspaces_lkm_thunk_##name, samspaces_lkm_thunk32_##name,		\
	  &samspaces_lkm_orig_##name, &samspaces_lkm_orig32_##name, #name, #sym32, mq },
#else
#define SAMSPACES_LKM_IPC_ROW(name, nr, nr32, sym32, mq)				\
	{ nr, 0, samspaces_lkm_thunk_##name, NULL,					\
	  &samspaces_lkm_orig_##name, NULL, #name, NULL, mq },
#endif

#define SAMSPACES_LKM_IPC_ROW_NOC32(name, nr, mq)					\
	{ nr, 0, samspaces_lkm_thunk_##name, NULL,					\
	  &samspaces_lkm_orig_##name, NULL, #name, NULL, mq },

#define SAMSPACES_LKM_IPC_ENTRY(name, nr, nr32, sym32, mq)				\
	SAMSPACES_LKM_IPC_ROW(name, nr, nr32, sym32, mq)

#if defined(CONFIG_COMPAT) && defined(CONFIG_COMPAT_32BIT_TIME)
#define SAMSPACES_LKM_IPC_ENTRY32(name, nr, nr32, sym32, mq)			\
	SAMSPACES_LKM_IPC_ROW(name, nr, nr32, sym32, mq)
#else
#define SAMSPACES_LKM_IPC_ENTRY32(name, nr, nr32, sym32, mq)			\
	SAMSPACES_LKM_IPC_ROW_NOC32(name, nr, mq)
#endif

static const struct samspaces_lkm_ipc_slot samspaces_lkm_ipc_slots[] = {
	SAMSPACES_LKM_IPC_ROWS(SAMSPACES_LKM_IPC_ENTRY, SAMSPACES_LKM_IPC_ENTRY32)
};

static bool samspaces_lkm_ipc_patched[ARRAY_SIZE(samspaces_lkm_ipc_slots)];
static bool samspaces_lkm_ipc32_patched[ARRAY_SIZE(samspaces_lkm_ipc_slots)];

#ifdef CONFIG_COMPAT
/* Y2038 time64 32-bit arm EABI syscalls map directly to the 64-bit entries */
struct samspaces_lkm_ipc_t64_slot {
	int nr32;
	samspaces_lkm_syscall_fn fn;
	const char *name;
	bool needs_mqueue;
};

static const struct samspaces_lkm_ipc_t64_slot samspaces_lkm_ipc_t64_slots[] = {
	{ 418, samspaces_lkm_thunk_mq_timedsend, "mq_timedsend_time64", true },
	{ 419, samspaces_lkm_thunk_mq_timedreceive, "mq_timedreceive_time64", true },
	{ 420, samspaces_lkm_thunk_semtimedop, "semtimedop_time64", false },
};

static bool samspaces_lkm_ipc32_t64_patched[ARRAY_SIZE(samspaces_lkm_ipc_t64_slots)];
#endif

static bool samspaces_lkm_skip_sysvipc;
static bool samspaces_lkm_no_fake_ns;

/* both tables patched at runtime, 18 syscalls plus unshare/reboot */
#define SAMSPACES_LKM_SLOT_SAVE_MAX 64

struct samspaces_lkm_slot_save {
	unsigned long *tab;
	int nr;
	unsigned long orig;
};

static unsigned long *samspaces_lkm_sys_call_table;
static unsigned long *samspaces_lkm_compat_sys_call_table;
static struct samspaces_lkm_slot_save samspaces_lkm_slot_saves[SAMSPACES_LKM_SLOT_SAVE_MAX];
static int samspaces_lkm_slot_save_cnt;
static bool samspaces_lkm_table_ro;

#define SAMSPACES_LKM_NI_MAX 512
#define SAMSPACES_LKM_IPC_KP_MAX (ARRAY_SIZE(samspaces_lkm_ipc_slots) * 2 + 4)

static struct ds_hook samspaces_lkm_ipc_kp_hooks[SAMSPACES_LKM_IPC_KP_MAX];
static unsigned long samspaces_lkm_ipc_kp_addrs[SAMSPACES_LKM_IPC_KP_MAX];
static int samspaces_lkm_ipc_kp_cnt;
static samspaces_lkm_syscall_fn samspaces_lkm_ni_tab64[SAMSPACES_LKM_NI_MAX];
#ifdef CONFIG_COMPAT
static samspaces_lkm_syscall_fn samspaces_lkm_ni_tab32[SAMSPACES_LKM_NI_MAX];
#endif

static int samspaces_lkm_ni_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *sregs = (const struct pt_regs *)regs->regs[0];
	samspaces_lkm_syscall_fn fn;
	int scno;

	(void)p;
	if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE))
		return 0;
	if (!samspaces_lkm_task_mm(current) || sregs != task_pt_regs(current))
		return 0;
	scno = sregs->syscallno;
	if (scno < 0 || scno >= SAMSPACES_LKM_NI_MAX)
		return 0;
#ifdef CONFIG_COMPAT
	if (is_compat_task())
		fn = READ_ONCE(samspaces_lkm_ni_tab32[scno]);
	else
#endif
		fn = READ_ONCE(samspaces_lkm_ni_tab64[scno]);
	if (!fn)
		return 0;
	hk_regs_redirect(regs, (unsigned long)fn);
	return 1;
}

static unsigned long samspaces_lkm_unwrap_stub(unsigned long addr)
{
	unsigned long cur = addr;
	int i;

	for (i = 0; i < 8 && hk_insn_addr_ok(cur); i++) {
		u32 insn = 0;
		unsigned long next;

		if (sc_safe_read(&insn, (const void *)cur, sizeof(insn)))
			return addr;
		if (hk_insn_is_bti(insn)) {
			cur += 4;
			continue;
		}
		if ((insn & 0xFC000000u) != 0x14000000u)
			return addr;
		next = (unsigned long)((s64)cur +
				       ((s64)(s32)((insn & 0x03FFFFFFu) << 6) >> 4));
		if (!hk_insn_addr_ok(next))
			return addr;
		addr = next;
		cur = next;
	}
	return addr;
}

static int samspaces_lkm_ipc_kprobe_attach(unsigned long addr, const char *label)
{
	int i, ret;

	if (!addr || !hk_insn_addr_ok(addr))
		return -EINVAL;
	for (i = 0; i < samspaces_lkm_ipc_kp_cnt; i++) {
		if (samspaces_lkm_ipc_kp_addrs[i] == addr)
			return 0;
	}
	if (samspaces_lkm_ipc_kp_cnt >= (int)SAMSPACES_LKM_IPC_KP_MAX)
		return -ENOSPC;
	ret = ds_hook_install_kprobe_at(
		&samspaces_lkm_ipc_kp_hooks[samspaces_lkm_ipc_kp_cnt], label, addr,
		NULL, samspaces_lkm_ni_kp_pre, DS_HOOK_GUARD_CALLER, NULL);
	if (ret)
		return ret;
	samspaces_lkm_ipc_kp_addrs[samspaces_lkm_ipc_kp_cnt++] = addr;
	return 0;
}

static int samspaces_lkm_slot_patch(unsigned long *tab, int nr, unsigned long fn,
				unsigned long *orig_out)
{
	int i, ret;

	if (!tab || nr < 0)
		return -EINVAL;
	if (samspaces_lkm_slot_save_cnt >= SAMSPACES_LKM_SLOT_SAVE_MAX)
		return -ENOSPC;
	for (i = 0; i < samspaces_lkm_slot_save_cnt; i++)
		if (samspaces_lkm_slot_saves[i].tab == tab &&
		    samspaces_lkm_slot_saves[i].nr == nr)
			return -EEXIST;

	samspaces_lkm_slot_saves[samspaces_lkm_slot_save_cnt].tab = tab;
	samspaces_lkm_slot_saves[samspaces_lkm_slot_save_cnt].nr = nr;
	samspaces_lkm_slot_saves[samspaces_lkm_slot_save_cnt].orig = tab[nr];
	if (orig_out)
		WRITE_ONCE(*orig_out, tab[nr]);
	smp_wmb();
	samspaces_lkm_slot_save_cnt++;

	ret = samspaces_lkm_patch_write(&tab[nr], fn);
	if (ret) {
		samspaces_lkm_slot_save_cnt--;
		if (orig_out)
			WRITE_ONCE(*orig_out, 0);
	}
	return ret;
}

static void samspaces_lkm_slot_unpatch(unsigned long *tab, int nr)
{
	int i;

	if (!tab)
		return;
	for (i = 0; i < samspaces_lkm_slot_save_cnt; i++) {
		if (samspaces_lkm_slot_saves[i].tab != tab ||
		    samspaces_lkm_slot_saves[i].nr != nr)
			continue;
		(void)samspaces_lkm_patch_write(&tab[nr], samspaces_lkm_slot_saves[i].orig);
		samspaces_lkm_slot_saves[i] =
			samspaces_lkm_slot_saves[--samspaces_lkm_slot_save_cnt];
		return;
	}
}

static int samspaces_lkm_ipc_attach(unsigned long *tab, int nr, unsigned long fn,
				samspaces_lkm_syscall_fn *orig, const char *name)
{
	char sym[64] = "?";
	unsigned long cur = 0;

	if (!tab || sc_safe_read(&cur, &tab[nr], sizeof(cur))) {
		samspaces_lkm_warn("cannot read %s slot %d\n", name, nr);
		return -EIO;
	}
	if (sym_name_at(cur, sym, sizeof(sym)) < 0)
		snprintf(sym, sizeof(sym), "0x%lx", cur);

	if (samspaces_lkm_slot_patch(tab, nr, fn, (unsigned long *)orig)) {
		samspaces_lkm_warn("cannot patch %s slot %d\n", name, nr);
		return -EIO;
	}

	samspaces_lkm_dbg("ipc slot %d (%s) 0x%lx[%s] -> ours\n", nr, name, cur,
		      sym);
	return 0;
}

/*
 * a row is wired only by the owner of its feature. SysV is the case with a
 * twist: the module steps aside only when the running kernel serves the whole
 * stack, because a kernel whose SysV runs against its own ipc namespaces cannot
 * isolate a container the module put in a namespace of its own
 */
static bool samspaces_lkm_ipc_row_skipped(const struct samspaces_lkm_ipc_slot *s)
{
	if (s->needs_mqueue)
		return !samspaces_lkm_mqueue_ready();
	return samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_KERNEL &&
	       samspaces_lkm_caps.ipc_ns.owner == SAMSPACES_LKM_KERNEL;
}

static const char *samspaces_lkm_ipc_row_reason(const struct samspaces_lkm_ipc_slot *s)
{
	return s->needs_mqueue ? samspaces_lkm_caps.posix_mqueue.reason
			       : samspaces_lkm_caps.sysvipc.reason;
}

static void samspaces_lkm_slot_patch_ipc_compat(void)
{
	int patched = 0, i;

	if (!samspaces_lkm_compat_sys_call_table)
		return;

	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_ipc_slots); i++) {
		const struct samspaces_lkm_ipc_slot *s = &samspaces_lkm_ipc_slots[i];

		if (!s->nr32 || !s->fn32) {
			samspaces_lkm_info("compat ipc %s: no 32 bit entry on this kernel\n",
				       s->name);
			continue;
		}
		if (samspaces_lkm_ipc_row_skipped(s)) {
			samspaces_lkm_dbg("skip compat %s: %s\n", s->name,
				      samspaces_lkm_ipc_row_reason(s));
			continue;
		}
		if (!samspaces_lkm_table_ro && !ds_hook_kprobe_only()) {
			if (!samspaces_lkm_ipc_attach(samspaces_lkm_compat_sys_call_table,
						  s->nr32, (unsigned long)s->fn32,
						  s->orig32, s->name)) {
				samspaces_lkm_ipc32_patched[i] = true;
				patched++;
				continue;
			}
			samspaces_lkm_table_ro = true;
		}
#ifdef CONFIG_COMPAT
		{
			unsigned long cur = 0;

			if (s->nr32 < 0 || s->nr32 >= SAMSPACES_LKM_NI_MAX ||
			    sc_safe_read(&cur,
					 &samspaces_lkm_compat_sys_call_table[s->nr32],
					 sizeof(cur))) {
				samspaces_lkm_warn("compat ipc %s slot %d: cannot read syscall entry\n",
					       s->name, s->nr32);
				continue;
			}
			cur = samspaces_lkm_unwrap_stub(cur);
			WRITE_ONCE(*s->orig32, (samspaces_lkm_syscall_fn)cur);
			smp_wmb();
			WRITE_ONCE(samspaces_lkm_ni_tab32[s->nr32], s->fn32);
			smp_wmb();
			if (samspaces_lkm_ipc_kprobe_attach(cur,
							s->name32 ? s->name32 :
								    s->name)) {
				WRITE_ONCE(samspaces_lkm_ni_tab32[s->nr32], NULL);
				WRITE_ONCE(*s->orig32, NULL);
				samspaces_lkm_warn("compat ipc %s slot %d: kprobe attach failed\n",
					       s->name, s->nr32);
				continue;
			}
			samspaces_lkm_ipc32_patched[i] = true;
			patched++;
		}
#endif
	}

#ifdef CONFIG_COMPAT
	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_ipc_t64_slots); i++) {
		const struct samspaces_lkm_ipc_t64_slot *t =
			&samspaces_lkm_ipc_t64_slots[i];
		unsigned long cur = 0;

		if (t->needs_mqueue ?
			    !samspaces_lkm_mqueue_ready() :
			    (samspaces_lkm_caps.sysvipc.owner == SAMSPACES_LKM_KERNEL &&
			     samspaces_lkm_caps.ipc_ns.owner == SAMSPACES_LKM_KERNEL))
			continue;
		if (!samspaces_lkm_table_ro && !ds_hook_kprobe_only()) {
			if (!samspaces_lkm_ipc_attach(samspaces_lkm_compat_sys_call_table,
						      t->nr32, (unsigned long)t->fn,
						      NULL, t->name)) {
				samspaces_lkm_ipc32_t64_patched[i] = true;
				continue;
			}
			samspaces_lkm_table_ro = true;
		}
		if (t->nr32 < 0 || t->nr32 >= SAMSPACES_LKM_NI_MAX ||
		    sc_safe_read(&cur,
				 &samspaces_lkm_compat_sys_call_table[t->nr32],
				 sizeof(cur))) {
			samspaces_lkm_warn("compat ipc %s slot %d: cannot read syscall entry\n",
					   t->name, t->nr32);
			continue;
		}
		cur = samspaces_lkm_unwrap_stub(cur);
		WRITE_ONCE(samspaces_lkm_ni_tab32[t->nr32], t->fn);
		smp_wmb();
		if (samspaces_lkm_ipc_kprobe_attach(cur, t->name)) {
			WRITE_ONCE(samspaces_lkm_ni_tab32[t->nr32], NULL);
			samspaces_lkm_warn("compat ipc %s slot %d: kprobe attach failed\n",
					   t->name, t->nr32);
			continue;
		}
		samspaces_lkm_ipc32_t64_patched[i] = true;
	}
#endif

	samspaces_lkm_info("compat ipc syscalls wired: %d/%zu\n", patched,
		       ARRAY_SIZE(samspaces_lkm_ipc_slots));
}

static int samspaces_lkm_slot_patch_ipc(void)
{
	int patched = 0, skipped = 0, i;

	if (samspaces_lkm_skip_sysvipc) {
		samspaces_lkm_info("skip_sysvipc=1, leave kernel entries alone\n");
		return 0;
	}

	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_ipc_slots); i++) {
		const struct samspaces_lkm_ipc_slot *s = &samspaces_lkm_ipc_slots[i];
		unsigned long cur = 0;

		if (samspaces_lkm_ipc_row_skipped(s)) {
			samspaces_lkm_dbg("skip %s: %s\n", s->name,
				      samspaces_lkm_ipc_row_reason(s));
			skipped++;
			continue;
		}
		if (!samspaces_lkm_table_ro && !ds_hook_kprobe_only()) {
			if (!samspaces_lkm_ipc_attach(samspaces_lkm_sys_call_table, s->nr,
						  (unsigned long)s->fn, s->orig,
						  s->name)) {
				samspaces_lkm_ipc_patched[i] = true;
				patched++;
				continue;
			}
			samspaces_lkm_table_ro = true;
		}

		if (!samspaces_lkm_sys_call_table || s->nr < 0 ||
		    s->nr >= SAMSPACES_LKM_NI_MAX ||
		    sc_safe_read(&cur, &samspaces_lkm_sys_call_table[s->nr],
				 sizeof(cur))) {
			samspaces_lkm_warn("ipc %s slot %d: cannot read syscall entry\n",
				       s->name, s->nr);
			continue;
		}
		cur = samspaces_lkm_unwrap_stub(cur);
		WRITE_ONCE(*s->orig, (samspaces_lkm_syscall_fn)cur);
		smp_wmb();
		WRITE_ONCE(samspaces_lkm_ni_tab64[s->nr], s->fn);
		smp_wmb();
		if (samspaces_lkm_ipc_kprobe_attach(cur, s->name)) {
			WRITE_ONCE(samspaces_lkm_ni_tab64[s->nr], NULL);
			WRITE_ONCE(*s->orig, NULL);
			samspaces_lkm_warn("ipc %s slot %d: kprobe attach failed\n",
				       s->name, s->nr);
			continue;
		}
		samspaces_lkm_ipc_patched[i] = true;
		patched++;
	}

	samspaces_lkm_info("ipc syscalls wired: %d/%zu, %d left to the running kernel\n",
		patched, ARRAY_SIZE(samspaces_lkm_ipc_slots), skipped);

	samspaces_lkm_slot_patch_ipc_compat();

	/*
	 * a kernel that owns both families leaves nothing to take over, which is a
	 * complete answer and not a failed install: only a module that owns rows and
	 * cannot attach any of them has to refuse the load
	 */
	if (!patched && !skipped)
		return -ENODATA;
	return 0;
}

#define SAMSPACES_LKM_NS_FLAGS                                                            \
	(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |            \
	 CLONE_NEWCGROUP | CLONE_NEWTIME)

module_param_named(skip_sysvipc, samspaces_lkm_skip_sysvipc, bool, 0444);
MODULE_PARM_DESC(skip_sysvipc,
	"do not take over the 18 ipc syscall slots (6 POSIX mqueue + 12 SysV) in the 64 bit and the 32 bit table");

module_param_named(no_fake_ns, samspaces_lkm_no_fake_ns, bool, 0444);
MODULE_PARM_DESC(no_fake_ns, "diagnostic: fake-success unshare() without attaching our ns");

static samspaces_lkm_syscall_fn samspaces_lkm_orig_unshare;
static samspaces_lkm_syscall_fn samspaces_lkm_orig_reboot;
static pid_t (*samspaces_lkm_orig_kclone)(struct kernel_clone_args *kargs);
static struct ds_hook samspaces_lkm_unshare_hook;
static struct ds_hook samspaces_lkm_reboot_hook;
static struct ds_hook samspaces_lkm_kclone_hook;

static unsigned long __nocfi samspaces_lkm_sc_resolve(const char *name)
{
	return samspaces_lkm_sym(name);
}

static int samspaces_lkm_slot_install_pidns(void)
{
	struct pid_namespace *ns;

	ns = samspaces_lkm_pidns_create_for_current();
	if (IS_ERR(ns)) {
		samspaces_lkm_err("cannot create pidns: %ld\n", PTR_ERR(ns));
		return PTR_ERR(ns);
	}

	if (!samspaces_lkm_task_nsproxy(current)) {
		samspaces_lkm_err("no nsproxy after unshare\n");
		samspaces_lkm_pidns_destroy_unused(ns);
		return -EINVAL;
	}

	samspaces_lkm_nsproxy_set_pid_ns_for_children(
		samspaces_lkm_task_nsproxy(current), ns);
	samspaces_lkm_info("pidns %p attached to %s[%d]\n", ns,
		samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current));
	return 0;
}

static int samspaces_lkm_slot_install_ipcns(void)
{
	struct ipc_namespace *ns;

	ns = samspaces_lkm_ipcns_create(samspaces_lkm_current_user_ns());
	if (IS_ERR(ns)) {
		samspaces_lkm_err("cannot create ipcns: %ld\n", PTR_ERR(ns));
		return PTR_ERR(ns);
	}

	if (!samspaces_lkm_task_nsproxy(current)) {
		samspaces_lkm_err("no nsproxy after unshare\n");
		samspaces_lkm_ipcns_put(ns);
		return -EINVAL;
	}

	samspaces_lkm_nsproxy_set_ipc_ns(samspaces_lkm_task_nsproxy(current), ns);
	samspaces_lkm_info("ipcns %p attached to %s[%d]\n", ns,
		samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current));
	return 0;
}

#define SAMSPACES_LKM_NS_ALL                                                              \
	(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |            \
	 CLONE_NEWCGROUP | CLONE_NEWTIME | CLONE_NEWPID | CLONE_NEWUSER)

static struct nsproxy *(*samspaces_lkm_cnn_orig)(unsigned long flags,
				      struct task_struct *tsk,
				      struct user_namespace *user_ns,
				      struct fs_struct *fs);
static struct ds_hook samspaces_lkm_cnn_hook;
static bool samspaces_lkm_cnn_hooked;
static int (*samspaces_lkm_check_unshare_flags_fn)(unsigned long flags);

/*
 * the kernel's nsproxy copy and put paths hand the ipc pointer over without a
 * reference and its put is a stub, so the module keeps one reference per nsproxy
 * and drops it when free_nsproxy() tears the last holder down (covering task
 * switch, task exit, and failed setns atomically without TOCTOU races)
 */
static struct ds_hook samspaces_lkm_free_nsp_hook;
static struct ds_hook samspaces_lkm_exit_ns_hook;
static struct ds_hook samspaces_lkm_do_exit_hook;
static void (*samspaces_lkm_free_nsp_orig)(struct nsproxy *ns);
static void (*samspaces_lkm_exit_ns_orig)(struct task_struct *p);
static void (*samspaces_lkm_do_exit_orig)(long code);

static void samspaces_lkm_nsproxy_hold(struct nsproxy *nsp)
{
	if (!nsp || !samspaces_lkm_nsproxy_ipc_ns(nsp) ||
	    !samspaces_lkm_ipcns_is_ours(samspaces_lkm_nsproxy_ipc_ns(nsp)))
		return;
	samspaces_lkm_nsproxy_set_ipc_ns(nsp,
		samspaces_lkm_ipcns_get(samspaces_lkm_nsproxy_ipc_ns(nsp)));
}

static struct nsproxy *samspaces_lkm_nsproxy_finish(struct nsproxy *nsp, bool hold)
{
	if (!IS_ERR_OR_NULL(nsp) && hold)
		samspaces_lkm_nsproxy_hold(nsp);
	return nsp;
}

static void samspaces_lkm_nsproxy_drop(struct ipc_namespace *ipc)
{
	if (ipc && samspaces_lkm_ipcns_is_ours(ipc))
		samspaces_lkm_ipcns_put(ipc);
}

static bool samspaces_lkm_nsproxy_last(struct nsproxy *nsp)
{
	if (!nsp)
		return false;
	/* nsproxy carries a refcount_t from 6.6, an atomic_t before that */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	return refcount_read(&nsp->count) == 1;
#else
	return atomic_read(&nsp->count) == 1;
#endif
}

SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_free_nsproxy_wrap(struct nsproxy *ns)
{
	struct ipc_namespace *ipc = NULL;

	if (ns) {
		ipc = samspaces_lkm_nsproxy_ipc_ns(ns);
		if (!ipc || !samspaces_lkm_ipcns_is_ours(ipc))
			ipc = NULL;
	}
	ds_hook_call_orig(&samspaces_lkm_free_nsp_hook, samspaces_lkm_free_nsp_orig)(ns);
	ds_hook_leave(&samspaces_lkm_free_nsp_hook);
	if (ipc)
		samspaces_lkm_ipcns_put(ipc);
}

SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_exit_ns_wrap(struct task_struct *p)
{
	samspaces_lkm_pidns_exit_cleanup(p);
	ds_hook_call_orig(&samspaces_lkm_exit_ns_hook, samspaces_lkm_exit_ns_orig)(p);
	ds_hook_leave(&samspaces_lkm_exit_ns_hook);
}

/*
 * a kernel that inlines exit_task_namespaces() into do_exit() never reaches the
 * hook above, which is what 5.15 does: the fake namespace then keeps the dying
 * task as its child_reaper and do_exit walks into the zap stub. do_exit itself
 * is never inlined, so the cleanup is repeated here.
 */
SAMSPACES_LKM_ENTRY __nocfi noinline void samspaces_lkm_do_exit_wrap(long code)
{
	samspaces_lkm_pidns_exit_cleanup(current);
	ds_hook_call_orig(&samspaces_lkm_do_exit_hook, samspaces_lkm_do_exit_orig)(code);
	ds_hook_leave(&samspaces_lkm_do_exit_hook);
}

static __nocfi noinline void samspaces_lkm_nsproxy_switch(struct task_struct *p,
							  struct nsproxy *new)
{
	if (samspaces_lkm_ks.switch_task_namespaces)
		samspaces_lkm_ks.switch_task_namespaces(p, new);
}

static int samspaces_lkm_nsproxy_release_hooks_install(void)
{
	int ret;

	/*
	 * Task guard (not caller guard) so a compiler tail-call from
	 * switch_task_namespaces() -> free_nsproxy() triggered by our own
	 * module still fires the hook instead of matching LR in THIS_MODULE.
	 */
	ret = ds_hook_install(&samspaces_lkm_free_nsp_hook, "free_nsproxy",
			      "samspaces_lkm_free_nsproxy_wrap",
			      (void **)&samspaces_lkm_free_nsp_orig);
	if (ret)
		return ret;

	ret = ds_hook_install_guard(&samspaces_lkm_exit_ns_hook,
				    "exit_task_namespaces",
				    "samspaces_lkm_exit_ns_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&samspaces_lkm_exit_ns_orig);
	if (ret) {
		ds_hook_remove(&samspaces_lkm_free_nsp_hook);
		samspaces_lkm_free_nsp_orig = NULL;
		return ret;
	}

	/*
	 * not critical: a kernel that calls exit_task_namespaces() still gets the
	 * cleanup from the hook above, this one only covers the inlined case
	 */
	ret = ds_hook_install_guard(&samspaces_lkm_do_exit_hook, "do_exit",
				    "samspaces_lkm_do_exit_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&samspaces_lkm_do_exit_orig);
	if (ret) {
		samspaces_lkm_warn("do_exit hook failed: %d, cleanup stays on "
			       "exit_task_namespaces only\n", ret);
	}

	return 0;
}

static __nocfi noinline struct nsproxy *samspaces_lkm_cnn_call(unsigned long flags,
					   struct task_struct *tsk,
					   struct user_namespace *user_ns,
					   struct fs_struct *fs)
{
	struct nsproxy *nsp = ds_hook_call_orig(
		&samspaces_lkm_cnn_hook, samspaces_lkm_cnn_orig)(flags, tsk, user_ns,
							 fs);

	ds_hook_leave(&samspaces_lkm_cnn_hook);
	return nsp;
}

static __nocfi noinline struct nsproxy *samspaces_lkm_cnn_direct(unsigned long flags,
					     struct task_struct *tsk,
					     struct user_namespace *user_ns,
					     struct fs_struct *fs)
{
	if (!READ_ONCE(samspaces_lkm_cnn_orig))
		return ERR_PTR(-ENOSYS);
	ds_hook_enter(&samspaces_lkm_cnn_hook);
	return samspaces_lkm_cnn_call(flags, tsk, user_ns, fs);
}

SAMSPACES_LKM_ENTRY __nocfi noinline struct nsproxy *samspaces_lkm_cnn_wrap(unsigned long flags,
					     struct task_struct *tsk,
					     struct user_namespace *user_ns,
					     struct fs_struct *fs)
{
	bool kernel_ipc = samspaces_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;
	struct nsproxy *nsp;

	if (!want_pid && !want_ipc)
		return samspaces_lkm_nsproxy_finish(
			samspaces_lkm_cnn_call(flags, tsk, user_ns, fs), true);

	if (!samspaces_lkm_gate_allow())
		return samspaces_lkm_nsproxy_finish(
			samspaces_lkm_cnn_call(flags, tsk, user_ns, fs), true);

	if (want_pid) {
		struct pid_namespace *old;

		if (!samspaces_lkm_task_nsproxy(tsk)) {
			ds_hook_leave(&samspaces_lkm_cnn_hook);
			return ERR_PTR(-EINVAL);
		}
		old = samspaces_lkm_nsproxy_pid_ns_for_children(
				samspaces_lkm_task_nsproxy(tsk));

		if (task_active_pid_ns(current) != old) {
			ds_hook_leave(&samspaces_lkm_cnn_hook);
			return ERR_PTR(-EINVAL);
		}
		new_pid = samspaces_lkm_pidns_create(old, user_ns);
		if (IS_ERR(new_pid)) {
			samspaces_lkm_warn("nsproxy: pidns create failed: %ld\n",
				PTR_ERR(new_pid));
			ds_hook_leave(&samspaces_lkm_cnn_hook);
			return (struct nsproxy *)new_pid;
		}
	}

	if (want_ipc) {
		new_ipc = samspaces_lkm_ipcns_create(user_ns);
		if (IS_ERR(new_ipc)) {
			samspaces_lkm_warn("nsproxy: ipcns create failed: %ld\n",
				PTR_ERR(new_ipc));
			samspaces_lkm_pidns_destroy_unused(new_pid);
			ds_hook_leave(&samspaces_lkm_cnn_hook);
			return (struct nsproxy *)new_ipc;
		}
	}

	nsp = samspaces_lkm_cnn_call(flags & ~mask, tsk, user_ns, fs);
	if (IS_ERR(nsp)) {
		samspaces_lkm_warn("nsproxy: kernel create failed: %ld\n", PTR_ERR(nsp));
		samspaces_lkm_pidns_destroy_unused(new_pid);
		samspaces_lkm_ipcns_put(new_ipc);
		return nsp;
	}

	if (want_pid)
		samspaces_lkm_nsproxy_set_pid_ns_for_children(nsp, new_pid);
	if (want_ipc)
		samspaces_lkm_nsproxy_set_ipc_ns(nsp, new_ipc);

	samspaces_lkm_dbg("nsproxy: flags=0x%lx pid=%d ipc=%d -> %p\n", flags,
	       (int)want_pid, (int)want_ipc, nsp);
	return samspaces_lkm_nsproxy_finish(nsp, !want_ipc);
}

static int (*samspaces_lkm_cn_orig)(unsigned long flags, struct task_struct *tsk);
static struct ds_hook samspaces_lkm_cn_hook;
static bool samspaces_lkm_cn_hooked;

static __nocfi noinline int samspaces_lkm_cn_call(unsigned long flags,
				      struct task_struct *tsk)
{
	int ret = ds_hook_call_orig(&samspaces_lkm_cn_hook,
				    samspaces_lkm_cn_orig)(flags, tsk);

	ds_hook_leave(&samspaces_lkm_cn_hook);
	return ret;
}

static int samspaces_lkm_cn_copy_semundo(unsigned long flags,
					 struct task_struct *tsk)
{
	int ret;

	if (!(flags & CLONE_SYSVSEM) || (flags & CLONE_NEWIPC) ||
	    samspaces_lkm_skip_sysvipc ||
	    samspaces_lkm_caps.sysvipc.owner != SAMSPACES_LKM_MODULE ||
	    !samspaces_lkm_ks.switch_task_namespaces ||
	    !samspaces_lkm_gate_allow())
		return 0;
	ret = samspaces_lkm_copy_semundo(flags, tsk);
	if (ret)
		samspaces_lkm_nsproxy_switch(tsk, NULL);
	return ret;
}

__nocfi noinline int samspaces_lkm_cn_wrap(unsigned long flags, struct task_struct *tsk)
{
	bool kernel_ipc = samspaces_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	unsigned long inner = flags & ~mask;
	struct user_namespace *user_ns;
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;
	struct nsproxy *priv;
	int ret;

	if (!want_pid && !want_ipc) {
		int ret = samspaces_lkm_cn_call(flags, tsk);

		if (!ret && !samspaces_lkm_cnn_hooked &&
		    (flags & SAMSPACES_LKM_NS_FLAGS))
			samspaces_lkm_nsproxy_hold(samspaces_lkm_task_nsproxy(tsk));
		if (!ret)
			ret = samspaces_lkm_cn_copy_semundo(flags, tsk);
		return ret;
	}

	if (!samspaces_lkm_ks.switch_task_namespaces)
		return samspaces_lkm_cn_call(flags, tsk);

	if (!samspaces_lkm_gate_allow()) {
		int ret = samspaces_lkm_cn_call(flags, tsk);

		if (!ret && !samspaces_lkm_cnn_hooked &&
		    (flags & SAMSPACES_LKM_NS_FLAGS))
			samspaces_lkm_nsproxy_hold(samspaces_lkm_task_nsproxy(tsk));
		return ret;
	}

	if ((flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) ==
	    (CLONE_NEWIPC | CLONE_SYSVSEM))
		return samspaces_lkm_cn_call(flags, tsk);

	user_ns = samspaces_lkm_task_user_ns(tsk);
	if (!ns_capable(user_ns, CAP_SYS_ADMIN)) {
		ds_hook_leave(&samspaces_lkm_cn_hook);
		return -EPERM;
	}

	if (want_pid) {
		struct pid_namespace *old;

		if (!samspaces_lkm_task_nsproxy(tsk)) {
			ds_hook_leave(&samspaces_lkm_cn_hook);
			return -EINVAL;
		}
		old = samspaces_lkm_nsproxy_pid_ns_for_children(
				samspaces_lkm_task_nsproxy(tsk));

		if (task_active_pid_ns(current) != old) {
			ds_hook_leave(&samspaces_lkm_cn_hook);
			return -EINVAL;
		}
		new_pid = samspaces_lkm_pidns_create(old, user_ns);
		if (IS_ERR(new_pid)) {
			ds_hook_leave(&samspaces_lkm_cn_hook);
			return PTR_ERR(new_pid);
		}
	}

	if (want_ipc) {
		new_ipc = samspaces_lkm_ipcns_create(user_ns);
		if (IS_ERR(new_ipc)) {
			samspaces_lkm_pidns_destroy_unused(new_pid);
			ds_hook_leave(&samspaces_lkm_cn_hook);
			return PTR_ERR(new_ipc);
		}
	}

	ret = samspaces_lkm_cn_call(inner, tsk);
	if (ret) {
		samspaces_lkm_pidns_destroy_unused(new_pid);
		samspaces_lkm_ipcns_put(new_ipc);
		return ret;
	}

	if (!(inner & SAMSPACES_LKM_NS_FLAGS)) {
		priv = samspaces_lkm_cnn_direct(0, tsk, user_ns,
					    samspaces_lkm_task_fs(tsk));
		if (IS_ERR(priv)) {
			samspaces_lkm_nsproxy_switch(tsk, NULL);
			samspaces_lkm_pidns_destroy_unused(new_pid);
			samspaces_lkm_ipcns_put(new_ipc);
			return PTR_ERR(priv);
		}
		samspaces_lkm_nsproxy_switch(tsk, priv);
		if (want_ipc)
			samspaces_lkm_nsproxy_set_ipc_ns(priv, new_ipc);
		else
			samspaces_lkm_nsproxy_hold(priv);
	} else {
		struct nsproxy *nsp = samspaces_lkm_task_nsproxy(tsk);

		if (want_ipc) {
			struct ipc_namespace *old_ipc = samspaces_lkm_nsproxy_ipc_ns(nsp);

			samspaces_lkm_nsproxy_set_ipc_ns(nsp, new_ipc);
			if (samspaces_lkm_cnn_hooked)
				samspaces_lkm_nsproxy_drop(old_ipc);
		} else if (!samspaces_lkm_cnn_hooked) {
			samspaces_lkm_nsproxy_hold(nsp);
		}
	}

	ret = samspaces_lkm_cn_copy_semundo(flags, tsk);
	if (ret) {
		samspaces_lkm_pidns_destroy_unused(new_pid);
		return ret;
	}

	if (want_pid)
		samspaces_lkm_nsproxy_set_pid_ns_for_children(
			samspaces_lkm_task_nsproxy(tsk), new_pid);

	samspaces_lkm_dbg("clone ns: flags=0x%lx pid=%d ipc=%d -> %p\n", flags,
	       (int)want_pid, (int)want_ipc, samspaces_lkm_task_nsproxy(tsk));
	return 0;
}

/* a resolved function has to sit inside the kernel image, the same range the
 * text patch path trusts; without the bounds the range test is skipped */
static bool samspaces_lkm_kernel_text_addr(unsigned long addr)
{
	if (!samspaces_lkm_ks.text_start || !samspaces_lkm_ks.text_end)
		return true;

	return addr >= samspaces_lkm_ks.text_start && addr < samspaces_lkm_ks.text_end;
}

/*
 * the kernel keeps check_unshare_flags static and never takes its address, so
 * BTI compiled it without a landing pad and an indirect branch into it faults.
 * a return is not checked by BTI: load the return address, return into the
 * function, and the function's own paciasp/autiasp brings the call back
 */
static __nocfi noinline int samspaces_lkm_call_flag_check(int (*fn)(unsigned long),
						      unsigned long flags)
{
	register unsigned long arg asm("x0") = flags;
	register unsigned long target asm("x8") = (unsigned long)fn;

	asm volatile(
		"stp	x29, x30, [sp, #-16]!\n"
		"mov	x29, sp\n"
		"adr	x30, 1f\n"
		"ret	x8\n"
		"1:\n"
		"ldp	x29, x30, [sp], #16\n"
		: "+r"(arg), "+r"(target)
		:
		: "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11",
		  "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory");

	return (int)arg;
}

static __nocfi noinline bool samspaces_lkm_unshare_precheck(unsigned long flags)
{
	unsigned long f = flags;

	if (f & CLONE_NEWUSER)
		f |= CLONE_THREAD | CLONE_FS;
	if (f & CLONE_VM)
		f |= CLONE_SIGHAND;
	if (f & CLONE_SIGHAND)
		f |= CLONE_THREAD;
	if (f & CLONE_NEWNS)
		f |= CLONE_FS;

	if (samspaces_lkm_check_unshare_flags_fn &&
	    samspaces_lkm_call_flag_check(samspaces_lkm_check_unshare_flags_fn, f))
		return false;

	if ((flags & SAMSPACES_LKM_NS_ALL) &&
	    !ns_capable(samspaces_lkm_current_user_ns(), CAP_SYS_ADMIN))
		return false;

	if ((flags & CLONE_NEWPID) && samspaces_lkm_task_nsproxy(current) &&
	    task_active_pid_ns(current) !=
		    samspaces_lkm_nsproxy_pid_ns_for_children(
			    samspaces_lkm_task_nsproxy(current)))
		return false;

	return true;
}

static __nocfi noinline long samspaces_lkm_unshare_legacy(const struct pt_regs *regs)
{
	struct pt_regs tmp = *regs;
	unsigned long flags = tmp.regs[0];
	bool kernel_ipc = samspaces_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	struct ipc_namespace *old_ipc = NULL;
	long ret;

	if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
		old_ipc = samspaces_lkm_ipcns_get(samspaces_lkm_ipcns_current());

	tmp.regs[0] = flags & ~mask;
	if (!(tmp.regs[0] & SAMSPACES_LKM_NS_FLAGS))
		tmp.regs[0] |= CLONE_NEWUTS;

	ret = samspaces_lkm_orig_unshare(&tmp);
	if (ret) {
		samspaces_lkm_ipcns_put(old_ipc);
		return ret;
	}

	if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
		samspaces_lkm_exit_sem_ns(current, old_ipc);
	samspaces_lkm_ipcns_put(old_ipc);
	if (flags & CLONE_NEWIPC)
		samspaces_lkm_exit_shm(current);

	if (want_ipc) {
		ret = samspaces_lkm_slot_install_ipcns();
		if (ret)
			return ret;
	}
	if (want_pid)
		ret = samspaces_lkm_slot_install_pidns();

	samspaces_lkm_keepalive_pin();
	return ret;
}

static __nocfi noinline long samspaces_lkm_unshare_body(const struct pt_regs *regs)
{
	unsigned long flags = regs->regs[0];
	long ret;

	if (!(flags & (CLONE_NEWPID | CLONE_NEWIPC | CLONE_SYSVSEM)))
		return samspaces_lkm_orig_unshare(regs);

	if (!samspaces_lkm_gate_allow()) {
		samspaces_lkm_dbg("unshare: %s[%d] flags=0x%lx NOT ours -> kernel\n",
		       samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current), flags);
		return samspaces_lkm_orig_unshare(regs);
	}

	if (samspaces_lkm_no_fake_ns) {
		samspaces_lkm_warn("no_fake_ns=1: %s[%d] unshare flags=0x%lx -> fake success (nothing attached)\n",
			samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current), flags);
		return 0;
	}

	samspaces_lkm_dbg("unshare: %s[%d] flags=0x%lx pid=%d ipc=%d sysvsem=%d wrap=%d\n",
	       samspaces_lkm_task_comm(current), samspaces_lkm_task_pid(current), flags, !!(flags & CLONE_NEWPID),
	       !!(flags & CLONE_NEWIPC), !!(flags & CLONE_SYSVSEM),
	       (int)samspaces_lkm_cnn_hooked);

	if (!samspaces_lkm_cnn_hooked)
		return samspaces_lkm_unshare_legacy(regs);

	if (!samspaces_lkm_unshare_precheck(flags))
		return samspaces_lkm_orig_unshare(regs);

	{
		struct ipc_namespace *old_ipc = NULL;

		if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
			old_ipc = samspaces_lkm_ipcns_get(samspaces_lkm_ipcns_current());

		ret = samspaces_lkm_orig_unshare(regs);
		if (!ret) {
			if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
				samspaces_lkm_exit_sem_ns(current, old_ipc);
			if (flags & CLONE_NEWIPC)
				samspaces_lkm_exit_shm(current);
			samspaces_lkm_keepalive_pin();
		}
		samspaces_lkm_ipcns_put(old_ipc);
	}
	return ret;
}

static SAMSPACES_LKM_ENTRY __nocfi noinline long
samspaces_lkm_sys_unshare(const struct pt_regs *regs)
{
	long ret = samspaces_lkm_unshare_body(regs);

	asm volatile("" : "+r"(ret) : : "memory");
	return ret;
}

bool samspaces_lkm_slot_skip_sysvipc(void) { return samspaces_lkm_skip_sysvipc; }
bool samspaces_lkm_slot_no_fake_ns(void) { return samspaces_lkm_no_fake_ns; }

static __nocfi noinline long samspaces_lkm_reboot_body(const struct pt_regs *regs)
{
	int magic1 = (int)regs->regs[0];
	int magic2 = (int)regs->regs[1];
	unsigned int cmd = (unsigned int)regs->regs[2];
	struct pid_namespace *ns = task_active_pid_ns(current);
	long ret;

	if (!samspaces_lkm_pidns_is_ours(ns))
		return samspaces_lkm_orig_reboot(regs);

	if (magic1 != LINUX_REBOOT_MAGIC1 ||
	    (magic2 != LINUX_REBOOT_MAGIC2 && magic2 != LINUX_REBOOT_MAGIC2A &&
	     magic2 != LINUX_REBOOT_MAGIC2B && magic2 != LINUX_REBOOT_MAGIC2C))
		return samspaces_lkm_orig_reboot(regs);

	if (!ns_capable(samspaces_lkm_pidns_user_ns(ns), CAP_SYS_BOOT))
		return -EPERM;

	ret = samspaces_lkm_pidns_reboot(ns, cmd);
	if (ret)
		return ret;

	send_sig(SIGKILL, current, 1);
	return 0;
}

static SAMSPACES_LKM_ENTRY __nocfi noinline long
samspaces_lkm_sys_reboot(const struct pt_regs *regs)
{
	long ret = samspaces_lkm_reboot_body(regs);

	asm volatile("" : "+r"(ret) : : "memory");
	return ret;
}

static int samspaces_lkm_nsproxy_hook_install(void)
{
	int ret;

	samspaces_lkm_check_unshare_flags_fn =
		(int (*)(unsigned long))samspaces_lkm_sym("check_unshare_flags");
	if (samspaces_lkm_check_unshare_flags_fn &&
	    !samspaces_lkm_kernel_text_addr(
		    (unsigned long)samspaces_lkm_check_unshare_flags_fn)) {
		samspaces_lkm_warn("check_unshare_flags %lx outside the image\n",
			       (unsigned long)samspaces_lkm_check_unshare_flags_fn);
		samspaces_lkm_check_unshare_flags_fn = NULL;
	}

	ret = ds_hook_install_critical(&samspaces_lkm_cnn_hook,
					"create_new_namespaces",
					"samspaces_lkm_cnn_wrap",
					(void **)&samspaces_lkm_cnn_orig);
	if (ret) {
		samspaces_lkm_warn("nsproxy hook unavailable (%d): clone/clone3 CLONE_NEWPID|NEWIPC stay EINVAL, unshare uses the legacy path\n",
			ret);
		return ret;
	}

	samspaces_lkm_cnn_hooked = true;
	samspaces_lkm_info("nsproxy hook: create_new_namespaces 0x%016lx wrapped (orig=0x%016lx check_unshare_flags=0x%lx)\n",
		samspaces_lkm_cnn_hook.addr, samspaces_lkm_cnn_hook.orig,
		(unsigned long)samspaces_lkm_check_unshare_flags_fn);
	return 0;
}

struct samspaces_lkm_clone_ctx {
	struct nsproxy *priv;
	unsigned long save_pid, save_ipc;
	bool want_ipc;
};

__nocfi noinline int samspaces_lkm_clone_ctx_enter(unsigned long flags,
				      struct samspaces_lkm_clone_ctx *ctx)
{
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !samspaces_lkm_ipcns_is_kernel_owned() &&
			(flags & CLONE_NEWIPC);
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;

	ctx->priv = NULL;
	ctx->want_ipc = want_ipc;

	if (want_pid) {
		struct pid_namespace *old;

		if (!samspaces_lkm_task_nsproxy(current))
			return -EINVAL;
		old = samspaces_lkm_nsproxy_pid_ns_for_children(
				samspaces_lkm_task_nsproxy(current));

		if (task_active_pid_ns(current) != old)
			return -EINVAL;
		new_pid = samspaces_lkm_pidns_create(old,
						     samspaces_lkm_current_user_ns());
		if (IS_ERR(new_pid))
			return PTR_ERR(new_pid);
	}

	if (want_ipc) {
		new_ipc = samspaces_lkm_ipcns_create(samspaces_lkm_current_user_ns());
		if (IS_ERR(new_ipc)) {
			samspaces_lkm_pidns_destroy_unused(new_pid);
			return PTR_ERR(new_ipc);
		}
	}

	ctx->priv = samspaces_lkm_cnn_direct(0, current, samspaces_lkm_current_user_ns(),
					 samspaces_lkm_task_fs(current));
	if (IS_ERR(ctx->priv)) {
		samspaces_lkm_pidns_destroy_unused(new_pid);
		samspaces_lkm_ipcns_put(new_ipc);
		return PTR_ERR(ctx->priv);
	}

	/* hold parent ipc_ns before switching away from old nsproxy */
	samspaces_lkm_nsproxy_hold(ctx->priv);
	samspaces_lkm_nsproxy_switch(current, ctx->priv);
	ctx->save_pid = (unsigned long)
		samspaces_lkm_nsproxy_pid_ns_for_children(ctx->priv);
	ctx->save_ipc = (unsigned long)samspaces_lkm_nsproxy_ipc_ns(ctx->priv);
	if (want_pid)
		samspaces_lkm_nsproxy_set_pid_ns_for_children(ctx->priv, new_pid);
	if (want_ipc && new_ipc)
		samspaces_lkm_nsproxy_set_ipc_ns(ctx->priv, new_ipc);
	return 0;
}

__nocfi noinline void samspaces_lkm_clone_ctx_leave(struct samspaces_lkm_clone_ctx *ctx)
{
	struct nsproxy *priv2;

	if (!ctx->priv)
		return;

	priv2 = samspaces_lkm_cnn_direct(0, current, samspaces_lkm_current_user_ns(),
				     samspaces_lkm_task_fs(current));
	if (IS_ERR(priv2)) {
		struct nsproxy *cur = samspaces_lkm_task_nsproxy(current);
		struct ipc_namespace *drop_ipc = NULL;

		if (cur && samspaces_lkm_nsproxy_last(cur)) {
			if (ctx->want_ipc)
				drop_ipc = samspaces_lkm_nsproxy_ipc_ns(cur);
			samspaces_lkm_nsproxy_set_pid_ns_for_children(
				cur, (struct pid_namespace *)ctx->save_pid);
			samspaces_lkm_nsproxy_set_ipc_ns(
				cur, (struct ipc_namespace *)ctx->save_ipc);
			samspaces_lkm_nsproxy_drop(drop_ipc);
		}
		return;
	}

	samspaces_lkm_nsproxy_set_pid_ns_for_children(priv2,
		(struct pid_namespace *)ctx->save_pid);
	samspaces_lkm_nsproxy_set_ipc_ns(priv2,
		(struct ipc_namespace *)ctx->save_ipc);
	if (!ctx->want_ipc)
		samspaces_lkm_nsproxy_hold(priv2);
	samspaces_lkm_nsproxy_switch(current, priv2);
}

static int samspaces_lkm_clone_ns_check(unsigned long flags)
{
	if ((flags & CLONE_THREAD) && (flags & (CLONE_NEWUSER | CLONE_NEWPID)))
		return -EINVAL;
	if ((flags & CLONE_SIGHAND) && (flags & CLONE_NEWPID))
		return -EINVAL;
	if ((flags & CLONE_PARENT) && (flags & CLONE_NEWPID))
		return -EINVAL;
	if ((flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) ==
	    (CLONE_NEWIPC | CLONE_SYSVSEM))
		return -EINVAL;
	if (!(flags & CLONE_NEWUSER) &&
	    !ns_capable(samspaces_lkm_current_user_ns(), CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

static unsigned long samspaces_lkm_clone_ns_mask(void)
{
	return samspaces_lkm_ipcns_is_kernel_owned() ? CLONE_NEWPID :
						   (CLONE_NEWPID | CLONE_NEWIPC);
}

static __nocfi noinline bool samspaces_lkm_clone_ns_ready(unsigned long flags)
{
	return (flags & samspaces_lkm_clone_ns_mask()) && samspaces_lkm_cnn_hooked &&
	       samspaces_lkm_ks.switch_task_namespaces && samspaces_lkm_gate_allow();
}

static __nocfi noinline pid_t samspaces_lkm_kclone_call(struct kernel_clone_args *kargs)
{
	pid_t ret = ds_hook_call_orig(&samspaces_lkm_kclone_hook,
				      samspaces_lkm_orig_kclone)(kargs);

	ds_hook_leave(&samspaces_lkm_kclone_hook);
	asm volatile("" : "+r"(ret) : : "memory");
	return ret;
}

SAMSPACES_LKM_ENTRY __nocfi noinline pid_t
samspaces_lkm_kernel_clone_wrap(struct kernel_clone_args *kargs)
{
	struct samspaces_lkm_clone_ctx ctx;
	u64 saved_flags;
	unsigned long flags;
	pid_t ret;

	if (!kargs || !samspaces_lkm_task_mm(current) ||
	    (samspaces_lkm_task_flags(current) & PF_KTHREAD))
		return samspaces_lkm_kclone_call(kargs);

	saved_flags = kargs->flags;
	flags = (unsigned long)saved_flags;
	if (!samspaces_lkm_clone_ns_ready(flags))
		return samspaces_lkm_kclone_call(kargs);

	/*
	 * When CLONE_NEWUSER is combined with CLONE_NEWPID/CLONE_NEWIPC, let
	 * copy_process() run copy_creds() first so copy_namespaces() /
	 * create_new_namespaces() attaches the child's new user_ns.
	 */
	if ((flags & CLONE_NEWUSER) &&
	    (samspaces_lkm_cn_hooked || samspaces_lkm_cnn_hooked))
		return samspaces_lkm_kclone_call(kargs);

	ret = samspaces_lkm_clone_ns_check(flags);
	if (ret)
		return ret;

	ret = samspaces_lkm_clone_ctx_enter(flags, &ctx);
	if (ret)
		return ret;

	kargs->flags = saved_flags & ~(u64)samspaces_lkm_clone_ns_mask();
	ret = samspaces_lkm_kclone_call(kargs);
	kargs->flags = saved_flags;

	samspaces_lkm_clone_ctx_leave(&ctx);
	return ret;
}

static int samspaces_lkm_unshare_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *sregs = (const struct pt_regs *)regs->regs[0];

	(void)p;
	if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE))
		return 0;
	if (!samspaces_lkm_task_mm(current) || sregs != task_pt_regs(current))
		return 0;
	if (!(sregs->regs[0] & (CLONE_NEWPID | CLONE_NEWIPC | CLONE_SYSVSEM)))
		return 0;
	hk_regs_redirect(regs, (unsigned long)samspaces_lkm_sys_unshare);
	return 1;
}

static int samspaces_lkm_reboot_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *sregs = (const struct pt_regs *)regs->regs[0];
	int magic1, magic2;

	(void)p;
	if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE))
		return 0;
	if (!samspaces_lkm_task_mm(current) || sregs != task_pt_regs(current))
		return 0;
	if (!samspaces_lkm_pidns_is_ours(task_active_pid_ns(current)))
		return 0;
	magic1 = (int)sregs->regs[0];
	magic2 = (int)sregs->regs[1];
	if (magic1 != LINUX_REBOOT_MAGIC1 ||
	    (magic2 != LINUX_REBOOT_MAGIC2 && magic2 != LINUX_REBOOT_MAGIC2A &&
	     magic2 != LINUX_REBOOT_MAGIC2B && magic2 != LINUX_REBOOT_MAGIC2C))
		return 0;
	hk_regs_redirect(regs, (unsigned long)samspaces_lkm_sys_reboot);
	return 1;
}

static int samspaces_lkm_kclone_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct kernel_clone_args *kargs =
		(const struct kernel_clone_args *)regs->regs[0];

	(void)p;
	if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE))
		return 0;
	if (!kargs || !samspaces_lkm_task_mm(current) ||
	    (samspaces_lkm_task_flags(current) & PF_KTHREAD))
		return 0;
	if (!(kargs->flags & samspaces_lkm_clone_ns_mask()))
		return 0;
	hk_regs_redirect(regs, (unsigned long)samspaces_lkm_kernel_clone_wrap);
	return 1;
}

static int samspaces_lkm_slot_entry_install(struct ds_hook *h, int nr,
					const char *sym, void *fn,
					kprobe_pre_handler_t pre, void **orig)
{
	unsigned long target = 0;
	int ret;

	if (!samspaces_lkm_table_ro && !ds_hook_kprobe_only()) {
		ret = samspaces_lkm_slot_patch(samspaces_lkm_sys_call_table, nr,
					   (unsigned long)fn,
					   (unsigned long *)orig);
		if (!ret)
			return 0;
		samspaces_lkm_table_ro = true;
		samspaces_lkm_warn("%s slot %d refused the write (%d), switching syscall slots to kprobe\n",
			       sym, nr, ret);
	}

	if (samspaces_lkm_sys_call_table &&
	    sc_safe_read(&target, &samspaces_lkm_sys_call_table[nr], sizeof(target)))
		target = 0;
	if (!target)
		target = samspaces_lkm_sym(sym);
	target = samspaces_lkm_unwrap_stub(target);
	if (!target)
		return -ENODATA;

	return ds_hook_install_kprobe_at(h, sym, target, fn, pre,
					 DS_HOOK_GUARD_CALLER, orig);
}

static void samspaces_lkm_slot_entry_remove(struct ds_hook *h, int nr)
{
	if (h->live)
		ds_hook_remove(h);
	samspaces_lkm_slot_unpatch(samspaces_lkm_sys_call_table, nr);
}

static int samspaces_lkm_clone_slot_install(void)
{
	unsigned long target;
	int ret;

	if (!ds_hook_kprobe_only()) {
		ret = ds_hook_install_text(&samspaces_lkm_kclone_hook,
					   "kernel_clone",
					   "samspaces_lkm_kernel_clone_wrap",
					   (void **)&samspaces_lkm_orig_kclone);
		if (!ret)
			goto out;
	}

	target = samspaces_lkm_sym("kernel_clone");
	target = samspaces_lkm_unwrap_stub(target);
	if (!target) {
		samspaces_lkm_warn("cannot resolve kernel_clone\n");
		return -ENODATA;
	}

	ret = ds_hook_install_kprobe_at(&samspaces_lkm_kclone_hook,
					"kernel_clone", target,
					(void *)samspaces_lkm_kernel_clone_wrap,
					samspaces_lkm_kclone_kp_pre,
					DS_HOOK_GUARD_CALLER,
					(void **)&samspaces_lkm_orig_kclone);
	if (ret) {
		samspaces_lkm_warn("cannot hook kernel_clone: %d\n", ret);
		return ret;
	}

out:
	samspaces_lkm_info("clone hook: kernel_clone 0x%016lx wrapped (orig=0x%016lx)\n",
			   samspaces_lkm_kclone_hook.addr,
			   samspaces_lkm_kclone_hook.orig);
	return 0;
}

static int samspaces_lkm_copy_namespaces_hook_install(void)
{
	int ret = ds_hook_install_critical(&samspaces_lkm_cn_hook,
					   "copy_namespaces",
					   "samspaces_lkm_cn_wrap",
					   (void **)&samspaces_lkm_cn_orig);

	if (ret) {
		samspaces_lkm_warn("copy_namespaces hook unavailable (%d)\n", ret);
		return ret;
	}

	samspaces_lkm_cn_hooked = true;
	samspaces_lkm_info("ns hook: copy_namespaces 0x%016lx wrapped (orig=0x%016lx)\n",
		samspaces_lkm_cn_hook.addr, samspaces_lkm_cn_hook.orig);
	return 0;
}

static struct sc_cfg samspaces_lkm_sc_cfg;
static const struct sc_layout samspaces_lkm_sc_layout = {
	.resolve = samspaces_lkm_sc_resolve,
};

int samspaces_lkm_slot_init(void)
{
	int ret;

	samspaces_lkm_sys_call_table =
		(unsigned long *)samspaces_lkm_sym("sys_call_table");

#ifdef CONFIG_COMPAT
	samspaces_lkm_compat_sys_call_table =
		(unsigned long *)samspaces_lkm_sym("compat_sys_call_table");
	if (!samspaces_lkm_compat_sys_call_table)
		samspaces_lkm_info("no compat_sys_call_table in kallsyms, 32 bit ipc syscalls stay ENOSYS\n");
#endif

	memset(&samspaces_lkm_sc_cfg, 0, sizeof(samspaces_lkm_sc_cfg));
	samspaces_lkm_sc_cfg.layout = &samspaces_lkm_sc_layout;
	samspaces_lkm_sc_cfg.no_patch = true;
	/* keep KernCall pinned to the kernel write primitive (no custom fixmap alias) */
	strscpy(samspaces_lkm_sc_cfg.key, "samspaces_lkm", sizeof(samspaces_lkm_sc_cfg.key));

	ret = sc_init(&samspaces_lkm_sc_cfg);
	if (ret) {
		samspaces_lkm_err("sc_init failed: %d\n", ret);
		return ret;
	}

	ret = samspaces_lkm_slot_entry_install(&samspaces_lkm_unshare_hook, __NR_unshare,
					   "__arm64_sys_unshare",
					   (void *)samspaces_lkm_sys_unshare,
					   samspaces_lkm_unshare_kp_pre,
					   (void **)&samspaces_lkm_orig_unshare);
	if (ret) {
		samspaces_lkm_err("cannot patch unshare slot: %d\n", ret);
		goto err_sc;
	}

	ret = samspaces_lkm_slot_entry_install(&samspaces_lkm_reboot_hook, __NR_reboot,
					   "__arm64_sys_reboot",
					   (void *)samspaces_lkm_sys_reboot,
					   samspaces_lkm_reboot_kp_pre,
					   (void **)&samspaces_lkm_orig_reboot);
	if (ret) {
		samspaces_lkm_err("cannot patch reboot slot: %d\n", ret);
		samspaces_lkm_slot_entry_remove(&samspaces_lkm_unshare_hook, __NR_unshare);
		samspaces_lkm_orig_unshare = NULL;
		goto err_sc;
	}

	ret = samspaces_lkm_slot_patch_ipc();
	if (ret)
		samspaces_lkm_warn("sysvipc entries not wired: %d\n", ret);

	/*
	 * the nsproxy hooks are not tied to the text patch path: when the kernel
	 * hides _text the hook layer takes the kprobe route, which is what keeps
	 * CLONE_NEWPID and CLONE_NEWIPC working there
	 */
	if (!samspaces_lkm_text_patch_ready())
		samspaces_lkm_info("text patch path unavailable, function hooks take the kprobe route\n");
	samspaces_lkm_nsproxy_hook_install();
	samspaces_lkm_copy_namespaces_hook_install();
	if (samspaces_lkm_nsproxy_release_hooks_install()) {
		samspaces_lkm_err("nsproxy release hooks unavailable, refusing load\n");
		samspaces_lkm_slot_exit();
		return -ENODATA;
	}
	samspaces_lkm_clone_slot_install();

	samspaces_lkm_info("syscall slots patched: unshare=%d reboot=%d\n", __NR_unshare,
		__NR_reboot);
	return 0;

err_sc:
	sc_exit();
	return ret;
}

void samspaces_lkm_slot_exit(void)
{
	int i;

	if (samspaces_lkm_cnn_hooked) {
		ds_hook_remove(&samspaces_lkm_cnn_hook);
		samspaces_lkm_cnn_hooked = false;
	}
	if (samspaces_lkm_cn_hooked) {
		ds_hook_remove(&samspaces_lkm_cn_hook);
		samspaces_lkm_cn_hooked = false;
	}

	for (i = 0; i < samspaces_lkm_ipc_kp_cnt; i++) {
		if (samspaces_lkm_ipc_kp_hooks[i].live)
			ds_hook_remove(&samspaces_lkm_ipc_kp_hooks[i]);
		samspaces_lkm_ipc_kp_addrs[i] = 0;
	}
	samspaces_lkm_ipc_kp_cnt = 0;
#ifdef CONFIG_COMPAT
	memset(samspaces_lkm_ni_tab32, 0, sizeof(samspaces_lkm_ni_tab32));
#endif
	memset(samspaces_lkm_ni_tab64, 0, sizeof(samspaces_lkm_ni_tab64));

	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_ipc_slots); i++) {
		const struct samspaces_lkm_ipc_slot *s = &samspaces_lkm_ipc_slots[i];

		if (samspaces_lkm_ipc_patched[i]) {
			samspaces_lkm_slot_unpatch(samspaces_lkm_sys_call_table, s->nr);
			samspaces_lkm_ipc_patched[i] = false;
		}
		if (samspaces_lkm_ipc32_patched[i]) {
			samspaces_lkm_slot_unpatch(samspaces_lkm_compat_sys_call_table,
					       s->nr32);
			samspaces_lkm_ipc32_patched[i] = false;
		}
	}
#ifdef CONFIG_COMPAT
	for (i = 0; i < ARRAY_SIZE(samspaces_lkm_ipc_t64_slots); i++) {
		if (samspaces_lkm_ipc32_t64_patched[i]) {
			samspaces_lkm_slot_unpatch(samspaces_lkm_compat_sys_call_table,
						   samspaces_lkm_ipc_t64_slots[i].nr32);
			samspaces_lkm_ipc32_t64_patched[i] = false;
		}
	}
#endif

	if (samspaces_lkm_kclone_hook.live) {
		ds_hook_remove(&samspaces_lkm_kclone_hook);
		samspaces_lkm_orig_kclone = NULL;
	}
	if (samspaces_lkm_orig_reboot || samspaces_lkm_reboot_hook.live) {
		samspaces_lkm_slot_entry_remove(&samspaces_lkm_reboot_hook, __NR_reboot);
		samspaces_lkm_orig_reboot = NULL;
	}
	if (samspaces_lkm_orig_unshare || samspaces_lkm_unshare_hook.live) {
		samspaces_lkm_slot_entry_remove(&samspaces_lkm_unshare_hook, __NR_unshare);
		samspaces_lkm_orig_unshare = NULL;
	}
	if (samspaces_lkm_do_exit_hook.live) {
		ds_hook_remove(&samspaces_lkm_do_exit_hook);
		samspaces_lkm_do_exit_orig = NULL;
	}
	if (samspaces_lkm_exit_ns_hook.live) {
		ds_hook_remove(&samspaces_lkm_exit_ns_hook);
		samspaces_lkm_exit_ns_orig = NULL;
	}
	if (samspaces_lkm_free_nsp_hook.live) {
		ds_hook_remove(&samspaces_lkm_free_nsp_hook);
		samspaces_lkm_free_nsp_orig = NULL;
	}
	samspaces_lkm_table_ro = false;
	sc_exit();
}

bool samspaces_lkm_slot_ready(void)
{
	return samspaces_lkm_orig_unshare != NULL && samspaces_lkm_orig_reboot != NULL;
}

bool samspaces_lkm_slot_clone_ready(void)
{
	return samspaces_lkm_kclone_hook.live && samspaces_lkm_orig_kclone != NULL;
}

bool samspaces_lkm_slot_gate_enabled(void)
{
	return samspaces_lkm_gate_enabled;
}

static int samspaces_lkm_slot_count_patched(const bool *arr, size_t n)
{
	size_t i;
	int count = 0;

	for (i = 0; i < n; i++) {
		if (arr[i])
			count++;
	}
	return count;
}

int samspaces_lkm_slot_ipc_count(void)
{
	return samspaces_lkm_slot_count_patched(samspaces_lkm_ipc_patched,
					    ARRAY_SIZE(samspaces_lkm_ipc_slots));
}

int samspaces_lkm_slot_ipc32_count(void)
{
	return samspaces_lkm_slot_count_patched(samspaces_lkm_ipc32_patched,
					    ARRAY_SIZE(samspaces_lkm_ipc_slots));
}

int samspaces_lkm_slot_ipc_total(void)
{
	return (int)ARRAY_SIZE(samspaces_lkm_ipc_slots);
}
