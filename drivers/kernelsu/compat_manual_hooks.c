
// The McQueen 4.14 tree has manual KSU hook call sites compiled under CONFIG_KSU.
// KSU-Next v3.4.2 uses kprobes hooks, so keep those call sites harmless.
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/uidgid.h>
#include <linux/syscalls.h>
#include <linux/cred.h>
#include <asm/ptrace.h>
#include "selinux/selinux.h"

void escape_to_root_for_adb_root(void)
{
    struct cred *cred = prepare_creds();
    if (!cred) {
        return;
    }
    setup_selinux(KERNEL_SU_CONTEXT, cred);
    commit_creds(cred);
}

long __arm64_sys_close(const struct pt_regs *regs)
{
    return sys_close((unsigned int)regs->regs[0]);
}

struct filename;
struct seccomp_filter;
struct pt_regs;
struct task_struct;

bool ksu_init_rc_hook = true;
bool ksu_input_hook = true;

void seccomp_filter_release(struct task_struct *tsk)
{
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
}

void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
}

void ksu_selinux_hide_handle_second_stage(void)
{
}

int ksu_handle_execveat(int *fd, struct filename **filename_ptr,
                        void *argv, void *envp, int *flags)
{
    return 0;
}

int ksu_handle_faccessat(int *dfd, const char __user **filename_user,
                         int *mode, int *flags)
{
    return 0;
}

int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags)
{
    return 0;
}

int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,
                          void __user **arg)
{
    return 0;
}

