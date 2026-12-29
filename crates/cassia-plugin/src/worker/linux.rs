//! The sandbox of Linux: Landlock for files, seccomp for everything else.

use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// Where the libraries of the system are.
const SYSTEM: [&str; 6] = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/lib",
    "/etc/ld.so.cache",
];

pub fn down(library: &Path) -> Result<(), String> {
    files(library)?;
    calls()
}

fn files(library: &Path) -> Result<(), String> {
    let read = AccessFs::ReadFile | AccessFs::Execute;
    let folder = read | AccessFs::ReadDir;
    // Older kernels know fewer kinds of access. What they do not know cannot
    // be reached either, since seccomp refuses the calls.
    let mut rules = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V5))
        .and_then(|r| r.create())
        .map_err(|e| e.to_string())?;
    let own = PathFd::new(library).map_err(|e| e.to_string())?;
    rules = rules
        .add_rule(PathBeneath::new(own, read))
        .map_err(|e| e.to_string())?;
    for path in SYSTEM {
        let Ok(fd) = PathFd::new(path) else { continue };
        let access = if Path::new(path).is_dir() {
            folder
        } else {
            AccessFs::ReadFile.into()
        };
        rules = rules
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| e.to_string())?;
    }
    let status = rules.restrict_self().map_err(|e| e.to_string())?;
    match status.ruleset {
        RulesetStatus::NotEnforced => {
            Err("this kernel has no Landlock (Linux 5.13 or later is needed)".into())
        }
        _ => Ok(()),
    }
}

/// Calls that a plugin may make. None of them opens a connection, starts a
/// program or reaches another process.
const ALLOWED: &[libc::c_long] = &[
    libc::SYS_brk,
    libc::SYS_clock_getres,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_close,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_fstat,
    libc::SYS_futex,
    libc::SYS_getcwd,
    libc::SYS_getegid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getpid,
    libc::SYS_getrandom,
    libc::SYS_gettid,
    libc::SYS_gettimeofday,
    libc::SYS_getuid,
    libc::SYS_lseek,
    libc::SYS_madvise,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    libc::SYS_newfstatat,
    libc::SYS_openat,
    libc::SYS_pread64,
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_restart_syscall,
    libc::SYS_rseq,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_set_robust_list,
    libc::SYS_sigaltstack,
    libc::SYS_statx,
    libc::SYS_uname,
    libc::SYS_write,
    libc::SYS_writev,
];

#[cfg(target_arch = "x86_64")]
const ALLOWED_HERE: &[libc::c_long] = &[
    libc::SYS_arch_prctl,
    libc::SYS_open,
    libc::SYS_poll,
    libc::SYS_stat,
];
#[cfg(not(target_arch = "x86_64"))]
const ALLOWED_HERE: &[libc::c_long] = &[];

fn calls() -> Result<(), String> {
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| format!("{} is not supported", std::env::consts::ARCH))?;
    let when = |argument, op, value| -> Result<Vec<SeccompRule>, String> {
        let condition = SeccompCondition::new(argument, SeccompCmpArgLen::Dword, op, value)
            .map_err(|e| e.to_string())?;
        Ok(vec![
            SeccompRule::new(vec![condition]).map_err(|e| e.to_string())?,
        ])
    };
    let mut rules: Vec<(i64, Vec<SeccompRule>)> = ALLOWED
        .iter()
        .chain(ALLOWED_HERE)
        .map(|c| (*c, vec![]))
        .collect();
    // Threads are fine, processes are not.
    let thread = libc::CLONE_THREAD as u64;
    rules.push((
        libc::SYS_clone,
        when(0, SeccompCmpOp::MaskedEq(thread), thread)?,
    ));
    // `abort` sends a signal to its own process.
    let own = std::process::id().into();
    rules.push((libc::SYS_tgkill, when(0, SeccompCmpOp::Eq, own)?));

    let apply = |filter: Result<SeccompFilter, seccompiler::BackendError>| -> Result<(), String> {
        let program: BpfProgram = filter
            .and_then(TryInto::try_into)
            .map_err(|e| e.to_string())?;
        seccompiler::apply_filter(&program).map_err(|e| e.to_string())
    };
    // The flags of `clone3` are in memory, where a filter cannot see them.
    // This error makes C libraries use `clone` instead.
    let clone3 = [(libc::SYS_clone3, vec![])].into_iter().collect();
    let missing = SeccompAction::Errno(libc::ENOSYS as u32);
    let refused = SeccompAction::Errno(libc::EPERM as u32);
    let mut all: std::collections::BTreeMap<_, _> = rules.into_iter().collect();
    // Both filters run; the first one must let `clone3` reach the second.
    all.insert(libc::SYS_clone3, vec![]);
    // Setting another filter is itself a call, so the strict one comes last.
    apply(SeccompFilter::new(
        clone3,
        SeccompAction::Allow,
        missing,
        arch,
    ))?;
    apply(SeccompFilter::new(all, refused, SeccompAction::Allow, arch))
}
