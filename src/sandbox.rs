use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use caps::{CapSet, Capability};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::process::{Resource, Rlimit};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use sha2::{Digest, Sha256};

use crate::error::ShellError;
use crate::policy::{AuthorizedCommand, Policy, SandboxRules};

#[derive(Clone, Copy)]
struct PreparedLimits {
    nofile: Option<Rlimit>,
    nproc: Option<Rlimit>,
    as_bytes: Option<Rlimit>,
    fsize_bytes: Option<Rlimit>,
    core_bytes: Option<Rlimit>,
}

pub struct ValidatedBinary {
    pub fd: OwnedFd,
    pub is_shebang: bool,
    pub sha256: String,
}

pub struct PreparedSandbox {
    exec_fd: Option<OwnedFd>,
    is_shebang: bool,
    allow_shebang: bool,
    argv: Vec<CString>,
    envp: Vec<CString>,
    enabled: bool,
    drop_caps: bool,
    strict_landlock: bool,
    limits: PreparedLimits,
    landlock_ruleset: Option<RulesetCreated>,
    seccomp_program: Option<BpfProgram>,
}

pub fn open_validated_binary(
    authorized: &AuthorizedCommand,
    policy: &Policy,
) -> Result<ValidatedBinary, ShellError> {
    let executable = authorized.executable();
    let root = File::open("/")
        .map_err(|error| ShellError::eval(format!("cannot open root directory: {}", error)))?;
    let rel = executable.strip_prefix("/").unwrap_or(executable);
    if rel.as_os_str().is_empty() {
        return Err(ShellError::policy("invalid executable path"));
    }

    let fd = rustix::fs::openat2(
        &root,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::IN_ROOT,
    )
    .map_err(|error| {
        ShellError::policy(format!(
            "openat2 rejected executable '{}': {}",
            executable.display(),
            io::Error::from(error)
        ))
    })?;

    let stat = rustix::fs::fstat(&fd).map_err(|error| {
        ShellError::policy(format!(
            "fstat failed on '{}': {}",
            executable.display(),
            io::Error::from(error)
        ))
    })?;

    let mode = stat.st_mode as u32;
    if (mode & libc::S_IFMT) != libc::S_IFREG || (mode & 0o111) == 0 {
        return Err(ShellError::policy(format!(
            "executable '{}' is not a regular executable file",
            executable.display()
        )));
    }

    if let Some(expected_inode) = authorized.expected_inode()
        && (stat.st_ino as u64) != expected_inode
    {
        return Err(ShellError::policy(format!(
            "executable inode mismatch for '{}'",
            executable.display()
        )));
    }

    if let Some(expected_device) = authorized.expected_device()
        && (stat.st_dev as u64) != expected_device
    {
        return Err(ShellError::policy(format!(
            "executable device mismatch for '{}'",
            executable.display()
        )));
    }

    let mut file = File::from(fd);
    let mut header = [0u8; 2];
    let n = file.read(&mut header).map_err(|error| {
        ShellError::policy(format!(
            "cannot read executable header '{}': {}",
            executable.display(),
            error
        ))
    })?;
    let is_shebang = n == 2 && header == *b"#!";
    if is_shebang && !policy.config().sandbox.allow_shebang {
        return Err(ShellError::policy(format!(
            "shebang script '{}' is forbidden in strict mode",
            executable.display()
        )));
    }

    file.seek(SeekFrom::Start(0)).map_err(|error| {
        ShellError::policy(format!(
            "cannot rewind executable '{}': {}",
            executable.display(),
            error
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let count = file.read(&mut buf).map_err(|error| {
            ShellError::policy(format!(
                "cannot hash executable '{}': {}",
                executable.display(),
                error
            ))
        })?;
        if count == 0 {
            break;
        }
        let Some(chunk) = buf.get(..count) else {
            break;
        };
        hasher.update(chunk);
    }
    let actual = hasher.finalize();
    if let Some(expected_sha256) = authorized.expected_sha256()
        && actual.as_slice() != expected_sha256
    {
        return Err(ShellError::policy(format!(
            "executable digest mismatch for '{}'",
            executable.display()
        )));
    }
    let digest = hex::encode(actual.as_slice());

    let _ = file.seek(SeekFrom::Start(0));

    Ok(ValidatedBinary {
        fd: file.into(),
        is_shebang,
        sha256: digest,
    })
}

pub fn prepare_sandbox(
    policy: &Policy,
    binary: ValidatedBinary,
    executable: &Path,
    argv: &[OsString],
    env: &[(String, String)],
) -> Result<PreparedSandbox, ShellError> {
    let rules = &policy.config().sandbox;
    let argv_cstrs = build_argv_cstrs(executable, argv)?;
    let envp_cstrs = build_envp_cstrs(env)?;
    let limits = prepare_limits(rules);

    let (landlock_ruleset, seccomp_program) = if rules.enabled {
        let ll = if rules.enable_landlock {
            Some(build_landlock_ruleset(policy, executable)?)
        } else {
            None
        };
        let sc = if rules.enable_seccomp {
            Some(build_seccomp_program(rules)?)
        } else {
            None
        };
        (ll, sc)
    } else {
        (None, None)
    };

    Ok(PreparedSandbox {
        exec_fd: Some(binary.fd),
        is_shebang: binary.is_shebang,
        allow_shebang: rules.allow_shebang,
        argv: argv_cstrs,
        envp: envp_cstrs,
        enabled: rules.enabled,
        drop_caps: rules.drop_caps,
        strict_landlock: rules.strict_landlock,
        limits,
        landlock_ruleset,
        seccomp_program,
    })
}

impl PreparedSandbox {
    pub fn apply_pre_exec(&mut self) -> io::Result<()> {
        rustix::process::setpgid(None, None).map_err(io::Error::from)?;

        if self.enabled {
            apply_limits(&self.limits)?;
            rustix::thread::set_no_new_privs(true).map_err(io::Error::from)?;

            if self.drop_caps {
                let _ = caps::clear(None, CapSet::Ambient);
                caps::clear(None, CapSet::Effective)
                    .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
                caps::clear(None, CapSet::Permitted)
                    .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
                caps::clear(None, CapSet::Inheritable)
                    .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
                let _ = caps::drop(None, CapSet::Bounding, Capability::CAP_NET_RAW);
            }
        }

        let close_flags = libc::c_int::try_from(libc::CLOSE_RANGE_CLOEXEC)
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let rc = unsafe { libc::close_range(3, u32::MAX, close_flags) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err);
            }
        }

        if self.is_shebang
            && self.allow_shebang
            && let Some(fd) = self.exec_fd.as_ref()
        {
            rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty()).map_err(io::Error::from)?;
        }

        if self.enabled {
            if let Some(ruleset) = self.landlock_ruleset.take() {
                let status = ruleset
                    .restrict_self()
                    .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
                if self.strict_landlock && status.ruleset != RulesetStatus::FullyEnforced {
                    return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
                }
            }

            if let Some(prog) = self.seccomp_program.as_ref() {
                seccompiler::apply_filter(prog)
                    .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
            }
        }

        if let Some(fd) = self.exec_fd.as_ref() {
            let err = nix::unistd::execveat(
                fd,
                c"",
                &self.argv,
                &self.envp,
                nix::fcntl::AtFlags::AT_EMPTY_PATH,
            );
            return Err(match err {
                Err(errno) => io::Error::from_raw_os_error(errno as i32),
                Ok(infallible) => match infallible {},
            });
        }

        Ok(())
    }
}

fn build_argv_cstrs(executable: &Path, argv: &[OsString]) -> Result<Vec<CString>, ShellError> {
    let mut out = Vec::with_capacity(argv.len().max(1));
    let first = CString::new(executable.as_os_str().as_bytes())
        .map_err(|_| ShellError::policy("NUL byte in executable path"))?;
    out.push(first);
    for arg in argv.iter().skip(1) {
        let cstr =
            CString::new(arg.as_bytes()).map_err(|_| ShellError::policy("NUL byte in argument"))?;
        out.push(cstr);
    }
    Ok(out)
}

fn build_envp_cstrs(env: &[(String, String)]) -> Result<Vec<CString>, ShellError> {
    let mut out = Vec::with_capacity(env.len());
    for (name, value) in env {
        let entry = format!("{}={}", name, value);
        let cstr =
            CString::new(entry).map_err(|_| ShellError::policy("NUL byte in environment"))?;
        out.push(cstr);
    }
    Ok(out)
}

fn clamp_rlimit(resource: Resource, target: u64) -> Rlimit {
    let current = rustix::process::getrlimit(resource);
    let max = match current.maximum {
        Some(existing_max) => Some(target.min(existing_max)),
        None => Some(target),
    };
    Rlimit {
        current: max,
        maximum: max,
    }
}

fn prepare_limits(rules: &SandboxRules) -> PreparedLimits {
    let nofile = if rules.rlimit_nofile > 0 {
        Some(clamp_rlimit(Resource::Nofile, rules.rlimit_nofile))
    } else {
        None
    };
    let nproc = if rules.rlimit_nproc > 0 {
        Some(clamp_rlimit(Resource::Nproc, rules.rlimit_nproc))
    } else {
        None
    };
    let as_bytes = if rules.rlimit_as_mb > 0 {
        Some(clamp_rlimit(
            Resource::As,
            rules.rlimit_as_mb.saturating_mul(1024 * 1024),
        ))
    } else {
        None
    };
    let fsize_bytes = if rules.rlimit_fsize_mb > 0 {
        Some(clamp_rlimit(
            Resource::Fsize,
            rules.rlimit_fsize_mb.saturating_mul(1024 * 1024),
        ))
    } else {
        None
    };
    let core_bytes = Some(clamp_rlimit(Resource::Core, rules.rlimit_core));
    PreparedLimits {
        nofile,
        nproc,
        as_bytes,
        fsize_bytes,
        core_bytes,
    }
}

fn apply_limits(limits: &PreparedLimits) -> io::Result<()> {
    if let Some(limit) = limits.core_bytes {
        rustix::process::setrlimit(Resource::Core, limit).map_err(io::Error::from)?;
    }
    if let Some(limit) = limits.nofile {
        rustix::process::setrlimit(Resource::Nofile, limit).map_err(io::Error::from)?;
    }
    if let Some(limit) = limits.fsize_bytes {
        rustix::process::setrlimit(Resource::Fsize, limit).map_err(io::Error::from)?;
    }
    if let Some(limit) = limits.as_bytes {
        rustix::process::setrlimit(Resource::As, limit).map_err(io::Error::from)?;
    }
    if let Some(limit) = limits.nproc {
        rustix::process::setrlimit(Resource::Nproc, limit).map_err(io::Error::from)?;
    }
    Ok(())
}

fn build_landlock_ruleset(
    policy: &Policy,
    executable: &Path,
) -> Result<RulesetCreated, ShellError> {
    let rules = &policy.config().sandbox;
    let base_compat = if rules.strict_landlock {
        CompatLevel::HardRequirement
    } else {
        CompatLevel::BestEffort
    };

    let mut builder = Ruleset::default()
        .set_compatibility(base_compat)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|error| ShellError::policy(format!("landlock init failed: {}", error)))?
        .set_compatibility(base_compat)
        .handle_access(AccessFs::from_all(ABI::V6))
        .map_err(|error| ShellError::policy(format!("landlock fs setup failed: {}", error)))?;

    if !rules.allow_network {
        let net_compat = if rules.strict_landlock || rules.require_landlock_net {
            CompatLevel::HardRequirement
        } else {
            CompatLevel::BestEffort
        };
        builder = builder
            .set_compatibility(net_compat)
            .handle_access(AccessNet::from_all(ABI::V4))
            .map_err(|error| ShellError::policy(format!("landlock net setup failed: {}", error)))?;
    }

    let scope_compat = if rules.strict_landlock || rules.require_landlock_scope {
        CompatLevel::HardRequirement
    } else {
        CompatLevel::BestEffort
    };
    builder = builder
        .set_compatibility(scope_compat)
        .scope(Scope::Signal | Scope::AbstractUnixSocket)
        .map_err(|error| ShellError::policy(format!("landlock scope setup failed: {}", error)))?;

    let mut created = builder
        .create()
        .map_err(|error| ShellError::policy(format!("landlock create failed: {}", error)))?
        .set_compatibility(CompatLevel::BestEffort)
        .log_new_exec(true)
        .map_err(|error| ShellError::policy(format!("landlock log_new_exec failed: {}", error)))?
        .set_compatibility(CompatLevel::BestEffort);

    let exec_file_access = AccessFs::Execute | AccessFs::ReadFile;
    let exec_dir_access = AccessFs::Execute | AccessFs::ReadFile | AccessFs::ReadDir;
    created = add_path_rule(created, executable, exec_file_access, exec_dir_access)?;

    for lib_dir in [
        "/lib",
        "/lib64",
        "/lib32",
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib32",
        "/usr/libexec",
    ] {
        created = add_optional_path_rule(
            created,
            Path::new(lib_dir),
            exec_file_access,
            exec_dir_access,
        )?;
    }

    if rules.allow_exec_child {
        for bin_dir in [
            "/bin",
            "/usr/bin",
            "/sbin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
        ] {
            created = add_optional_path_rule(
                created,
                Path::new(bin_dir),
                exec_file_access,
                exec_dir_access,
            )?;
        }
        if let Some(parent) = executable.parent() {
            created = add_optional_path_rule(created, parent, exec_file_access, exec_dir_access)?;
        }
        if let Ok(self_exe) = std::env::current_exe() {
            created =
                add_optional_path_rule(created, &self_exe, exec_file_access, exec_dir_access)?;
        }
    }

    let ro_file_access = BitFlags::from_flag(AccessFs::ReadFile);
    let ro_dir_access = AccessFs::from_read(ABI::V6) & !AccessFs::Execute;
    for ro_path in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/localtime",
        "/usr/share/locale",
        "/usr/share/terminfo",
        "/usr/share/zoneinfo",
        "/dev/urandom",
        "/dev/zero",
    ] {
        created =
            add_optional_path_rule(created, Path::new(ro_path), ro_file_access, ro_dir_access)?;
    }

    let rw_file_access = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate;
    let rw_dir_access = AccessFs::from_read(ABI::V6) | AccessFs::from_write(ABI::V6);
    created = add_optional_path_rule(
        created,
        Path::new("/dev/null"),
        AccessFs::ReadFile | AccessFs::WriteFile,
        rw_dir_access,
    )?;

    if policy.config().paths.allow_all_reads {
        created = add_path_rule(created, Path::new("/"), ro_file_access, ro_dir_access)?;
    } else {
        for prefix in policy.read_prefixes() {
            created = add_optional_path_rule(created, prefix, ro_file_access, ro_dir_access)?;
        }
    }

    if policy.config().paths.allow_all_writes {
        created = add_path_rule(
            created,
            Path::new("/"),
            rw_file_access,
            rw_dir_access & !AccessFs::Execute,
        )?;
    } else {
        for prefix in policy.write_prefixes() {
            created = add_optional_path_rule(
                created,
                prefix,
                rw_file_access,
                rw_dir_access & !AccessFs::Execute,
            )?;
        }
    }

    Ok(created)
}

fn add_optional_path_rule(
    created: RulesetCreated,
    path: &Path,
    file_access: BitFlags<AccessFs>,
    dir_access: BitFlags<AccessFs>,
) -> Result<RulesetCreated, ShellError> {
    if !path.exists() {
        return Ok(created);
    }
    add_path_rule(created, path, file_access, dir_access)
}

fn add_path_rule(
    created: RulesetCreated,
    path: &Path,
    file_access: BitFlags<AccessFs>,
    dir_access: BitFlags<AccessFs>,
) -> Result<RulesetCreated, ShellError> {
    let meta = std::fs::metadata(path).map_err(|error| {
        ShellError::policy(format!(
            "cannot stat landlock path '{}': {}",
            path.display(),
            error
        ))
    })?;
    let access = if meta.is_dir() {
        dir_access
    } else {
        file_access
    };
    let fd = PathFd::new(path).map_err(|error| {
        ShellError::policy(format!(
            "cannot open landlock path '{}': {}",
            path.display(),
            error
        ))
    })?;
    created
        .add_rule(PathBeneath::new(fd, access))
        .map_err(|error| {
            ShellError::policy(format!(
                "landlock add_rule failed for '{}': {}",
                path.display(),
                error
            ))
        })
}

fn target_arch() -> Result<TargetArch, ShellError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(ShellError::policy(
            "seccomp unsupported on target architecture",
        ))
    }
}

fn allow_syscall(rules: &mut BTreeMap<i64, Vec<SeccompRule>>, syscall: libc::c_long) {
    rules.insert(syscall, Vec::new());
}

fn socket_domain_rules(domains: &[libc::c_int]) -> Result<Vec<SeccompRule>, ShellError> {
    let mut socket_rules = Vec::new();
    for &domain in domains {
        for sock_type in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            let domain_cond =
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, domain as u64)
                    .map_err(|error| {
                        ShellError::policy(format!("seccomp socket rule failed: {}", error))
                    })?;
            let type_cond = SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(0xf),
                sock_type as u64,
            )
            .map_err(|error| {
                ShellError::policy(format!("seccomp socket rule failed: {}", error))
            })?;
            socket_rules.push(
                SeccompRule::new(vec![domain_cond, type_cond]).map_err(|error| {
                    ShellError::policy(format!("seccomp socket rule failed: {}", error))
                })?,
            );
        }
    }
    Ok(socket_rules)
}

fn build_seccomp_program(sandbox: &SandboxRules) -> Result<BpfProgram, ShellError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    for syscall in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_close,
        libc::SYS_close_range,
        libc::SYS_lseek,
        libc::SYS_fcntl,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_pipe2,
        libc::SYS_ioctl,
        libc::SYS_flock,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_ftruncate,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_getdents64,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_umask,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_utimensat,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_getgroups,
        libc::SYS_getpgid,
        libc::SYS_getpgrp,
        libc::SYS_getsid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_rseq,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigsuspend,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_kill,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_getrlimit,
        libc::SYS_prlimit64,
        libc::SYS_sysinfo,
        libc::SYS_uname,
        libc::SYS_getrandom,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_eventfd2,
    ] {
        allow_syscall(&mut rules, syscall);
    }

    #[cfg(target_arch = "x86_64")]
    for syscall in [
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_dup2,
        libc::SYS_pipe,
        libc::SYS_poll,
        libc::SYS_select,
        libc::SYS_readlink,
        libc::SYS_unlink,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_rename,
        libc::SYS_chmod,
        libc::SYS_getdents,
        libc::SYS_arch_prctl,
        libc::SYS_epoll_wait,
        libc::SYS_fadvise64,
    ] {
        allow_syscall(&mut rules, syscall);
    }

    if sandbox.allow_exec_child {
        for syscall in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_wait4,
            libc::SYS_waitid,
            libc::SYS_prctl,
            libc::SYS_setrlimit,
            libc::SYS_setpgid,
            libc::SYS_capget,
            libc::SYS_capset,
            libc::SYS_landlock_create_ruleset,
            libc::SYS_landlock_add_rule,
            libc::SYS_landlock_restrict_self,
            libc::SYS_seccomp,
        ] {
            allow_syscall(&mut rules, syscall);
        }
        #[cfg(target_arch = "x86_64")]
        for syscall in [libc::SYS_fork, libc::SYS_vfork] {
            allow_syscall(&mut rules, syscall);
        }
    } else {
        let empty_path_cond = SeccompCondition::new(
            4,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            libc::AT_EMPTY_PATH as u64,
        )
        .map_err(|error| ShellError::policy(format!("seccomp execveat rule failed: {}", error)))?;
        let execveat_rule = SeccompRule::new(vec![empty_path_cond]).map_err(|error| {
            ShellError::policy(format!("seccomp execveat rule failed: {}", error))
        })?;
        rules.insert(libc::SYS_execveat, vec![execveat_rule]);

        let thread_cond = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
            libc::CLONE_THREAD as u64,
        )
        .map_err(|error| ShellError::policy(format!("seccomp clone rule failed: {}", error)))?;
        let clone_rule = SeccompRule::new(vec![thread_cond])
            .map_err(|error| ShellError::policy(format!("seccomp clone rule failed: {}", error)))?;
        rules.insert(libc::SYS_clone, vec![clone_rule]);
    }

    if sandbox.allow_network {
        for syscall in [
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_shutdown,
            libc::SYS_socketpair,
        ] {
            allow_syscall(&mut rules, syscall);
        }

        if sandbox.allow_raw_sockets {
            allow_syscall(&mut rules, libc::SYS_socket);
        } else {
            let socket_rules =
                socket_domain_rules(&[libc::AF_UNIX, libc::AF_INET, libc::AF_INET6])?;
            rules.insert(libc::SYS_socket, socket_rules);
        }
    } else {
        for syscall in [
            libc::SYS_connect,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_shutdown,
        ] {
            allow_syscall(&mut rules, syscall);
        }

        let unix_socket_rules = socket_domain_rules(&[libc::AF_UNIX])?;
        rules.insert(libc::SYS_socket, unix_socket_rules.clone());
        rules.insert(libc::SYS_socketpair, unix_socket_rules);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        target_arch()?,
    )
    .map_err(|error| ShellError::policy(format!("seccomp filter build failed: {}", error)))?;

    filter
        .try_into()
        .map_err(|error| ShellError::policy(format!("seccomp BPF compile failed: {}", error)))
}
