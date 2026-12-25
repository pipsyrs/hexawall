#[derive(Debug, thiserror::Error)]
#[error("could not restrict the process: {0}")]
pub struct SandboxError(String);

/// Permanently removes rights the worker never needs: writing, network, and
/// starting programs. Must run before any thread is created.
///
/// Returns `false` if this system cannot enforce every restriction.
pub fn restrict_current_process() -> Result<bool, SandboxError> {
    os::restrict()
}

#[cfg(unix)]
fn failed(error: impl std::fmt::Display) -> SandboxError {
    SandboxError(error.to_string())
}

#[cfg(unix)]
fn limit_resources() -> Result<(), SandboxError> {
    use nix::sys::resource::{Resource, setrlimit};
    let limit = os::memory_in_use()?.saturating_add(crate::WORKER_MEMORY_LIMIT);
    setrlimit(Resource::RLIMIT_DATA, limit, limit).map_err(failed)?;
    // A core dump would write scanned content to disk.
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(failed)
}

#[cfg(target_os = "linux")]
mod os {
    use std::collections::BTreeMap;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus,
    };
    use nix::libc;
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};

    use super::{SandboxError, failed, limit_resources};

    /// Denied calls fail with EPERM. `io_uring_setup` is here because io_uring
    /// can open sockets without calling `socket`.
    const DENIED_CALLS: &[libc::c_long] = &[
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_io_uring_setup,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_kill,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
    ];

    /// Linux counts data only, of which a new process has next to nothing.
    pub fn memory_in_use() -> Result<u64, SandboxError> {
        Ok(0)
    }

    pub fn restrict() -> Result<bool, SandboxError> {
        limit_resources()?;
        let files_restricted = restrict_files()?;
        restrict_calls()?;
        Ok(files_restricted)
    }

    fn restrict_files() -> Result<bool, SandboxError> {
        let abi = ABI::V5;
        let status = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
            .and_then(|r| r.create())
            .map_err(failed)?
            .add_rule(PathBeneath::new(
                PathFd::new("/").map_err(failed)?,
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))
            .and_then(|r| r.restrict_self())
            .map_err(failed)?;
        Ok(status.ruleset != RulesetStatus::NotEnforced)
    }

    fn restrict_calls() -> Result<(), SandboxError> {
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(failed)?;
        let rules: BTreeMap<_, _> = DENIED_CALLS.iter().map(|call| (*call, vec![])).collect();
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )
        .map_err(failed)?;
        let program: BpfProgram = filter.try_into().map_err(failed)?;
        seccompiler::apply_filter(&program).map_err(failed)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::{CStr, c_char, c_int};
    use std::ptr;

    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    use super::{SandboxError, failed, limit_resources};

    const PROFILE: &CStr = c"(version 1)
        (allow default)
        (deny network*)
        (deny file-write*)
        (deny process-exec*)
        (deny process-fork)";

    // Deprecated by Apple without a replacement for command line programs.
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(error: *mut c_char);
    }

    /// macOS counts the whole address space, which is huge from the start, and
    /// refuses a limit below it. The smallest one it accepts is what is in use.
    pub fn memory_in_use() -> Result<u64, SandboxError> {
        const PRECISION: u64 = 1024 * 1024;

        let (_, hard) = getrlimit(Resource::RLIMIT_DATA).map_err(failed)?;
        let (mut refused, mut accepted) = (0, 1 << 48);
        setrlimit(Resource::RLIMIT_DATA, accepted, hard).map_err(failed)?;
        while accepted - refused > PRECISION {
            let middle = refused + (accepted - refused) / 2;
            match setrlimit(Resource::RLIMIT_DATA, middle, hard) {
                Ok(()) => accepted = middle,
                Err(_) => refused = middle,
            }
        }
        Ok(accepted)
    }

    pub fn restrict() -> Result<bool, SandboxError> {
        limit_resources()?;
        let mut error = ptr::null_mut();
        // SAFETY: the profile is a valid C string and `error` is a valid out pointer.
        if unsafe { sandbox_init(PROFILE.as_ptr(), 0, &mut error) } == 0 {
            return Ok(true);
        }
        if error.is_null() {
            return Err(failed("unknown error"));
        }
        // SAFETY: on failure the system returns a valid C string that we free once.
        let message = unsafe {
            let message = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            message
        };
        Err(failed(message))
    }
}

#[cfg(windows)]
mod os {
    use super::SandboxError;

    /// Only the limits in `WorkerGuard` apply on Windows for now. Blocking
    /// writes and network needs a restricted token, planned for phase 1.
    pub fn restrict() -> Result<bool, SandboxError> {
        Ok(false)
    }
}
