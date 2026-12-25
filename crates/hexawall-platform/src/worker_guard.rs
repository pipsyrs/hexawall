use std::io;
use std::process::Child;

/// Limits that the parent places on a worker. The worker must stay idle until
/// this is attached, and it stops when the guard is dropped (Windows only;
/// Unix workers limit themselves and exit when their input closes).
pub struct WorkerGuard {
    #[cfg(windows)]
    _job: std::os::windows::io::OwnedHandle,
}

#[cfg(unix)]
impl WorkerGuard {
    pub fn attach(_: &Child) -> io::Result<Self> {
        Ok(Self {})
    }
}

#[cfg(windows)]
impl WorkerGuard {
    pub fn attach(child: &Child) -> io::Result<Self> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        use windows::core::PCWSTR;

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        // One process means the worker cannot start others.
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = crate::WORKER_MEMORY_LIMIT as usize;

        // SAFETY: creates an unnamed job with default security.
        let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }?;
        // SAFETY: the handle was just created and has no other owner.
        let owned = unsafe { OwnedHandle::from_raw_handle(job.0) };
        // SAFETY: `limits` matches the information class and size, and both
        // handles stay open for the duration of the calls.
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of_val(&limits) as u32,
            )?;
            AssignProcessToJobObject(job, HANDLE(child.as_raw_handle()))?;
        }
        Ok(Self { _job: owned })
    }
}
