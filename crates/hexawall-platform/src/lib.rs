//! Everything that differs between Linux, Windows, and macOS.

mod autostart;
mod files;
mod held_file;
mod lock;
mod ownership;
mod places;
mod processes;
mod sandbox;
mod worker_guard;

pub use autostart::{AUTOSTART, MINIMIZED, is_autostart, set_autostart};
pub use files::{is_virtual_directory, open_for_scan};
pub use held_file::HeldFile;
pub use lock::{LockError, is_locked, lockable, set_locked};
pub use ownership::{is_owned_only_by_user, last_change, same_disk, stored_size};
pub use places::{
    autostart_folders, data_folder, is_system_path, local_disks, program_folders, remote_mounts,
    temporary_folders,
};
pub use processes::{Processes, running_programs};
pub use sandbox::{SandboxError, restrict_current_process};
pub use worker_guard::WorkerGuard;

/// Memory one worker may use before the operating system stops it.
pub const WORKER_MEMORY_LIMIT: u64 = 1024 * 1024 * 1024;
