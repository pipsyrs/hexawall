use std::io;
use std::path::{Path, PathBuf};

/// The worker is trusted code, so it is only taken from the program's own folder.
pub fn installed_worker() -> io::Result<PathBuf> {
    let program = std::env::current_exe()?.canonicalize()?;
    let name = format!("hexawall-worker{}", std::env::consts::EXE_SUFFIX);
    Ok(program.with_file_name(name))
}

/// A link named by the user is followed; links found while scanning are not.
pub fn resolve_root(path: &Path) -> io::Result<PathBuf> {
    if path.is_symlink() {
        path.canonicalize()
    } else {
        std::path::absolute(path)
    }
}
