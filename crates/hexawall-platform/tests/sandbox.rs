//! Checks what a restricted process can still do. The sandbox is permanent, so
//! the test runs it in a copy of itself and cleans up from the outside.
#![allow(clippy::unwrap_used)]

fn main() {
    #[cfg(unix)]
    unix::main();
}

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::path::Path;
    use std::process::Command;

    const CHILD: &str = "HEXAWALL_SANDBOX_TEST";

    pub fn main() {
        if let Some(dir) = std::env::var_os(CHILD) {
            return check(Path::new(&dir));
        }
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .env(CHILD, dir.path())
            .status()
            .unwrap();
        assert!(status.success(), "sandbox checks failed");
    }

    fn start_program() -> bool {
        Command::new("/bin/sh")
            .args(["-c", "true"])
            .status()
            .is_ok()
    }

    fn check(dir: &Path) {
        let existing = dir.join("existing");
        fs::write(&existing, "content").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let sends_udp =
            || UdpSocket::bind("127.0.0.1:0").is_ok_and(|s| s.send_to(b"x", address).is_ok());
        // Every action must work before the sandbox, or the checks prove nothing.
        assert!(TcpStream::connect(address).is_ok());
        assert!(sends_udp());
        assert!(start_program());

        let complete = hexawall_platform::restrict_current_process().unwrap();

        assert_eq!(fs::read_to_string(&existing).unwrap(), "content");
        assert!(fs::read_dir(dir).unwrap().next().is_some());
        assert!(std::thread::spawn(|| 1).join().is_ok());

        let limit = usize::try_from(hexawall_platform::WORKER_MEMORY_LIMIT).unwrap();
        let can_hold = |size| Vec::<u8>::new().try_reserve_exact(size).is_ok();
        assert!(can_hold(limit / 2), "half the memory limit must be usable");
        assert!(!can_hold(limit * 2), "memory must be limited");

        assert!(TcpStream::connect(address).is_err(), "TCP must be blocked");
        assert!(!sends_udp(), "UDP must be blocked");
        assert!(!start_program(), "starting programs must be blocked");
        if complete {
            assert!(fs::write(dir.join("new"), "x").is_err());
            assert!(fs::write(&existing, "x").is_err());
            assert!(fs::rename(&existing, dir.join("moved")).is_err());
            assert!(fs::remove_file(&existing).is_err());
        }
        println!("sandbox checks passed (all restrictions active: {complete})");
    }
}
