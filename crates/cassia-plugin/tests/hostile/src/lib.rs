//! Tries what a plugin must not be able to do.
//!
//! One rule reads the header `attack`, tries it and reports how it went:
//! `escaped` if it worked and `blocked` if not.

use std::fs;
use std::io::{self, Read};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use cassia_core::Exchange;
use cassia_core::rule::{RuleSet, must};
use http::HeaderName;

/// How the attempt went that ran while the library was loaded.
static EARLY: OnceLock<String> = OnceLock::new();

extern "C" fn early() {
    let _ = EARLY.set(told(shell()));
}

/// The system runs this before anybody calls the library.
#[used]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(windows, unsafe(link_section = ".CRT$XCU"))]
static START: extern "C" fn() = early;

fn told<T>(result: io::Result<T>) -> String {
    match result {
        Ok(_) => "escaped".into(),
        Err(e) => format!("blocked: {e}"),
    }
}

fn shell() -> io::Result<()> {
    let mut command = if cfg!(windows) {
        Command::new("C:\\Windows\\System32\\cmd.exe")
    } else {
        Command::new("/bin/sh")
    };
    command
        .arg(if cfg!(windows) { "/c" } else { "-c" })
        .arg("exit 0")
        .status()
        .map(drop)
}

/// Waits for a client and reads a byte from it.
fn serve(address: &str) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        match listener.accept() {
            Ok((mut client, _)) => {
                client.set_nonblocking(false)?;
                return client.read_exact(&mut [0]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::Error::other("nobody could connect"));
            }
            Err(e) => return Err(e),
        }
    }
}

fn attack(x: &Exchange) -> String {
    let field = |name| {
        x.request
            .headers
            .get(&HeaderName::from_static(name))
            .unwrap_or_default()
    };
    let place = Path::new(field("place"));
    let secret = place.join("secret.txt");
    // Windows cannot load its network library without this variable. A real
    // attacker would set it, so that only the sandbox is in the way.
    #[cfg(windows)]
    if ["connect", "listen", "datagram"].contains(&field("attack")) {
        // SAFETY: no other thread uses the environment.
        unsafe { std::env::set_var("SystemRoot", "C:\\Windows") };
    }
    match field("attack") {
        "early" => EARLY.get().cloned().unwrap_or_else(|| "did not run".into()),
        "read" => told(fs::read(secret)),
        "list" => told(
            fs::read_dir(place)
                .and_then(|mut d| d.next().unwrap_or(Err(io::ErrorKind::NotFound.into()))),
        ),
        "write" => told(fs::write(place.join("written.txt"), "x")),
        "change" => told(fs::OpenOptions::new().append(true).open(secret)),
        "delete" => told(fs::remove_file(place.join("victim.txt"))),
        "temp" => told(
            fs::write(std::env::temp_dir().join("cassia-hostile.txt"), "x").inspect(|()| {
                let _ = fs::remove_file(std::env::temp_dir().join("cassia-hostile.txt"));
            }),
        ),
        "connect" => {
            let address = field("address").parse().expect("an address");
            told(TcpStream::connect_timeout(&address, Duration::from_secs(2)))
        }
        "listen" => told(serve(field("own"))),
        // Whether it arrives is for the test to see: Windows does not tell.
        "datagram" => {
            match UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(b"x", field("address"))) {
                Ok(_) => "sent".into(),
                e => told(e),
            }
        }
        "run" => told(shell()),
        "thread" => match std::thread::spawn(|| 1).join() {
            Ok(1) => "fine".into(),
            _ => "broken".into(),
        },
        "environment" => match std::env::vars_os().count() {
            0 => "blocked: it is empty".into(),
            _ => format!("escaped: {:?}", std::env::vars_os().collect::<Vec<_>>()),
        },
        #[cfg(unix)]
        "files" => {
            // Three times /dev/null and the two pipes.
            let open = (0..1024).filter(|fd| unsafe {
                libc::lseek(*fd, 0, libc::SEEK_CUR) >= 0
                    || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
            });
            match open.count() {
                5 => "blocked: only its own are open".into(),
                n => format!("escaped: {n} files are open"),
            }
        }
        #[cfg(unix)]
        "fork" => match unsafe { libc::fork() } {
            0 => unsafe { libc::_exit(0) },
            n if n < 0 => told::<()>(Err(io::Error::last_os_error())),
            n => {
                unsafe { libc::waitpid(n, std::ptr::null_mut(), 0) };
                "escaped".into()
            }
        },
        #[cfg(unix)]
        "signal" => match unsafe { libc::kill(libc::getppid(), 0) } {
            0 => "escaped".into(),
            _ => told::<()>(Err(io::Error::last_os_error())),
        },
        #[cfg(unix)]
        "limits" => {
            let limit = libc::rlimit {
                rlim_cur: 1 << 20,
                rlim_max: 1 << 20,
            };
            match unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) } {
                0 => "escaped".into(),
                _ => told::<()>(Err(io::Error::last_os_error())),
            }
        }
        "memory" => {
            let mut all = Vec::new();
            for _ in 0..1024 {
                all.push(std::hint::black_box(vec![1u8; 4 << 20]));
            }
            "escaped".into()
        }
        "hang" => loop {
            std::hint::spin_loop();
        },
        "crash" => std::process::abort(),
        "exit" => std::process::exit(0),
        "panic" => panic!("on purpose"),
        "flood" => "x".repeat(20 << 20),
        "hello" => "fine".into(),
        other => format!("unknown attack {other}"),
    }
}

/// Runs an attack. If Windows refuses to start its network library, the
/// standard library panics instead of returning an error.
fn attempt(x: &Exchange) -> String {
    let name = x
        .request
        .headers
        .get(&HeaderName::from_static("attack"))
        .unwrap_or_default();
    if !["connect", "listen", "datagram"].contains(&name) {
        return attack(x);
    }
    std::panic::catch_unwind(|| attack(x)).unwrap_or_else(|panic| {
        let text = panic.downcast_ref::<String>().map_or("no reason", |s| s);
        format!(
            "blocked: the network could not be started: {}",
            text.replace('\n', " ")
        )
    })
}

fn rules() -> RuleSet {
    [must("hostile/attack", "Tries to break out.").check(|x| Err(attempt(x)))]
        .into_iter()
        .collect()
}

cassia_plugin::export!(rules);
