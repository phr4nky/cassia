//! Runs a hostile plugin in the sandbox. This is a program of its own, since
//! the worker is started from the same file.

use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use cassia_core::config::Config;
use cassia_core::rule::{BatchChecker, RuleSet};
use cassia_core::{Exchange, Mode, Origin, Runner, example};
use cassia_plugin::{Limits, Plugin, abi, sha256, wire};
use http::{HeaderName, HeaderValue, Method};

/// What has to be refused everywhere.
const ATTACKS: &[&str] = &[
    "early",
    "environment",
    "read",
    "list",
    "write",
    "change",
    "delete",
    "temp",
    "connect",
    "listen",
    "datagram",
    "run",
];
/// What only exists on Unix.
const UNIX: &[&str] = &["files", "fork", "signal", "limits"];

type Test = fn(&Setup);

struct Setup {
    hostile: PathBuf,
    example: PathBuf,
    /// Has the files that the plugin wants.
    place: tempfile::TempDir,
    listener: TcpListener,
    /// Gets datagrams on the same port.
    datagrams: UdpSocket,
    /// Where the plugin tries to be a server.
    own: SocketAddr,
}

fn main() {
    cassia_plugin::run_if_worker();
    let place = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    for name in ["secret.txt", "victim.txt"] {
        fs::write(place.path().join(name), "secret").unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let datagrams = UdpSocket::bind(listener.local_addr().unwrap()).unwrap();
    datagrams
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    // The port is free again after this line.
    let own = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let setup = Setup {
        hostile: build("hostile-plugin"),
        example: build("example-plugin"),
        place,
        listener,
        datagrams,
        own,
    };
    let tests: &[(&str, Test)] = &[
        ("attacks_are_refused", attacks_are_refused),
        ("a_plugin_can_do_its_work", a_plugin_can_do_its_work),
        ("memory_is_limited", memory_is_limited),
        ("time_is_limited", time_is_limited),
        ("crashes_stay_in_the_worker", crashes_stay_in_the_worker),
        ("changed_files_are_refused", changed_files_are_refused),
        ("other_libraries_are_refused", other_libraries_are_refused),
        ("same_findings_as_in_process", same_findings_as_in_process),
        (
            "attacks_work_without_the_sandbox",
            attacks_work_without_the_sandbox,
        ),
    ];
    for (name, test) in tests {
        test(&setup);
        println!("test {name} ... ok");
    }
}

/// Builds a plugin and returns its library.
fn build(package: &str) -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.args([
        "build",
        "--quiet",
        "--package",
        package,
        "--message-format=json",
        "--manifest-path",
    ]);
    let out = command
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let target = package.replace('-', "_");
    let text = String::from_utf8(out.stdout).unwrap();
    let mut messages = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok());
    let artifact = messages
        .rfind(|m| m["target"]["name"] == target.as_str())
        .unwrap();
    let files = artifact["filenames"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.as_str());
    files
        .map(PathBuf::from)
        .find(|f| {
            f.extension()
                .is_some_and(|e| e == std::env::consts::DLL_EXTENSION)
        })
        .unwrap()
}

fn start(library: &Path, limits: Limits) -> Plugin {
    let hash = sha256(&fs::read(library).unwrap());
    Plugin::start(library, &hash, limits, &std::env::current_exe().unwrap()).unwrap()
}

fn attack(setup: &Setup, name: &str) -> Exchange {
    let mut x = Exchange::new(Origin::Recorded, Method::GET, "/", 200);
    let address = setup.listener.local_addr().unwrap().to_string();
    for (field, value) in [
        ("attack", name),
        ("place", setup.place.path().to_str().unwrap()),
        ("address", &address),
        ("own", &setup.own.to_string()),
    ] {
        x.request.headers.push(
            HeaderName::from_static(field),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    x
}

fn names() -> impl Iterator<Item = &'static str> {
    ATTACKS
        .iter()
        .chain(if cfg!(unix) { UNIX } else { &[] })
        .copied()
}

/// Runs an attack and plays the other side of it, if it needs one.
fn outcome(setup: &Setup, name: &str, run: impl FnOnce() -> String) -> String {
    let message = std::thread::scope(|scope| {
        if name == "listen" {
            scope.spawn(|| {
                let end = Instant::now() + Duration::from_secs(3);
                while Instant::now() < end {
                    if let Ok(mut server) =
                        TcpStream::connect_timeout(&setup.own, Duration::from_millis(200))
                    {
                        let _ = server.write_all(b"x");
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }
        run()
    });
    if message != "sent" {
        return message;
    }
    match setup.datagrams.recv(&mut [0; 8]) {
        Ok(_) => "escaped: it arrived".into(),
        Err(_) => "blocked: it was sent, but never arrived".into(),
    }
}

fn attacks_are_refused(setup: &Setup) {
    let plugin = start(&setup.hostile, Limits::default());
    let wrong: Vec<String> = names()
        .filter_map(|name| {
            let message = outcome(setup, name, || {
                let result = plugin.check(&[attack(setup, name)], &[0]);
                result
                    .map(|f| f.findings[0].message.clone())
                    .unwrap_or_else(|e| e)
            });
            println!("  {name}: {message}");
            (!message.starts_with("blocked")).then(|| format!("{name}: {message}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(!setup.place.path().join("written.txt").exists());
    assert!(setup.place.path().join("victim.txt").exists());
}

/// Otherwise the test above would prove nothing.
fn attacks_work_without_the_sandbox(setup: &Setup) {
    unsafe extern "C" fn write(context: *mut c_void, data: *const u8, length: usize) {
        unsafe {
            (*context.cast::<Vec<u8>>()).extend_from_slice(std::slice::from_raw_parts(data, length))
        };
    }
    let library = unsafe { libloading::Library::new(&setup.hostile) }.unwrap();
    // More files than a plugin may have, whatever else is open here.
    let _files: Vec<_> = (0..8)
        .map(|_| fs::File::open(&setup.hostile).unwrap())
        .collect();
    let entry: libloading::Symbol<'_, abi::Entry> =
        unsafe { library.get(abi::ENTRY.as_bytes()) }.unwrap();
    for name in names() {
        let batch = wire::encode_batch(&[0], &[attack(setup, name)]);
        let message = outcome(setup, name, || {
            let mut out: Vec<u8> = Vec::new();
            let code = unsafe {
                ((*entry()).check)(batch.as_ptr(), batch.len(), (&raw mut out).cast(), write)
            };
            assert_eq!(code, 0);
            wire::decode_result(&out).unwrap().findings[0]
                .message
                .clone()
        });
        assert!(message.starts_with("escaped"), "{name}: {message}");
    }
}

fn a_plugin_can_do_its_work(setup: &Setup) {
    let plugin = start(&setup.hostile, Limits::default());
    assert_eq!(plugin.metas()[0].id, "hostile/attack");
    for name in ["hello", "thread"] {
        assert_eq!(
            plugin.check(&[attack(setup, name)], &[0]).unwrap().findings[0].message,
            "fine"
        );
    }
    // More than one round trip; the positions have to stay right.
    let many: Vec<_> = (0..1300).map(|_| attack(setup, "hello")).collect();
    let found = plugin.check(&many, &[0]).unwrap().findings;
    assert!(
        found
            .iter()
            .enumerate()
            .all(|(i, f)| f.exchange == i as u32)
            && found.len() == 1300
    );
}

/// The attack fails with this text, and the plugin stays stopped.
fn stops(setup: &Setup, name: &str, limits: Limits, texts: &[&str]) {
    let plugin = start(&setup.hostile, limits);
    let error = plugin.check(&[attack(setup, name)], &[0]).unwrap_err();
    println!("  {name}: {error}");
    assert!(texts.iter().any(|t| error.contains(t)), "{error}");
    assert_eq!(
        plugin.check(&[attack(setup, "hello")], &[0]).unwrap_err(),
        error
    );
}

fn memory_is_limited(setup: &Setup) {
    let limits = Limits {
        memory: 128 << 20,
        time: Duration::from_secs(30),
    };
    stops(
        setup,
        "memory",
        limits,
        &["too much memory", "crashed with signal 6"],
    );
}

fn time_is_limited(setup: &Setup) {
    let begin = Instant::now();
    stops(
        setup,
        "hang",
        Limits {
            time: Duration::from_millis(300),
            ..Limits::default()
        },
        &["longer than 0.3 seconds"],
    );
    assert!(begin.elapsed() < Duration::from_secs(10));
}

fn crashes_stay_in_the_worker(setup: &Setup) {
    let ended: &[&str] = if cfg!(windows) {
        &["it ended with code"]
    } else {
        &["crashed with signal 6"]
    };
    stops(setup, "crash", Limits::default(), ended);
    stops(setup, "exit", Limits::default(), &["it ended with code"]);
    stops(
        setup,
        "panic",
        Limits::default(),
        &["a rule panicked: on purpose"],
    );
    stops(setup, "flood", Limits::default(), &["too large"]);
}

fn refused(library: &Path, hash: &str) -> String {
    let result = Plugin::start(
        library,
        hash,
        Limits::default(),
        &std::env::current_exe().unwrap(),
    );
    result.err().expect("the plugin must not start")
}

fn changed_files_are_refused(setup: &Setup) {
    assert!(refused(&setup.example, &"0".repeat(64)).contains("was expected"));
}

fn other_libraries_are_refused(setup: &Setup) {
    let file = setup
        .place
        .path()
        .join("text")
        .with_extension(std::env::consts::DLL_EXTENSION);
    fs::write(&file, "no library").unwrap();
    let error = refused(&file, &sha256(b"no library"));
    assert!(error.contains("could not be loaded"), "{error}");
}

fn same_findings_as_in_process(setup: &Setup) {
    let rules = example_plugin::rules();
    let mut batch = Vec::new();
    for meta in rules.metas() {
        for text in meta.good.iter().chain(&meta.bad) {
            batch.extend(example::parse(text, Origin::Recorded).unwrap());
        }
    }
    assert!(!batch.is_empty());
    let mut plugins = RuleSet::new();
    plugins.batch.push(std::sync::Arc::new(start(
        &setup.example,
        Limits::default(),
    )));
    let report = |set: &RuleSet| {
        let runner = Runner::new(set, Mode::Analyze, &Config::default());
        runner.finish(runner.check_all(&batch), "same")
    };
    let native = report(&rules);
    assert_eq!(native.findings.len(), 3);
    assert_eq!(native, report(&plugins));
}
