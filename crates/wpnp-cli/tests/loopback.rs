//! End-to-end runs of the `wpnp` binary against servers started by `wpnp` itself, all on 127.0.0.1.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command as Cmd;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_wpnp");
const WAIT: Duration = Duration::from_secs(20);

/// A running `wpnp` whose stdout is collected line by line. Killed on drop.
struct Proc {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
}

fn base(home: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.env_remove("RUST_LOG").env("XDG_CONFIG_HOME", home);
    c
}

impl Proc {
    fn spawn(home: &Path, args: &[&str]) -> Self {
        Self::spawn_env(home, args, &[])
    }

    fn spawn_env(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut child = base(home)
            .envs(env.iter().copied())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("wpnp starts");
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
            seen: Vec::new(),
        }
    }

    /// The next stdout line containing `needle`.
    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if line.contains(needle) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!("no line containing {needle:?}; saw {:#?}", self.seen)
                }
            }
        }
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}")
            .and_then(|()| stdin.flush())
            .expect("write to wpnp");
    }
}

#[cfg(unix)]
impl Proc {
    /// Stop (`STOP`) or resume (`CONT`) the process.
    fn signal(&self, sig: &str) {
        let status = Command::new("kill")
            .args([format!("-{sig}"), self.child.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(status.success());
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_tcp() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free tcp port")
        .port()
}

fn free_udp() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("free udp port")
        .port()
}

/// `run` a search until it prints a result or `WAIT` passes.
fn search_until_found(home: &Path, args: &[&str]) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        let out = run(home, args);
        if !out.trim().is_empty() || Instant::now() >= deadline {
            return out;
        }
    }
}

fn run(home: &Path, args: &[&str]) -> String {
    let out = Cmd::new(BIN)
        .env_remove("RUST_LOG")
        .env("XDG_CONFIG_HOME", home)
        .args(args)
        .timeout(Duration::from_secs(60))
        .output()
        .expect("wpnp runs");
    assert!(
        out.status.success(),
        "wpnp {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `a` then `b`.
fn cat<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<&'a str> {
    a.iter().chain(b).copied().collect()
}

fn last_word(line: &str) -> &str {
    line.rsplit(' ').next().expect("a word")
}

#[test]
fn cache_server_feeds_caches() {
    let home = TempDir::new().unwrap();
    let nodes = home.path().join("nodes.txt");
    std::fs::write(&nodes, "# test nodes\n203.0.113.5\n203.0.113.6:7000:7001\n").unwrap();
    let mut server = Proc::spawn(
        home.path(),
        &[
            "--port",
            "0",
            "cache-serve",
            "--nodes",
            nodes.to_str().unwrap(),
            "--bind",
            "127.0.0.1",
            "--udp-ports",
            "0",
        ],
    );
    let addr = server.wait_for("cache serving 2 node(s)");
    let addr = last_word(&addr).to_owned();

    let out = run(home.path(), &["--cache", &addr, "caches", "--json"]);
    let rows: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 2, "{out}");
    let find = |ip: &str| {
        rows.iter()
            .find(|r| r["ip"] == ip)
            .unwrap_or_else(|| panic!("{ip} missing in {out}"))
    };
    assert_eq!(find("203.0.113.5")["tcp_port"], 6699);
    assert_eq!(find("203.0.113.5")["udp_port"], 6257);
    assert_eq!(find("203.0.113.6")["tcp_port"], 7000);
    assert_eq!(find("203.0.113.6")["udp_port"], 7001);

    let table = run(home.path(), &["--cache", &addr, "caches"]);
    assert!(table.contains("203.0.113.6:7000"), "{table}");
}

#[test]
fn chat_room_roundtrip() {
    let home = TempDir::new().unwrap();
    let mut host = Proc::spawn(
        home.path(),
        &[
            "--port",
            "0",
            "chat",
            "host",
            "testroom",
            "--bind",
            "127.0.0.1",
            "--topic",
            "loopback topic",
        ],
    );
    let channel = host.wait_for("channel: ");
    let channel = last_word(&channel).to_owned();
    assert!(channel.starts_with("testroom_"), "{channel}");

    let mut alice = Proc::spawn(home.path(), &["--name", "alice", "chat", "join", &channel]);
    alice.wait_for("joined");
    alice.wait_for("topic: loopback topic");
    host.wait_for("alice");

    // A second user, scripted through stdin, talks and leaves.
    let mut bob = Cmd::new(BIN);
    let out = bob
        .env_remove("RUST_LOG")
        .env("XDG_CONFIG_HOME", home.path())
        .args(["--name", "bob", "chat", "join", &channel])
        .write_stdin("hello from bob\n/quit\n")
        .timeout(Duration::from_secs(30))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bob_out = String::from_utf8_lossy(&out.stdout);
    assert!(bob_out.contains("topic: loopback topic"), "{bob_out}");
    assert!(bob_out.contains("alice"), "bob saw alice listed: {bob_out}");

    alice.wait_for("<bob");
    host.wait_for("hello from bob");

    alice.send("/quit");
    host.wait_for("alice");
}

/// Deterministic, incompressible-looking content.
fn blob(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[3]
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn primary_share_search_and_get() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    let content = blob(250_000);
    std::fs::write(folder.path().join("zebra_quartz.bin"), &content).unwrap();

    let (tcp, udp, share_port, get_port) = (free_tcp(), free_udp(), free_tcp(), free_tcp());
    let (tcp_s, udp_s, share_s, get_s) = (
        tcp.to_string(),
        udp.to_string(),
        share_port.to_string(),
        get_port.to_string(),
    );
    let primary_addr = format!("127.0.0.1:{tcp}");

    let mut primary = Proc::spawn(
        home.path(),
        &[
            "--port",
            &tcp_s,
            "--udp-port",
            &udp_s,
            "--name",
            "testnode",
            "primary",
            "--bind",
            "127.0.0.1",
            "--no-caches",
            "--status-interval",
            "0",
        ],
    );
    primary.wait_for("primary listening");

    let net = [
        "--primary",
        primary_addr.as_str(),
        "--primary-udp",
        udp_s.as_str(),
    ];
    let mut sharer = Proc::spawn(
        home.path(),
        &cat(
            &net,
            &[
                "--port",
                &share_s,
                "--name",
                "sharer",
                "share",
                folder.path().to_str().unwrap(),
                "--hash-cache",
                home.path().join("hashes").to_str().unwrap(),
            ],
        ),
    );
    sharer.wait_for("sharing 1 file(s)");

    // Keyword search. "sharing" is printed once the list is sent, which can be before the
    // primary has indexed it, so search again until it shows up.
    let found = search_until_found(
        home.path(),
        &cat(
            &net,
            &["search", "zebra", "quartz", "--timeout", "3s", "--json"],
        ),
    );
    let hit: serde_json::Value =
        serde_json::from_str(found.lines().next().expect("one result")).unwrap();
    assert_eq!(found.lines().count(), 1, "{found}");
    assert_eq!(hit["size"], 250_000);
    assert!(hit["path"].as_str().unwrap().ends_with("zebra_quartz.bin"));
    let digest = hit["hash"].as_str().unwrap().to_owned();
    let user = hit["user_spec"].as_str().unwrap().to_owned();
    assert!(user.starts_with("sharer"), "{user}");

    // The same file by digest, and a miss.
    let by_hash = run(
        home.path(),
        &cat(
            &net,
            &["search", "--hash", &digest, "--timeout", "3s", "--json"],
        ),
    );
    assert_eq!(by_hash.lines().count(), 1, "{by_hash}");
    let miss = run(
        home.path(),
        &cat(&net, &["search", "nosuchword", "--timeout", "2s", "--json"]),
    );
    assert!(miss.trim().is_empty(), "{miss}");

    // Browse, then download by user and path (the size comes from the listing).
    let listing = run(home.path(), &cat(&net, &["browse", &user, "--json"]));
    assert!(listing.contains("zebra_quartz.bin"), "{listing}");
    let path = hit["path"].as_str().unwrap().to_owned();
    let got = run(
        home.path(),
        &cat(
            &net,
            &[
                "--port",
                &get_s,
                "get",
                &user,
                &path,
                "-o",
                out_dir.path().to_str().unwrap(),
            ],
        ),
    );
    let saved = std::path::PathBuf::from(got.trim());
    assert_eq!(saved, out_dir.path().join("zebra_quartz.bin"));
    assert_eq!(std::fs::read(&saved).unwrap(), content);

    // Fetching it again keeps the first copy and writes a second one beside it.
    let again = run(
        home.path(),
        &cat(
            &net,
            &[
                "--port",
                "0",
                "get",
                &user,
                &path,
                "-o",
                out_dir.path().to_str().unwrap(),
            ],
        ),
    );
    assert_eq!(
        std::path::PathBuf::from(again.trim()),
        out_dir.path().join("zebra_quartz (1).bin")
    );
    assert_eq!(std::fs::read(&saved).unwrap(), content);

    // And again through the search, into another folder.
    let second = TempDir::new().unwrap();
    let got = run(
        home.path(),
        &cat(
            &net,
            &[
                "--port",
                "0",
                "get",
                "--from-search",
                "zebra quartz",
                "--timeout",
                "3s",
                "-o",
                second.path().to_str().unwrap(),
            ],
        ),
    );
    assert_eq!(std::fs::read(got.trim()).unwrap(), content);

    // The sharer reported both uploads.
    sharer.wait_for("done, sent");
}

#[test]
fn primary_hosts_a_room() {
    let home = TempDir::new().unwrap();
    let (tcp, udp) = (free_tcp().to_string(), free_udp().to_string());
    let mut primary = Proc::spawn(
        home.path(),
        &[
            "--port",
            &tcp,
            "--udp-port",
            &udp,
            "primary",
            "--bind",
            "127.0.0.1",
            "--no-caches",
            "--status-interval",
            "0",
            "--host-room",
            "nodeinn",
            "--topic",
            "from the node",
        ],
    );
    let channel = primary.wait_for("channel: ");
    let channel = last_word(&channel).to_owned();
    assert!(channel.starts_with("nodeinn_"), "{channel}");

    // A room with nobody in it is not announced, so join first.
    let mut guest = Proc::spawn(home.path(), &["--name", "guest", "chat", "join", &channel]);
    guest.wait_for("topic: from the node");
    primary.wait_for("guest");

    // The node lists its own room for its secondaries.
    let addr = format!("127.0.0.1:{tcp}");
    let list = run(
        home.path(),
        &[
            "--primary",
            &addr,
            "--primary-udp",
            &udp,
            "chat",
            "list",
            "--wait",
            "3s",
            "--json",
        ],
    );
    assert!(
        list.contains(&format!("\"channel\":\"{channel}\"")),
        "{list}"
    );
}

#[test]
fn share_survives_a_primary_restart() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("walrus_ember.bin"), blob(40_000)).unwrap();

    let (tcp, udp, share_port) = (free_tcp(), free_udp(), free_tcp());
    let (tcp_s, udp_s, share_s) = (tcp.to_string(), udp.to_string(), share_port.to_string());
    let primary_addr = format!("127.0.0.1:{tcp}");
    let start_primary = || {
        let mut p = Proc::spawn(
            home.path(),
            &[
                "--port",
                &tcp_s,
                "--udp-port",
                &udp_s,
                "--name",
                "testnode",
                "primary",
                "--bind",
                "127.0.0.1",
                "--no-caches",
                "--status-interval",
                "0",
            ],
        );
        p.wait_for("primary listening");
        p
    };
    let primary = start_primary();

    let net = [
        "--primary",
        primary_addr.as_str(),
        "--primary-udp",
        udp_s.as_str(),
    ];
    let mut sharer = Proc::spawn(
        home.path(),
        &cat(
            &net,
            &[
                "--port",
                &share_s,
                "--name",
                "sharer",
                "--retry-min",
                "1s",
                "--retry-max",
                "2s",
                "share",
                folder.path().to_str().unwrap(),
                "--hash-cache",
                home.path().join("hashes").to_str().unwrap(),
            ],
        ),
    );
    sharer.wait_for("sharing 1 file(s)");
    let search = || {
        search_until_found(
            home.path(),
            &cat(
                &net,
                &["search", "walrus", "ember", "--timeout", "3s", "--json"],
            ),
        )
    };
    assert_eq!(search().lines().count(), 1);

    // The primary dies: the sharer says so, keeps trying, and the new primary knows nothing yet.
    drop(primary);
    sharer.wait_for("lost the primary");
    sharer.wait_for("reconnect failed");

    let _primary = start_primary();
    let line = sharer.wait_for("reconnected as");
    assert!(line.contains("sharing 1 file(s)"), "{line}");
    let found = search();
    assert_eq!(found.lines().count(), 1, "{found}");
    let hit: serde_json::Value = serde_json::from_str(found.lines().next().unwrap()).unwrap();
    assert_eq!(hit["size"], 40_000);
    assert!(hit["user_spec"].as_str().unwrap().starts_with("sharer"));
}

#[test]
fn pm_listener_survives_a_primary_restart() {
    let home = TempDir::new().unwrap();
    let (tcp, udp) = (free_tcp(), free_udp());
    let (tcp_s, udp_s) = (tcp.to_string(), udp.to_string());
    let primary_addr = format!("127.0.0.1:{tcp}");
    let start_primary = || {
        let mut p = Proc::spawn(
            home.path(),
            &[
                "--port",
                &tcp_s,
                "--udp-port",
                &udp_s,
                "--name",
                "testnode",
                "primary",
                "--bind",
                "127.0.0.1",
                "--no-caches",
                "--status-interval",
                "0",
            ],
        );
        p.wait_for("primary listening");
        p
    };
    let primary = start_primary();
    let net = [
        "--primary",
        primary_addr.as_str(),
        "--primary-udp",
        udp_s.as_str(),
    ];
    let mut listener = Proc::spawn(
        home.path(),
        &cat(
            &net,
            &[
                "--name",
                "pmlisten",
                "--retry-min",
                "1s",
                "--retry-max",
                "2s",
                "pm",
                "--listen",
            ],
        ),
    );
    listener.wait_for("listening as");

    drop(primary);
    listener.wait_for("lost the primary");
    let _primary = start_primary();
    let line = listener.wait_for("reconnected as");
    let name = last_word(&line).to_owned();

    run(
        home.path(),
        &cat(
            &net,
            &["--name", "sender", "pm", &name, "after", "the", "restart"],
        ),
    );
    listener.wait_for("after the restart");
}

#[test]
fn chat_client_rejoins_a_restarted_host() {
    let home = TempDir::new().unwrap();
    let port = free_tcp();
    let port_s = port.to_string();
    let start_host = || {
        let mut h = Proc::spawn(
            home.path(),
            &[
                "--port",
                &port_s,
                "chat",
                "host",
                "testroom",
                "--bind",
                "127.0.0.1",
            ],
        );
        let channel = h.wait_for("channel: ");
        (h, last_word(&channel).to_owned())
    };
    let (host, channel) = start_host();
    let mut alice = Proc::spawn(
        home.path(),
        &[
            "--name",
            "alice",
            "--retry-min",
            "1s",
            "--retry-max",
            "2s",
            "chat",
            "join",
            &channel,
        ],
    );
    alice.wait_for("joined");

    drop(host);
    alice.wait_for("connection lost");
    let (mut host, again) = start_host();
    assert_eq!(
        again, channel,
        "the restarted host has the same channel name"
    );
    alice.wait_for("rejoined");
    host.wait_for("alice");
}

// ---- OpenNap ----

/// `wpnp nap SERVER --user NICK ...` runs against one server.
struct Nap<'a> {
    home: &'a Path,
    server: String,
}

impl Nap<'_> {
    fn args(&self, user: &str, rest: &[&str]) -> Vec<String> {
        let mut v = vec![
            "nap".to_owned(),
            self.server.clone(),
            "--user".into(),
            user.into(),
            "--password".into(),
            "pw".into(),
        ];
        v.extend(rest.iter().map(|s| (*s).to_owned()));
        v
    }

    fn run(&self, user: &str, rest: &[&str]) -> String {
        let args = self.args(user, rest);
        run(
            self.home,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    fn fails(&self, user: &str, rest: &[&str]) -> bool {
        let args = self.args(user, rest);
        !Cmd::new(BIN)
            .env_remove("RUST_LOG")
            .env("XDG_CONFIG_HOME", self.home)
            .args(&args)
            .timeout(Duration::from_secs(30))
            .output()
            .unwrap()
            .status
            .success()
    }

    fn spawn(&self, user: &str, rest: &[&str]) -> Proc {
        let args = self.args(user, rest);
        Proc::spawn(
            self.home,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    /// Run until the output satisfies `ok` (a share takes a moment to reach the index).
    fn run_until(&self, user: &str, rest: &[&str], ok: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let out = self.run(user, rest);
            if ok(&out) || Instant::now() > deadline {
                return out;
            }
            thread::sleep(Duration::from_millis(300));
        }
    }
}

fn nap_server(home: &Path, port: u16, extra: &[&str]) -> Proc {
    let bind = format!("127.0.0.1:{port}");
    let mut p = Proc::spawn(
        home,
        &cat(
            &[
                "nap-server",
                "--bind",
                &bind,
                "--status-interval",
                "0",
                // The tests log in over and over from one address.
                "--login-interval",
                "0s",
                "--register-interval",
                "0s",
                "--max-accounts-per-ip",
                "0",
            ],
            extra,
        ),
    );
    p.wait_for("listening on");
    p
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn nap_share_search_get_pm_chat() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    let content = blob(250_000);
    std::fs::write(folder.path().join("zebra_quartz.bin"), &content).unwrap();
    let cache = home.path().join("hashes");
    let (cache, folder_s, dir) = (
        cache.to_str().unwrap(),
        folder.path().to_str().unwrap(),
        out_dir.path().to_str().unwrap(),
    );

    let port = free_tcp();
    let _server = nap_server(
        home.path(),
        port,
        &["--name", "testnap", "--channel", "#lobby:Welcome"],
    );
    let nap = Nap {
        home: home.path(),
        server: format!("127.0.0.1:{port}"),
    };

    let share_port = free_tcp().to_string();
    let mut sharer = nap.spawn(
        "sharer",
        &[
            "--data-port",
            &share_port,
            "share",
            folder_s,
            "--hash-cache",
            cache,
        ],
    );
    sharer.wait_for("sharing 1 file(s)");

    // Server information.
    let motd = nap.run("seeker", &["motd"]);
    assert!(motd.contains("server:"), "{motd}");
    let stats = nap.run("seeker", &["stats"]);
    assert!(stats.contains("users:"), "{stats}");

    // Search, once the share has reached the index; a miss; a filter that excludes the hit.
    let found = nap.run_until(
        "seeker",
        &["search", "zebra", "quartz", "--timeout", "2s", "--json"],
        |o| !o.trim().is_empty(),
    );
    assert_eq!(found.lines().count(), 1, "{found}");
    let hit: serde_json::Value = serde_json::from_str(found.lines().next().unwrap()).unwrap();
    assert_eq!(hit["size"], 250_000);
    assert_eq!(hit["user"], "sharer");
    let path = hit["path"].as_str().unwrap().to_owned();
    assert!(path.ends_with("zebra_quartz.bin"), "{path}");
    let miss = nap.run(
        "seeker",
        &["search", "nosuchword", "--timeout", "1s", "--json"],
    );
    assert!(miss.trim().is_empty(), "{miss}");
    let filtered = nap.run(
        "seeker",
        &[
            "search",
            "zebra",
            "--size",
            ">=999999999",
            "--timeout",
            "1s",
            "--json",
        ],
    );
    assert!(filtered.trim().is_empty(), "{filtered}");

    // Browse and whois.
    let listing = nap.run("seeker", &["browse", "sharer", "--json"]);
    assert_eq!(listing.lines().count(), 1, "{listing}");
    let who = nap.run("seeker", &["whois", "sharer"]);
    assert!(who.contains("sharer"), "{who}");

    // Get: the uploader listens, so the downloader connects to it.
    let got = nap.run(
        "getter",
        &["get", "sharer", &path, "-o", dir, "--data-port", "0"],
    );
    let dest = out_dir.path().join("zebra_quartz.bin");
    assert_eq!(std::fs::read(&dest).unwrap(), content, "{got}");

    // Get by search; the name is taken, so the copy gets another one.
    let got = nap.run(
        "getter",
        &[
            "get",
            "--from-search",
            "zebra quartz",
            "-o",
            dir,
            "--data-port",
            "0",
        ],
    );
    assert_eq!(
        std::fs::read_dir(out_dir.path()).unwrap().count(),
        2,
        "{got}"
    );

    // Get from a firewalled uploader: it connects to the port the downloader listens on.
    drop(sharer);
    let mut sharer2 = nap.spawn(
        "sharer2",
        &["--data-port", "0", "share", folder_s, "--hash-cache", cache],
    );
    sharer2.wait_for("sharing 1 file(s)");
    let out2 = TempDir::new().unwrap();
    let get_port = free_tcp().to_string();
    let pushed = nap.run(
        "getter2",
        &[
            "get",
            "sharer2",
            &path,
            "-o",
            out2.path().to_str().unwrap(),
            "--data-port",
            &get_port,
        ],
    );
    assert_eq!(
        std::fs::read(out2.path().join("zebra_quartz.bin")).unwrap(),
        content,
        "{pushed}"
    );

    // Private messages; one to nobody is an error.
    let mut recv = nap.spawn("pmrecv", &["pm", "--listen"]);
    recv.wait_for("listening as pmrecv");
    nap.run("pmsend", &["pm", "pmrecv", "hello", "there"]);
    let line = recv.wait_for("hello there");
    assert!(line.contains("<pmsend>"), "{line}");
    assert!(nap.fails("pmsend", &["pm", "nobodyhere", "hi"]));

    // Channels.
    let mut alice = nap.spawn("alice", &["chat", "join", "#lobby"]);
    alice.wait_for("joined #lobby as alice");
    let mut bob = nap.spawn("bob", &["chat", "join", "#lobby"]);
    bob.wait_for("joined #lobby as bob");
    alice.wait_for("bob joined");
    bob.send("hello alice");
    alice.wait_for("<bob> hello alice");
    alice.send("/me waves");
    bob.wait_for("* alice waves");
    let listed = nap.run("seeker", &["chat", "list", "--json"]);
    let lobby: serde_json::Value = listed
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["channel"] == "#lobby")
        .expect("#lobby is listed");
    assert_eq!(lobby["users"], 2);
    assert_eq!(lobby["topic"], "Welcome");
}

#[test]
fn nap_servers_link_and_search_across() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("yak_opal.bin"), blob(40_000)).unwrap();
    let (pa, pb) = (free_tcp(), free_tcp());

    let to_b = format!("beta.nap@127.0.0.1:{pb}:pw");
    let _a = nap_server(
        home.path(),
        pa,
        &["--name", "alpha.nap", "--link", &to_b, "--no-auto-link"],
    );
    let to_a = format!("alpha.nap@127.0.0.1:{pa}:pw");
    let mut b = nap_server(
        home.path(),
        pb,
        &["--name", "beta.nap", "--link", &to_a, "--link-retry", "1s"],
    );
    b.wait_for("link up with alpha.nap");
    let on_a = Nap {
        home: home.path(),
        server: format!("127.0.0.1:{pa}"),
    };
    let on_b = Nap {
        home: home.path(),
        server: format!("127.0.0.1:{pb}"),
    };

    let cache = home.path().join("hashes");
    // Two firewalled users cannot transfer, so the server does not match them to each other.
    let share_port = free_tcp().to_string();
    let mut sharer = on_a.spawn(
        "sharer",
        &[
            "--data-port",
            &share_port,
            "share",
            folder.path().to_str().unwrap(),
            "--hash-cache",
            cache.to_str().unwrap(),
        ],
    );
    sharer.wait_for("sharing 1 file(s)");

    let found = on_b.run_until(
        "seeker",
        &["search", "yak", "opal", "--timeout", "2s", "--json"],
        |o| !o.trim().is_empty(),
    );
    let hit: serde_json::Value =
        serde_json::from_str(found.lines().next().expect("a result across the link")).unwrap();
    assert_eq!(hit["user"], "sharer");
    assert_eq!(hit["size"], 40_000);

    // A search that stays on the local server does not cross.
    let local = on_b.run(
        "seeker",
        &["search", "yak", "--local-only", "--timeout", "1s", "--json"],
    );
    assert!(local.trim().is_empty(), "{local}");

    // A private message across the link.
    let mut recv = on_a.spawn("pmrecv", &["pm", "--listen"]);
    recv.wait_for("listening as pmrecv");
    on_b.run("pmsend", &["pm", "pmrecv", "across", "the", "link"]);
    recv.wait_for("across the link");
}

#[test]
fn nap_share_survives_a_server_restart() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("walrus_ember.bin"), blob(40_000)).unwrap();
    let port = free_tcp();
    let nap = Nap {
        home: home.path(),
        server: format!("127.0.0.1:{port}"),
    };
    let server = nap_server(home.path(), port, &[]);

    let share_port = free_tcp().to_string();
    let cache = home.path().join("hashes");
    let mut sharer = nap.spawn(
        "sharer",
        &[
            "--data-port",
            &share_port,
            "--retry-min",
            "1s",
            "--retry-max",
            "2s",
            "share",
            folder.path().to_str().unwrap(),
            "--hash-cache",
            cache.to_str().unwrap(),
        ],
    );
    sharer.wait_for("sharing 1 file(s)");

    drop(server);
    sharer.wait_for("lost the server");
    sharer.wait_for("reconnect failed");
    // The data port stays open while the server is away: uploads do not depend on the session.
    assert!(std::net::TcpStream::connect(format!("127.0.0.1:{share_port}")).is_ok());

    let _server = nap_server(home.path(), port, &[]);
    let line = sharer.wait_for("reconnected as");
    assert!(line.contains("sharing 1 file(s)"), "{line}");
    assert!(line.ends_with(&format!("on port {share_port}")), "{line}");
    let found = nap.run_until(
        "seeker",
        &["search", "walrus", "ember", "--timeout", "2s", "--json"],
        |o| !o.trim().is_empty(),
    );
    let hit: serde_json::Value =
        serde_json::from_str(found.lines().next().expect("a hit")).unwrap();
    assert_eq!(hit["user"], "sharer");
    assert_eq!(hit["size"], 40_000);
}

// Pauses the downloader with SIGSTOP/SIGCONT.
#[cfg(unix)]
#[test]
fn nap_transfer_survives_a_server_restart() {
    let home = TempDir::new().unwrap();
    let folder = TempDir::new().unwrap();
    let out = TempDir::new().unwrap();
    // Larger than the socket buffers, so a stopped downloader leaves the upload in flight.
    let content = blob(48 << 20);
    std::fs::write(folder.path().join("big_manatee.bin"), &content).unwrap();
    let port = free_tcp();
    let nap = Nap {
        home: home.path(),
        server: format!("127.0.0.1:{port}"),
    };
    let server = nap_server(home.path(), port, &[]);

    let share_port = free_tcp().to_string();
    let cache = home.path().join("hashes");
    let mut sharer = nap.spawn(
        "sharer",
        &[
            "--data-port",
            &share_port,
            "--retry-min",
            "1s",
            "--retry-max",
            "2s",
            "share",
            folder.path().to_str().unwrap(),
            "--hash-cache",
            cache.to_str().unwrap(),
        ],
    );
    sharer.wait_for("sharing 1 file(s)");
    let found = nap.run_until(
        "seeker",
        &["search", "big", "manatee", "--timeout", "2s", "--json"],
        |o| !o.trim().is_empty(),
    );
    let hit: serde_json::Value =
        serde_json::from_str(found.lines().next().expect("a hit")).unwrap();
    let path = hit["path"].as_str().unwrap().to_owned();

    let get_port = free_tcp().to_string();
    let mut getter = nap.spawn(
        "getter",
        &[
            "get",
            "sharer",
            &path,
            "-o",
            out.path().to_str().unwrap(),
            "--data-port",
            &get_port,
        ],
    );
    // Wait until bytes arrive, then stall the downloader.
    let partial = out.path().join("big_manatee.bin.wpnp-part");
    let deadline = Instant::now() + WAIT;
    while std::fs::metadata(&partial).map_or(0, |m| m.len()) == 0 {
        assert!(Instant::now() < deadline, "the download does not start");
        thread::sleep(Duration::from_millis(20));
    }
    getter.signal("STOP");
    sharer.wait_for("started at");

    // Both sessions end while the transfer is in flight.
    drop(server);
    sharer.wait_for("lost the server");
    let _server = nap_server(home.path(), port, &[]);
    sharer.wait_for("reconnected as");
    getter.signal("CONT");
    getter.wait_for(&format!("{}", out.path().join("big_manatee.bin").display()));
    assert_eq!(
        std::fs::read(out.path().join("big_manatee.bin")).unwrap(),
        content
    );
    let done = sharer.wait_for("done, sent");
    assert!(done.contains("upload"), "{done}");
}

#[test]
fn nap_server_administrators_come_from_files_and_the_environment() {
    let home = TempDir::new().unwrap();
    let admins = home.path().join("admins");
    std::fs::write(&admins, "# accounts\nroot:from-file\n").unwrap();
    let pw = home.path().join("pw");
    std::fs::write(&pw, "from-file\n").unwrap();
    let port = free_tcp();
    let bind = format!("127.0.0.1:{port}");
    let mut server = Proc::spawn_env(
        home.path(),
        &[
            "nap-server",
            "--bind",
            &bind,
            "--status-interval",
            "0",
            "--login-interval",
            "0s",
            "--register-interval",
            "0s",
            "--admin-file",
            admins.to_str().unwrap(),
            "--admin",
            "boss",
        ],
        &[("WPNP_NAP_ADMIN_PASSWORD", "from-env")],
    );
    server.wait_for("listening on");
    let nap = Nap {
        home: home.path(),
        server: bind,
    };
    // The password file and the environment variable log in; the level is administrator.
    let who = run(
        home.path(),
        &[
            "nap",
            &nap.server,
            "--user",
            "root",
            "--password-file",
            pw.to_str().unwrap(),
            "whois",
            "root",
        ],
    );
    assert!(who.contains("Admin"), "{who}");
    let boss = Cmd::new(BIN)
        .env_remove("RUST_LOG")
        .env("XDG_CONFIG_HOME", home.path())
        .env("WPNP_NAP_PASSWORD", "from-env")
        .args(["nap", &nap.server, "--user", "boss", "whois", "boss"])
        .timeout(Duration::from_secs(30))
        .output()
        .unwrap();
    assert!(boss.status.success());
    assert!(String::from_utf8_lossy(&boss.stdout).contains("Admin"));
    // A wrong password is refused: the account exists before anyone can claim it.
    assert!(nap.fails("root", &["--password", "guess", "whois", "root"]));
}
