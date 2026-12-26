#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::{CStr, OsString};
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use codex_ssh_bridge::config::{Config, HostLimitOverrides, HostProfile};
use codex_ssh_bridge::job_protocol::{JobLogEncoding, JobState};
use codex_ssh_bridge::mcp::{Content, ToolCallContext, ToolService, WireBudget};
use codex_ssh_bridge::output::OutputStore;
use codex_ssh_bridge::remote::{
    ApplyPatchRequest, EncodedValue, ListRequest, ReadEntry, ReadRequest, RemoteBridge,
    RemoteFileKind, RemoteJobIdRequest, RemoteJobListRequest, RemoteJobLogsRequest,
    RemoteJobStartRequest, RemoteMcpCallRequest, RemoteMcpCloseRequest, RemoteMcpListOutput,
    RemoteMcpListRequest, RemoteRunRequest, RemoteSkillsRequest, RunShell, SearchRequest,
    ShellName, StatEntry, StatRequest, ValueEncoding, WriteEncoding, WriteMode, WriteOperation,
    WriteRequest,
};
use codex_ssh_bridge::ssh::{RuntimePaths, SshRunner};
use codex_ssh_bridge::{ErrorCode, quote};
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const BASH_HOST: &str = "real-bash";
const SH_ONLY_HOST: &str = "real-sh-only";
const WRONG_KEY_HOST: &str = "real-wrong-key";

struct RealSshFixture {
    _tree: TempDir,
    root: PathBuf,
    remote_home: PathBuf,
    client_config: PathBuf,
    ssh_wrapper: PathBuf,
    daemon: Option<Child>,
    daemon_pid: u32,
}

fn fixture_or_skip<T>(setup: Result<T, String>, required: bool) -> Option<T> {
    match setup {
        Ok(fixture) => Some(fixture),
        Err(reason) if required => {
            panic!("required real SSH integration unavailable: {reason}")
        }
        Err(_) => None,
    }
}

#[test]
fn required_mode_skips_unavailable_setup_only_when_not_required() {
    let reason = "fixture bind was denied";
    assert_eq!(fixture_or_skip::<()>(Err(reason.to_owned()), false), None);
}

#[test]
#[should_panic(expected = "required real SSH integration unavailable: fixture bind was denied")]
fn required_mode_panics_with_original_setup_reason_when_required() {
    let _ = fixture_or_skip::<()>(Err("fixture bind was denied".to_owned()), true);
}

impl RealSshFixture {
    fn start() -> Result<Self, String> {
        for executable in ["/usr/sbin/sshd", "/usr/bin/ssh", "/usr/bin/ssh-keygen"] {
            if !Path::new(executable).is_file() {
                return Err(format!("required executable is unavailable: {executable}"));
            }
        }
        if !Path::new("/run/sshd").is_dir() {
            return Err("sshd privilege-separation directory /run/sshd is unavailable".to_owned());
        }

        let tree = tempfile::Builder::new()
            .prefix("codex-real-ssh-")
            .tempdir()
            .map_err(|error| format!("cannot create fixture directory: {error}"))?;
        set_mode(tree.path(), 0o700)?;
        let root = tree.path().join("remote-root");
        fs::create_dir(&root).map_err(display_io("cannot create remote root"))?;
        set_mode(&root, 0o700)?;
        fs::create_dir(root.join("cwd space'quote"))
            .map_err(display_io("cannot create quoting fixture directory"))?;
        fs::write(root.join("seed.txt"), b"alpha needle omega\nsecond line\n")
            .map_err(display_io("cannot write seed file"))?;
        let remote_home = tree.path().join("remote-home");
        fs::create_dir(&remote_home).map_err(display_io("cannot create remote home"))?;
        set_mode(&remote_home, 0o700)?;

        let host_key = tree.path().join("host_ed25519");
        let wrong_host_key = tree.path().join("wrong_host_ed25519");
        let client_key = tree.path().join("client_ed25519");
        generate_ed25519_key(&host_key)?;
        generate_ed25519_key(&wrong_host_key)?;
        generate_ed25519_key(&client_key)?;

        let authorized_keys = tree.path().join("authorized_keys");
        fs::copy(client_key.with_extension("pub"), &authorized_keys)
            .map_err(display_io("cannot create authorized_keys"))?;
        set_mode(&authorized_keys, 0o600)?;

        let no_bash_bin = tree.path().join("no-bash-bin");
        fs::create_dir(&no_bash_bin).map_err(display_io("cannot create no-Bash PATH"))?;
        populate_path_without_bash(&no_bash_bin)?;

        let dispatcher = tree.path().join("forced-command.sh");
        fs::write(
            &dispatcher,
            format!(
                "#!/bin/sh\nset -eu\nexport HOME={}\nif [ \"${{CODEX_TEST_NO_BASH:-0}}\" = 1 ]; then\n    PATH={}\n    export PATH\nfi\nexec /bin/sh -c \"${{SSH_ORIGINAL_COMMAND:?missing SSH_ORIGINAL_COMMAND}}\"\n",
                quote::shell_word(config_path(&remote_home)?)
                    .map_err(|error| format!("cannot quote remote home: {error:?}"))?,
                quote::shell_word(
                    no_bash_bin
                        .to_str()
                        .ok_or_else(|| "fixture path is not UTF-8".to_owned())?
                )
                .map_err(|error| format!("cannot quote no-Bash PATH: {error:?}"))?,
            ),
        )
        .map_err(display_io("cannot write forced-command dispatcher"))?;
        set_mode(&dispatcher, 0o700)?;

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("cannot reserve a localhost port: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("cannot inspect reserved localhost port: {error}"))?
            .port();
        if port < 1024 {
            return Err(format!(
                "OS selected an unexpectedly privileged port: {port}"
            ));
        }
        drop(listener);

        let username = current_username()?;
        let pid_file = tree.path().join("sshd.pid");
        let daemon_config = tree.path().join("sshd_config");
        fs::write(
            &daemon_config,
            format!(
                concat!(
                    "Port {port}\n",
                    "ListenAddress 127.0.0.1\n",
                    "AddressFamily inet\n",
                    "HostKey {host_key}\n",
                    "PidFile {pid_file}\n",
                    "AuthorizedKeysFile {authorized_keys}\n",
                    "StrictModes no\n",
                    "PubkeyAuthentication yes\n",
                    "AuthenticationMethods publickey\n",
                    "PasswordAuthentication no\n",
                    "KbdInteractiveAuthentication no\n",
                    "UsePAM no\n",
                    "PermitRootLogin no\n",
                    "AllowUsers {username}\n",
                    "AllowAgentForwarding no\n",
                    "AllowTcpForwarding local\n",
                    "PermitOpen 127.0.0.1:*\n",
                    "X11Forwarding no\n",
                    "PermitTunnel no\n",
                    "PermitTTY no\n",
                    "GatewayPorts no\n",
                    "PermitUserEnvironment no\n",
                    "AcceptEnv CODEX_TEST_NO_BASH\n",
                    "ForceCommand {dispatcher}\n",
                    "UseDNS no\n",
                    "PrintMotd no\n",
                    "LogLevel VERBOSE\n",
                    "LoginGraceTime 5\n",
                    "MaxAuthTries 2\n",
                    "MaxSessions 16\n",
                ),
                port = port,
                host_key = config_path(&host_key)?,
                pid_file = config_path(&pid_file)?,
                authorized_keys = config_path(&authorized_keys)?,
                username = username,
                dispatcher = config_path(&dispatcher)?,
            ),
        )
        .map_err(display_io("cannot write sshd configuration"))?;
        set_mode(&daemon_config, 0o600)?;

        let known_hosts = tree.path().join("known_hosts");
        let wrong_known_hosts = tree.path().join("wrong_known_hosts");
        write_known_hosts(&known_hosts, port, &host_key.with_extension("pub"))?;
        write_known_hosts(
            &wrong_known_hosts,
            port,
            &wrong_host_key.with_extension("pub"),
        )?;

        let client_config = tree.path().join("ssh_config");
        fs::write(
            &client_config,
            format!(
                concat!(
                    "Host {bash_host}\n",
                    "    UserKnownHostsFile {known_hosts}\n",
                    "    SetEnv CODEX_TEST_NO_BASH=0\n",
                    "Host {sh_host}\n",
                    "    UserKnownHostsFile {known_hosts}\n",
                    "    SetEnv CODEX_TEST_NO_BASH=1\n",
                    "Host {wrong_host}\n",
                    "    UserKnownHostsFile {wrong_known_hosts}\n",
                    "    SetEnv CODEX_TEST_NO_BASH=0\n",
                    "Host *\n",
                    "    HostName 127.0.0.1\n",
                    "    Port {port}\n",
                    "    User {username}\n",
                    "    IdentityFile {client_key}\n",
                    "    IdentitiesOnly yes\n",
                    "    GlobalKnownHostsFile /dev/null\n",
                    "    PasswordAuthentication no\n",
                    "    KbdInteractiveAuthentication no\n",
                    "    PreferredAuthentications publickey\n",
                    "    CanonicalizeHostname no\n",
                    "    ConnectionAttempts 1\n",
                    "    ConnectTimeout 3\n",
                    "    LogLevel ERROR\n",
                ),
                bash_host = BASH_HOST,
                sh_host = SH_ONLY_HOST,
                wrong_host = WRONG_KEY_HOST,
                known_hosts = config_path(&known_hosts)?,
                wrong_known_hosts = config_path(&wrong_known_hosts)?,
                port = port,
                username = username,
                client_key = config_path(&client_key)?,
            ),
        )
        .map_err(display_io("cannot write SSH client configuration"))?;
        set_mode(&client_config, 0o600)?;

        let ssh_wrapper = tree.path().join("ssh-with-fixture-config");
        fs::write(
            &ssh_wrapper,
            format!(
                "#!/bin/sh\nexec /usr/bin/ssh -F {} \"$@\"\n",
                quote::shell_word(config_path(&client_config)?)
                    .map_err(|error| format!("cannot quote client configuration: {error:?}"))?,
            ),
        )
        .map_err(display_io("cannot write SSH wrapper"))?;
        set_mode(&ssh_wrapper, 0o700)?;

        validate_sshd_config(&daemon_config)?;
        let log = tree.path().join("sshd.log");
        let mut command = Command::new("/usr/sbin/sshd");
        command
            .args(["-D", "-e", "-f"])
            .arg(&daemon_config)
            .arg("-E")
            .arg(&log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the child-side closure only invokes async-signal-safe setpgid.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        let mut daemon = command
            .spawn()
            .map_err(|error| format!("cannot start unprivileged sshd: {error}"))?;
        let daemon_pid = daemon.id();
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let ready_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = daemon
                .try_wait()
                .map_err(|error| format!("cannot poll sshd: {error}"))?
            {
                return Err(format!(
                    "unprivileged sshd exited during startup ({status}): {}",
                    read_diagnostic(&log)
                ));
            }
            if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
                break;
            }
            if Instant::now() >= ready_deadline {
                terminate_process_group(&mut daemon, daemon_pid);
                return Err(format!(
                    "unprivileged sshd did not listen within 5 seconds: {}",
                    read_diagnostic(&log)
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut fixture = Self {
            _tree: tree,
            root,
            remote_home,
            client_config,
            ssh_wrapper,
            daemon: Some(daemon),
            daemon_pid,
        };
        if let Err(error) = fixture.probe_login() {
            fixture.stop_daemon();
            return Err(format!(
                "localhost public-key login is unavailable: {error}; sshd log: {}",
                read_diagnostic(&log)
            ));
        }
        Ok(fixture)
    }

    fn probe_login(&self) -> Result<(), String> {
        let output = Command::new("/usr/bin/ssh")
            .arg("-F")
            .arg(&self.client_config)
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ControlMaster=no",
                "--",
                BASH_HOST,
                "printf '%s' \"$HOME\"",
            ])
            .output()
            .map_err(|error| format!("cannot execute SSH login probe: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "SSH login probe exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if output.stdout != config_path(&self.remote_home)?.as_bytes() {
            return Err("SSH login probe did not report the fixture home".to_owned());
        }
        Ok(())
    }

    fn bridge(&self) -> Result<(TempDir, RuntimePaths, Arc<SshRunner>, RemoteBridge), String> {
        let mut config = Config::default();
        config.limits.connect_timeout_ms = 5_000;
        config.limits.command_timeout_ms = 15_000;
        for alias in [BASH_HOST, SH_ONLY_HOST, WRONG_KEY_HOST] {
            config.hosts.insert(
                alias.to_owned(),
                HostProfile {
                    root: config_path(&self.root)?.to_owned(),
                    description: None,
                    read_only: false,
                    limits: HostLimitOverrides::default(),
                },
            );
        }
        let runtime_base = tempfile::Builder::new()
            .prefix("codex-real-ssh-runtime-")
            .tempdir()
            .map_err(|error| format!("cannot create runtime base: {error}"))?;
        set_mode(runtime_base.path(), 0o700)?;
        let runtime = RuntimePaths::ensure_from_base(runtime_base.path())
            .map_err(|error| format!("cannot create bridge runtime: {error:?}"))?;
        let store = Arc::new(
            OutputStore::new(&runtime)
                .map_err(|error| format!("cannot create output store: {error:?}"))?,
        );
        let runner = Arc::new(
            SshRunner::with_executable(
                Arc::new(config),
                runtime.clone(),
                store,
                self.ssh_wrapper.clone(),
                BTreeMap::<OsString, OsString>::new(),
            )
            .map_err(|error| format!("cannot create SSH runner: {error:?}"))?,
        );
        let bridge = RemoteBridge::new(Arc::clone(&runner));
        Ok((runtime_base, runtime, runner, bridge))
    }

    fn close_control_masters(&self, runtime: &RuntimePaths) -> Result<(), String> {
        let sockets = control_sockets(runtime)?;
        for socket in &sockets {
            let mut closed = false;
            for alias in [BASH_HOST, SH_ONLY_HOST, WRONG_KEY_HOST] {
                let status = Command::new("/usr/bin/ssh")
                    .arg("-F")
                    .arg(&self.client_config)
                    .arg("-S")
                    .arg(socket)
                    .args(["-O", "exit", "--", alias])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map_err(|error| format!("cannot stop ControlMaster: {error}"))?;
                if status.success() {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(format!(
                    "no localhost alias could close ControlMaster {}",
                    socket.display()
                ));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !control_sockets(runtime)?.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let remaining = control_sockets(runtime)?;
        if remaining.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "ControlMaster sockets survived cleanup: {remaining:?}"
            ))
        }
    }

    fn stop_daemon(&mut self) {
        if let Some(mut daemon) = self.daemon.take() {
            terminate_process_group(&mut daemon, self.daemon_pid);
        }
    }

    fn shutdown(mut self) -> Result<(), String> {
        self.stop_daemon();
        if process_exists(self.daemon_pid) || process_group_exists(self.daemon_pid) {
            Err(format!(
                "sshd process group {} survived fixture cleanup",
                self.daemon_pid
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for RealSshFixture {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_localhost_sshd_covers_transport_shell_files_mutation_and_cancellation() {
    let required = std::env::var("CODEX_SSH_BRIDGE_REQUIRE_REAL_SSH").as_deref() == Ok("1");
    let setup = RealSshFixture::start();
    if !required && let Err(reason) = &setup {
        eprintln!("SKIP real SSH integration: {reason}");
    }
    let fixture = match fixture_or_skip(setup, required) {
        Some(fixture) => fixture,
        None => return,
    };
    let helper_fixture = install_helper_fixture();
    if required {
        helper_fixture
            .as_ref()
            .expect("required real SSH Job integration needs the helper fixture");
    }
    let (runtime_base, runtime, runner, bridge) = fixture.bridge().expect("build real SSH bridge");
    let bridge = Arc::new(bridge);
    let root = config_path(&fixture.root).unwrap().to_owned();
    let seed_path = format!("{root}/seed.txt");
    let generated_path = format!("{root}/generated.txt");

    let direct_wrong_key = Command::new("/usr/bin/ssh")
        .arg("-F")
        .arg(&fixture.client_config)
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ControlMaster=no",
            "--",
            WRONG_KEY_HOST,
            "true",
        ])
        .output()
        .expect("run direct wrong-key control probe");
    assert_eq!(direct_wrong_key.status.code(), Some(255));
    let wrong_key_diagnostic = String::from_utf8_lossy(&direct_wrong_key.stderr);
    assert!(
        wrong_key_diagnostic.contains("Host key verification failed")
            || wrong_key_diagnostic.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"),
        "unexpected wrong-key diagnostic: {wrong_key_diagnostic}"
    );
    let host_key_error = bridge
        .stat(
            StatRequest {
                host: WRONG_KEY_HOST.to_owned(),
                paths: vec![seed_path.clone()],
            },
            CancellationToken::new(),
        )
        .await
        .expect_err("changed host key must be rejected");
    assert_eq!(host_key_error.code, ErrorCode::HostKeyUnknown);
    assert_eq!(host_key_error.details.exit_status, Some(255));
    assert!(control_sockets(&runtime).unwrap().is_empty());

    let listed = bridge
        .list(
            ListRequest {
                host: BASH_HOST.to_owned(),
                path: Some(root.clone()),
                depth: Some(2),
                include_hidden: Some(false),
                max_entries: Some(100),
            },
            CancellationToken::new(),
        )
        .await
        .expect("list through real sshd");
    assert!(listed.entries.iter().any(|entry| {
        utf8(&entry.relative_path) == "seed.txt" && entry.metadata.kind == RemoteFileKind::File
    }));
    let sockets = control_sockets(&runtime).unwrap();
    assert_eq!(sockets.len(), 1, "one host must create one ControlMaster");
    let master_inode = fs::metadata(&sockets[0]).unwrap().ino();

    let stated = bridge
        .stat(
            StatRequest {
                host: BASH_HOST.to_owned(),
                paths: vec![seed_path.clone()],
            },
            CancellationToken::new(),
        )
        .await
        .expect("stat through reused ControlMaster");
    assert!(matches!(
        &stated.entries[0],
        StatEntry::Success { metadata, .. } if metadata.kind == RemoteFileKind::File
    ));
    let reused = control_sockets(&runtime).unwrap();
    assert_eq!(reused.len(), 1);
    assert_eq!(fs::metadata(&reused[0]).unwrap().ino(), master_inode);

    let read = bridge
        .read(
            ReadRequest {
                host: BASH_HOST.to_owned(),
                paths: vec![seed_path.clone()],
                start_line: Some(1),
                max_lines: Some(10),
                max_bytes: Some(4096),
            },
            CancellationToken::new(),
        )
        .await
        .expect("read through real sshd");
    assert!(matches!(
        &read.files[0],
        ReadEntry::Success { content, .. }
            if utf8(content) == "alpha needle omega\nsecond line\n"
    ));

    let search = bridge
        .search(
            SearchRequest {
                host: BASH_HOST.to_owned(),
                query: "needle".to_owned(),
                path: Some(root.clone()),
                globs: vec!["*.txt".to_owned()],
                max_results: Some(10),
                binary: Some(false),
            },
            CancellationToken::new(),
        )
        .await
        .expect("search through real sshd");
    assert_eq!(search.matches.len(), 1);
    assert_eq!(utf8(&search.matches[0].relative_path), "seed.txt");
    assert_eq!(search.matches[0].line, 1);

    let bash = bridge
        .run(
            RemoteRunRequest {
                host: BASH_HOST.to_owned(),
                command: "printf '%s' \"$BASH_VERSION\"".to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Bash,
                timeout_ms: Some(2_000),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("explicit Bash through real sshd");
    assert_eq!(bash.context.shell.kind, ShellName::Bash);
    assert!(!bash.context.shell.fallback);
    assert_eq!(
        bash.context.shell.version.as_deref(),
        Some(utf8(&bash.stdout.head))
    );

    let quoted = bridge
        .run(
            RemoteRunRequest {
                host: BASH_HOST.to_owned(),
                command:
                    "printf '<%s>\\n' \"space value\" \"single'quote\" 'dollar $HOME' 'semi;colon'"
                        .to_owned(),
                cwd: Some(format!("{root}/cwd space'quote")),
                shell: RunShell::Sh,
                timeout_ms: Some(2_000),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("raw command quoting through real sshd");
    assert_eq!(quoted.context.shell.kind, ShellName::Sh);
    assert!(!quoted.context.shell.fallback);
    assert_eq!(
        utf8(&quoted.stdout.head),
        "<space value>\n<single'quote>\n<dollar $HOME>\n<semi;colon>\n"
    );

    let explicit_sh = bridge
        .run(
            RemoteRunRequest {
                host: SH_ONLY_HOST.to_owned(),
                command: "printf sh".to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Sh,
                timeout_ms: Some(2_000),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("explicit sh on no-Bash fixture");
    assert_eq!(explicit_sh.context.shell.kind, ShellName::Sh);
    assert!(!explicit_sh.context.shell.fallback);
    assert_eq!(utf8(&explicit_sh.stdout.head), "sh");
    let bash_error = bridge
        .run(
            RemoteRunRequest {
                host: SH_ONLY_HOST.to_owned(),
                command: "printf bash".to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Bash,
                timeout_ms: Some(2_000),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect_err("Bash request must fail on no-Bash fixture");
    assert_eq!(bash_error.code, ErrorCode::RemoteCapabilityMissing);

    let write = bridge
        .write(
            WriteRequest {
                host: BASH_HOST.to_owned(),
                path: generated_path.clone(),
                content: "old\n".to_owned(),
                encoding: WriteEncoding::Utf8,
                mode: WriteMode::Create,
            },
            CancellationToken::new(),
        )
        .await
        .expect("safe write through real sshd");
    assert_eq!(write.operation, WriteOperation::Create);
    assert!(
        !fixture.root.join("generated.txt").exists(),
        "successful write must remain buffered before a barrier"
    );
    let cached_write = bridge
        .read(
            ReadRequest {
                host: BASH_HOST.to_owned(),
                paths: vec![generated_path.clone()],
                start_line: Some(1),
                max_lines: Some(10),
                max_bytes: Some(4096),
            },
            CancellationToken::new(),
        )
        .await
        .expect("read buffered create through real sshd");
    assert!(matches!(
        &cached_write.files[0],
        ReadEntry::Success { content, .. } if utf8(content) == "old\n"
    ));
    let patch = bridge
        .apply_patch(
            ApplyPatchRequest {
                host: BASH_HOST.to_owned(),
                patch: format!(
                    "*** Begin Patch\n*** Update File: {generated_path}\n-old\n+new\n*** End Patch\n"
                ),
            },
            CancellationToken::new(),
        )
        .await
        .expect("patch through real sshd");
    assert_eq!(
        patch.changed_paths.as_slice(),
        std::slice::from_ref(&generated_path)
    );
    let cached_patch = bridge
        .read(
            ReadRequest {
                host: BASH_HOST.to_owned(),
                paths: vec![generated_path.clone()],
                start_line: Some(1),
                max_lines: Some(10),
                max_bytes: Some(4096),
            },
            CancellationToken::new(),
        )
        .await
        .expect("read buffered patch through real sshd");
    assert!(matches!(
        &cached_patch.files[0],
        ReadEntry::Success { content, .. } if utf8(content) == "new\n"
    ));
    assert!(!fixture.root.join("generated.txt").exists());
    bridge
        .run(
            RemoteRunRequest {
                host: BASH_HOST.to_owned(),
                command: ":".to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Sh,
                timeout_ms: Some(2_000),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("command barrier must synchronize buffered real-SSH edits");
    assert_eq!(
        fs::read(fixture.root.join("generated.txt")).unwrap(),
        b"new\n"
    );

    let timeout_started = Instant::now();
    let timeout_error = bridge
        .run(
            RemoteRunRequest {
                host: BASH_HOST.to_owned(),
                command: "printf '%s' \"$$\" > timeout.pid; exec sleep 10".to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Sh,
                timeout_ms: Some(100),
                stdin: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect_err("remote timeout must stop the command");
    assert_eq!(timeout_error.code, ErrorCode::CommandTimeout);
    assert!(timeout_started.elapsed() < Duration::from_secs(2));
    let timeout_pid = read_pid(&fixture.root.join("timeout.pid"));
    wait_process_absent(timeout_pid, Duration::from_secs(2))
        .expect("timed-out remote process survived");

    let cancelled_remote_pid;
    {
        let cancel = CancellationToken::new();
        let cancel_for_task = cancel.clone();
        let cancel_future = bridge.run(
            RemoteRunRequest {
                host: BASH_HOST.to_owned(),
                command: concat!(
                    "child=\n",
                    "cleanup() { [ -z \"$child\" ] || { kill \"$child\" 2>/dev/null || :; wait \"$child\" 2>/dev/null || :; }; exit 0; }\n",
                    "trap cleanup HUP TERM INT\n",
                    "printf '%s' \"$$\" > cancel.pid\n",
                    "while :; do sleep 1 & child=$!; wait \"$child\" || :; child=; done",
                )
                .to_owned(),
                cwd: Some(root.clone()),
                shell: RunShell::Sh,
                timeout_ms: Some(10_000),
                stdin: None,
            },
            cancel_for_task,
        );
        tokio::pin!(cancel_future);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                tokio::select! {
                    result = &mut cancel_future => panic!("cancellable command ended early: {result:?}"),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        if fixture.root.join("cancel.pid").exists() {
                            break;
                        }
                    }
                }
            }
        })
        .await
        .expect("remote cancellable command did not start");
        cancelled_remote_pid = read_owned_process(&fixture.root.join("cancel.pid"));
        let cancel_started = Instant::now();
        cancel.cancel();
        let cancel_error = tokio::time::timeout(Duration::from_secs(2), &mut cancel_future)
            .await
            .expect("cancelled SSH operation did not return")
            .expect_err("cancelled SSH operation unexpectedly succeeded");
        assert_eq!(cancel_error.code, ErrorCode::Cancelled);
        assert_eq!(
            cancel_error.details.remote_process_may_continue,
            Some(false)
        );
        assert!(!same_process_exists(cancelled_remote_pid));
        assert!(cancel_started.elapsed() < Duration::from_millis(500));
    }

    let durable_job = if helper_fixture.is_some() {
        let started = bridge
            .job_start(
                RemoteJobStartRequest {
                    host: BASH_HOST.to_owned(),
                    command: "printf job-stdout; printf job-stderr >&2; sleep 30 & wait".to_owned(),
                    cwd: root.clone(),
                    shell: RunShell::Sh,
                    stdin: None,
                    timeout_ms: None,
                    label: Some("real ssh lifecycle".to_owned()),
                },
                CancellationToken::new(),
            )
            .await
            .expect("start durable Job through real sshd");
        assert_eq!(started.state, JobState::Running);
        Some(started.job_id)
    } else {
        None
    };

    #[cfg(feature = "antigravity")]
    if helper_fixture.is_some() {
        verify_antigravity_tools(Arc::clone(&bridge), &root).await;
    }
    #[cfg(feature = "claude-code")]
    if helper_fixture.is_some() {
        verify_claude_code_tools(Arc::clone(&bridge), &root).await;
    }
    verify_remote_skills_and_mcp(&bridge, &root, &fixture.remote_home).await;
    {
        #[cfg(not(any(feature = "antigravity", feature = "claude-code")))]
        let tools = codex_ssh_bridge::mcp::tools::RemoteMcpTools::new(Arc::clone(&bridge));
        #[cfg(feature = "antigravity")]
        let tools = codex_ssh_bridge::mcp::tools::AntigravityMcpTools::new(Arc::clone(&bridge));
        #[cfg(feature = "claude-code")]
        let tools = codex_ssh_bridge::mcp::tools::ClaudeCodeMcpTools::new(Arc::clone(&bridge));
        verify_remote_mcp_wire(&tools, &root).await;
    }
    verify_port_forward_lifecycle(&bridge).await;
    drop(bridge);
    drop(runner);
    fixture
        .close_control_masters(&runtime)
        .expect("close all ControlMaster processes");
    terminate_owned_process(cancelled_remote_pid)
        .expect("clean up the truthfully reported possibly-running remote process");
    drop(runtime);
    drop(runtime_base);

    if let Some(job_id) = durable_job {
        let (restart_base, restart_runtime, restart_runner, restart_bridge) =
            fixture.bridge().expect("rebuild real SSH bridge for Job");
        let status = restart_bridge
            .job_status(
                RemoteJobIdRequest {
                    host: BASH_HOST.to_owned(),
                    job_id: job_id.clone(),
                },
                CancellationToken::new(),
            )
            .await
            .expect("fresh Bridge must observe durable Job");
        assert_eq!(status.record.state, JobState::Running);
        let command_group = status
            .record
            .command_group
            .expect("running Job must expose its verified command identity");
        let command_process = OwnedProcess {
            pid: u32::try_from(command_group.pid).unwrap(),
            start_ticks: command_group.start_ticks,
        };

        let log_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let logs = restart_bridge
                .job_logs(
                    RemoteJobLogsRequest {
                        host: BASH_HOST.to_owned(),
                        job_id: job_id.clone(),
                        stdout_offset: 0,
                        stderr_offset: 0,
                        max_bytes: 4096,
                    },
                    CancellationToken::new(),
                )
                .await
                .expect("read durable Job logs after Bridge restart");
            assert_eq!(logs.logs.stdout.encoding, JobLogEncoding::Utf8);
            assert_eq!(logs.logs.stderr.encoding, JobLogEncoding::Utf8);
            if logs.logs.stdout.value == "job-stdout" && logs.logs.stderr.value == "job-stderr" {
                break;
            }
            assert!(
                Instant::now() < log_deadline,
                "durable Job output was not drained promptly: {logs:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let cancelled = restart_bridge
            .job_cancel(
                RemoteJobIdRequest {
                    host: BASH_HOST.to_owned(),
                    job_id: job_id.clone(),
                },
                CancellationToken::new(),
            )
            .await
            .expect("cancel durable Job through fresh Bridge");
        assert_eq!(cancelled.record.state, JobState::Cancelled);
        assert!(!same_process_exists(command_process));
        restart_bridge
            .job_delete(
                RemoteJobIdRequest {
                    host: BASH_HOST.to_owned(),
                    job_id: job_id.clone(),
                },
                CancellationToken::new(),
            )
            .await
            .expect("delete terminal durable Job");
        let listed = restart_bridge
            .job_list(
                RemoteJobListRequest {
                    host: BASH_HOST.to_owned(),
                    max_jobs: 100,
                },
                CancellationToken::new(),
            )
            .await
            .expect("list durable Jobs after delete");
        assert!(listed.jobs.iter().all(|job| job.job_id != job_id));

        drop(restart_bridge);
        drop(restart_runner);
        fixture
            .close_control_masters(&restart_runtime)
            .expect("close restarted Job ControlMaster");
        drop(restart_runtime);
        drop(restart_base);
    }
    fixture.shutdown().expect("stop isolated sshd");
    assert!(!same_process_exists(cancelled_remote_pid));
}

const MOCK_MCP_SECRET: &str = "TOP_SECRET_REMOTE_ONLY";
const MOCK_HTTP_SECRET: &str = "REMOTE_HTTP_SECRET";
const MOCK_SSE_SECRET: &str = "REMOTE_SSE_SECRET";
const MOCK_MCP_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";

const MOCK_HTTP_MCP_SCRIPT: &str = r#"#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import threading
from urllib.parse import urlsplit

SECRET = "REMOTE_HTTP_SECRET"
PORT_FILE = Path(sys.argv[1])
DELETED_FILE = Path(sys.argv[2])

lock = threading.Lock()
session_counter = 0
sessions = {}


def tool(name, properties=None):
    properties = properties or {}
    return {
        "name": name,
        "description": "Mock HTTP fixture tool " + name,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


def text_result(text):
    return {"content": [{"type": "text", "text": text}]}


def structured_result(value):
    return {**text_result(json.dumps(value)), "structuredContent": value}


class MockHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def check_auth(self):
        if self.headers.get("Authorization") != f"Bearer {SECRET}":
            self.send_json(401, {"error": "unauthorized"})
            return False
        return True

    def read_body(self):
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            chunks = []
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    break
                size_str = size_line.split(b";", 1)[0].strip()
                size = int(size_str, 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def send_empty(self, status, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

    def write_chunk(self, payload):
        if not payload:
            return
        self.wfile.write(f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n")
        self.wfile.flush()

    def do_GET(self):
        if not self.check_auth():
            return
        self.send_empty(405)

    def do_DELETE(self):
        if not self.check_auth():
            return
        if urlsplit(self.path).path != "/mcp":
            self.send_json(404, {"error": "not found"})
            return
        sid = self.headers.get("Mcp-Session-Id")
        if sid:
            with lock:
                state = sessions.get(sid)
                if state is not None:
                    state["expired"] = True
                with DELETED_FILE.open("a", encoding="utf-8") as handle:
                    handle.write(f"{sid}\n")
                    handle.flush()
        self.send_empty(200)

    def do_POST(self):
        global session_counter
        if not self.check_auth():
            return
        if urlsplit(self.path).path != "/mcp":
            self.send_json(404, {"error": "not found"})
            return
        body = self.read_body()
        request = json.loads(body.decode("utf-8"))
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params") or {}

        if method == "initialize":
            with lock:
                session_counter += 1
                sid = f"sess-{session_counter}"
                sessions[sid] = {"count": 0, "expired": False, "unlocked": False}
            self.send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {"name": "mock-http", "version": "1.0"},
                        "instructions": "Mock Streamable HTTP instructions",
                    },
                },
                {"Mcp-Session-Id": sid},
            )
            return

        sid = self.headers.get("Mcp-Session-Id")
        with lock:
            state = sessions.get(sid)
            valid = state is not None and not state["expired"]
        if not valid:
            self.send_json(404, {"error": "session expired"})
            return

        if method == "notifications/initialized" or request_id is None:
            self.send_empty(202, {"Mcp-Session-Id": sid})
            return

        if method == "tools/list":
            cursor = params.get("cursor")
            if cursor is None:
                page = {
                    "tools": [
                        tool("stateful_echo", {"label": {"type": "string"}}),
                        tool("stream_progress", {"label": {"type": "string"}}),
                    ],
                    "nextCursor": "p2",
                }
            elif cursor == "p2":
                with lock:
                    unlocked = state["unlocked"]
                page_tools = [
                    tool("expire_session"),
                    tool("read_file", {"path": {"type": "string"}}),
                ]
                if unlocked:
                    page_tools.append(tool("extra_after_refresh"))
                page = {"tools": page_tools}
            else:
                self.send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32602, "message": "unknown cursor"},
                    },
                    {"Mcp-Session-Id": sid},
                )
                return
            self.send_json(
                200,
                {"jsonrpc": "2.0", "id": request_id, "result": page},
                {"Mcp-Session-Id": sid},
            )
            return

        if method == "tools/call":
            name = params["name"]
            args = params.get("arguments") or {}
            if name == "stateful_echo":
                with lock:
                    state["count"] += 1
                    count = state["count"]
                self.send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": structured_result({
                            "session_id": sid,
                            "count": count,
                            "label": args["label"],
                        }),
                    },
                    {"Mcp-Session-Id": sid},
                )
                return
            if name == "stream_progress":
                with lock:
                    state["unlocked"] = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Mcp-Session-Id", sid)
                self.send_header("Connection", "close")
                self.end_headers()
                progress = json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": "http-mock", "progress": 1},
                })
                changed = json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed",
                })
                reply = json.dumps({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": structured_result({
                        "session_id": sid,
                        "streamed": True,
                        "label": args["label"],
                    }),
                })
                self.write_chunk(f"event: message\ndata: {progress}\n\n".encode("utf-8"))
                self.write_chunk(f"event: message\ndata: {changed}\n\n".encode("utf-8"))
                self.write_chunk(f"event: message\ndata: {reply}\n\n".encode("utf-8"))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                self.close_connection = True
                return
            if name == "expire_session":
                with lock:
                    state["expired"] = True
                self.send_json(404, {"error": "session expired"})
                return
            if name == "read_file":
                content = Path(args["path"]).read_text(encoding="utf-8")
                self.send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": text_result(content),
                    },
                    {"Mcp-Session-Id": sid},
                )
                return

        self.send_json(
            200,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": "method not found"},
            },
            {"Mcp-Session-Id": sid},
        )


server = MockHttpServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
tmp_port = PORT_FILE.with_suffix(".tmp")
tmp_port.write_text(f"{port}\n", encoding="utf-8")
os.replace(tmp_port, PORT_FILE)
server.serve_forever()
"#;

const MOCK_SSE_MCP_SCRIPT: &str = r#"#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import sys
import threading
from urllib.parse import parse_qs, urlsplit

SECRET = "REMOTE_SSE_SECRET"
PORT_FILE = Path(sys.argv[1])

lock = threading.Lock()
session_counter = 0
sessions = {}


def tool(name, properties=None):
    properties = properties or {}
    return {
        "name": name,
        "description": "Mock SSE fixture tool " + name,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


def structured_result(value):
    return {
        "content": [{"type": "text", "text": json.dumps(value)}],
        "structuredContent": value,
    }


class MockSseServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def check_auth(self):
        if self.headers.get("X-Sse-Token") != SECRET:
            self.send_json(401, {"error": "unauthorized"})
            return False
        return True

    def read_body(self):
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            chunks = []
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    break
                size_str = size_line.split(b";", 1)[0].strip()
                size = int(size_str, 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or "0")
        return self.rfile.read(length) if length > 0 else b""

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True

    def send_empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        global session_counter
        if not self.check_auth():
            return
        if urlsplit(self.path).path != "/sse":
            self.send_json(404, {"error": "not found"})
            return
        with lock:
            session_counter += 1
            sid = str(session_counter)
            session = {
                "queue": queue.Queue(),
                "values": [],
                "ping_counter": 0,
                "pending_pings": {},
            }
            sessions[sid] = session

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        try:
            endpoint_event = f"event: endpoint\ndata: /messages?sid={sid}\n\n".encode("utf-8")
            self.wfile.write(endpoint_event)
            self.wfile.flush()
            while True:
                try:
                    event_name, data = session["queue"].get(timeout=0.5)
                except queue.Empty:
                    continue
                if event_name is None:
                    break
                frame = f"event: {event_name}\ndata: {data}\n\n".encode("utf-8")
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with lock:
                sessions.pop(sid, None)

    def do_POST(self):
        if not self.check_auth():
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/messages":
            self.send_json(404, {"error": "not found"})
            return
        sid = (parse_qs(parsed.query).get("sid") or [None])[0]
        with lock:
            session = sessions.get(sid)
        if session is None:
            self.send_json(404, {"error": "unknown session"})
            return

        body = self.read_body()
        msg = json.loads(body.decode("utf-8"))
        method = msg.get("method")
        request_id = msg.get("id")
        params = msg.get("params") or {}

        if method is None:
            if request_id is not None and msg.get("result") == {}:
                with lock:
                    event = session["pending_pings"].pop(request_id, None)
                if event is not None:
                    event.set()
            self.send_empty(202)
            return

        if method == "initialize":
            session["queue"].put((
                "message",
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock-sse", "version": "1.0"},
                        "instructions": "Mock Legacy SSE instructions",
                    },
                }),
            ))
            self.send_empty(202)
            return

        if method == "notifications/initialized" or request_id is None:
            self.send_empty(202)
            return

        if method == "tools/list":
            session["queue"].put((
                "message",
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "tools": [
                            tool("sse_state", {"value": {"type": "string"}}),
                        ]
                    },
                }),
            ))
            self.send_empty(202)
            return

        if method == "tools/call":
            name = params["name"]
            args = params.get("arguments") or {}
            if name == "sse_state":
                value = args["value"]

                def run_sse_state():
                    with lock:
                        session["ping_counter"] += 1
                        ping_id = f"sse-ping-{session['ping_counter']}"
                        ack = threading.Event()
                        session["pending_pings"][ping_id] = ack
                    session["queue"].put((
                        "message",
                        json.dumps({
                            "jsonrpc": "2.0",
                            "id": ping_id,
                            "method": "ping",
                        }),
                    ))
                    if not ack.wait(timeout=5.0):
                        session["queue"].put((
                            "message",
                            json.dumps({
                                "jsonrpc": "2.0",
                                "id": request_id,
                                "error": {
                                    "code": -32000,
                                    "message": "bridge did not acknowledge SSE server ping",
                                },
                            }),
                        ))
                        return
                    with lock:
                        session["values"].append(value)
                        snapshot = list(session["values"])
                    session["queue"].put((
                        "message",
                        json.dumps({
                            "jsonrpc": "2.0",
                            "id": request_id,
                            "result": structured_result({
                                "values": snapshot,
                                "ping_acked": True,
                            }),
                        }),
                    ))

                self.send_empty(202)
                threading.Thread(target=run_sse_state, daemon=True).start()
                return

        session["queue"].put((
            "message",
            json.dumps({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": "method not found"},
            }),
        ))
        self.send_empty(202)


server = MockSseServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
tmp_port = PORT_FILE.with_suffix(".tmp")
tmp_port.write_text(f"{port}\n", encoding="utf-8")
os.replace(tmp_port, PORT_FILE)
server.serve_forever()
"#;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(child) => child.try_wait(),
            None => Ok(None),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn spawn_mock_python_server(
    script_path: &Path,
    script_body: &str,
    port_file: &Path,
    stderr_path: &Path,
    extra_args: &[&Path],
) -> (ChildGuard, u16) {
    fs::write(script_path, script_body).expect("write mock python server script");
    set_mode(script_path, 0o700).expect("chmod mock python server script");
    let stderr_file = fs::File::create(stderr_path).expect("create mock python server stderr file");
    let mut command = Command::new("python3");
    command
        .arg(script_path)
        .arg(port_file)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    let mut guard = ChildGuard::new(command.spawn().expect("spawn mock python MCP server"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if port_file.is_file() {
            let port = fs::read_to_string(port_file)
                .expect("read mock server port file")
                .trim()
                .parse::<u16>()
                .expect("parse mock server port");
            return (guard, port);
        }
        if let Some(status) = guard.try_wait().expect("poll mock python server status") {
            panic!(
                "mock python server {} exited early with {status}: {}",
                script_path.display(),
                read_diagnostic(stderr_path),
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "mock python server {} did not report a port in time: {}",
        script_path.display(),
        read_diagnostic(stderr_path),
    );
}

const MOCK_MCP_SCRIPT: &str = r#"#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import threading

label = None
pending = {}
stdout_lock = threading.Lock()


def send(message):
    with stdout_lock:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\r\n")
        sys.stdout.flush()


def result(request_id, value):
    send({"id": request_id, "result": value})


def text_result(text):
    return {"content": [{"type": "text", "text": text}]}


def structured_result(value):
    return {**text_result(json.dumps(value)), "structuredContent": value}


def tool(name, properties=None):
    properties = properties or {}
    return {
        "name": name,
        "description": "Mock fixture tool " + name,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


tools = [
    tool("open_session", {"label": {"type": "string"}}),
    tool("read_session"),
    tool("check_env"),
    tool("read_file", {"path": {"type": "string"}}),
    tool("emit_big_output", {"size_bytes": {"type": "integer"}}),
    tool("emit_image"),
    tool("slow_op", {"ms": {"type": "integer"}}),
    tool("crash_now"),
    *[tool(f"fixture_tool_{index:02}") for index in range(18)],
]
pages = {
    None: {"tools": tools[:8], "nextCursor": "page-2"},
    "page-2": {"tools": tools[8:17], "nextCursor": "page-3"},
    "page-3": {"tools": tools[17:]},
}


def slow_result(request_id, ms, cancelled):
    for remaining in range(ms, 0, -25):
        if cancelled.wait(min(remaining, 25) / 1000):
            return
    result(request_id, text_result("done"))


def call(request_id, params):
    global label

    name = params["name"]
    args = params.get("arguments", {})
    print(f"mock tool called: {name}", file=sys.stderr, flush=True)
    send({"method": "notifications/progress", "params": {"progressToken": "mock", "progress": 1}})
    if name == "open_session":
        send({"id": "mock-ping", "method": "ping"})
        reply = json.loads(sys.stdin.readline())
        if reply.get("id") != "mock-ping" or reply.get("result") != {}:
            raise RuntimeError("bridge did not acknowledge server ping")
        label = args["label"]
    if name in ("open_session", "read_session"):
        return structured_result({"pid": os.getpid(), "label": label})
    if name == "check_env":
        secret = b"TOP_SECRET_REMOTE_ONLY"
        return structured_result({
            "secret_present": os.environ.get("SECRET_TOKEN") == secret.decode(),
            "secret_in_cmdline": secret in Path("/proc/self/cmdline").read_bytes(),
        })
    if name == "read_file":
        return text_result(Path(args["path"]).read_text(encoding="utf-8"))
    if name == "emit_big_output":
        return text_result("x" * args["size_bytes"])
    if name == "emit_image":
        return {"content": [{"type": "image", "data": os.environ["FIXTURE_PNG"], "mimeType": "image/png"}]}
    if name == "slow_op":
        cancelled = threading.Event()
        pending[request_id] = cancelled
        threading.Thread(target=slow_result, args=(request_id, args["ms"], cancelled), daemon=True).start()
        return None
    if name == "crash_now":
        print("FATAL_MOCK_CRASH", file=sys.stderr, flush=True)
        os._exit(1)
    return text_result(name)


Path(__file__).with_name("mock-rea-started").touch()
print("mock startup log\n" * 6144, file=sys.stderr, flush=True)
for line in sys.stdin:
    request = json.loads(line)
    request_id = request.get("id")
    params = request.get("params", {})
    match request.get("method"):
        case "initialize":
            result(request_id, {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-rea", "version": "1.0"},
                "instructions": "Mock REA remote instructions",
            })
        case "tools/list":
            result(request_id, pages[params.get("cursor")])
        case "tools/call":
            output = call(request_id, params)
            if output is not None:
                result(request_id, output)
        case "notifications/cancelled":
            cancellation = pending.pop(params["requestId"], None)
            if cancellation is not None:
                cancellation.set()
"#;

async fn verify_remote_skills_and_mcp(bridge: &RemoteBridge, root: &str, remote_home: &Path) {
    let cwd = format!("{root}/mcp-project");
    let root_path = Path::new(root);
    let write_skill = |dir: &Path, frontmatter: &str| {
        fs::create_dir_all(dir).expect("create fixture skill directory");
        fs::write(dir.join("SKILL.md"), frontmatter).expect("write fixture skill");
    };
    let claude_skills = remote_home.join(".claude/skills");
    write_skill(
        &claude_skills.join("user-skill"),
        "\u{feff}---\r\nname: user-skill\r\ndescription: >-\r\n  User skill with\r\n  a folded description\r\n---\r\n",
    );
    symlink("/nonexistent/path", claude_skills.join("broken-link")).unwrap();
    fs::create_dir(claude_skills.join("cycle-dir")).unwrap();
    symlink("..", claude_skills.join("cycle-dir/loop")).unwrap();

    let codex_skills = remote_home.join(".codex/skills");
    let external_skill = root_path.join("external-skill");
    write_skill(
        &external_skill,
        "---\nname: linked-skill\ndescription: Link details: exact match\n---\n",
    );
    fs::create_dir_all(&codex_skills).unwrap();
    symlink(external_skill, codex_skills.join("linked-skill")).unwrap();
    write_skill(
        &Path::new(&cwd).join(".claude/skills/user-skill"),
        "---\nname: user-skill\ndescription: Project override\n---\n",
    );

    let http_deleted_sessions = root_path.join("http-deleted-sessions");
    let (_http_server, http_port) = spawn_mock_python_server(
        &root_path.join("mock-streamable-http.py"),
        MOCK_HTTP_MCP_SCRIPT,
        &root_path.join("mock-http.port"),
        &root_path.join("mock-http.stderr"),
        &[&http_deleted_sessions],
    )
    .await;
    let (_sse_server, sse_port) = spawn_mock_python_server(
        &root_path.join("mock-legacy-sse.py"),
        MOCK_SSE_MCP_SCRIPT,
        &root_path.join("mock-sse.port"),
        &root_path.join("mock-sse.stderr"),
        &[],
    )
    .await;

    let script = root_path.join("mock-rea-mcp");
    fs::write(&script, MOCK_MCP_SCRIPT).unwrap();
    set_mode(&script, 0o700).unwrap();
    let script = config_path(&script).unwrap();
    fs::write(
        remote_home.join(".codex/config.toml"),
        format!(
            r#"
[mcp_servers.mock-rea]
command = {script}
args = ["fixture-arg"]
env = {{ SECRET_TOKEN = "{MOCK_MCP_SECRET}", FIXTURE_PNG = "{MOCK_MCP_PNG}" }}
startup_timeout_sec = 30
tool_timeout_sec = 60

[mcp_servers.disabled-one]
enabled = false
command = {script}

[mcp_servers.self-loop]
command = "/usr/local/bin/codex-ssh-bridge"
args = ["mcp"]

[mcp_servers.mock-http]
url = "http://127.0.0.1:{http_port}/mcp"
http_headers = {{ "Authorization" = "Bearer {MOCK_HTTP_SECRET}" }}

[mcp_servers.mock-sse]
url = "http://127.0.0.1:{sse_port}/sse"
http_headers = {{ "X-Sse-Token" = "{MOCK_SSE_SECRET}" }}
"#,
            script = json!(script),
        ),
    )
    .unwrap();
    fs::write(
        Path::new(&cwd).join(".mcp.json"),
        json!({"mcpServers": {"project-rea": {"command": script}}}).to_string(),
    )
    .unwrap();

    let skills = |cwd, query| {
        bridge.skills(
            RemoteSkillsRequest {
                host: BASH_HOST.to_owned(),
                cwd,
                query,
                max_skills: None,
            },
            CancellationToken::new(),
        )
    };
    let user = skills(None, Some("FOLDED DESCRIPTION".to_owned()))
        .await
        .expect("query the BOM and CRLF user skill description");
    assert_eq!(user.skills.len(), 1);
    assert_eq!(user.skills[0].name, "user-skill");
    assert_eq!(user.skills[0].source, "user");
    assert_eq!(
        user.skills[0].description,
        "User skill with a folded description"
    );

    let project = skills(Some(cwd.clone()), None)
        .await
        .expect("discover skills with broken and cyclic symlinks");
    assert_eq!(project.skills.len(), 2);
    let overridden = project
        .skills
        .iter()
        .find(|skill| skill.name == "user-skill")
        .unwrap();
    assert_eq!(overridden.source, "project");
    assert_eq!(overridden.description, "Project override");
    assert_eq!(
        overridden.path,
        format!("{cwd}/.claude/skills/user-skill/SKILL.md")
    );
    let linked = skills(Some(cwd.clone()), Some("LINK DETAILS: EXACT".to_owned()))
        .await
        .expect("query the symlinked skill's unquoted description");
    assert_eq!(linked.skills.len(), 1);
    assert_eq!(linked.skills[0].name, "linked-skill");
    assert_eq!(linked.skills[0].description, "Link details: exact match");

    let list = |cwd, server: Option<&str>, tools| {
        bridge.mcp_list(
            RemoteMcpListRequest {
                host: BASH_HOST.to_owned(),
                cwd,
                server: server.map(str::to_owned),
                query: None,
                tools,
                refresh: false,
            },
            CancellationToken::new(),
        )
    };
    let inventory = list(Some(cwd), None, None)
        .await
        .expect("discover host and project MCP configs over SSH");
    let inventory_json = serde_json::to_string(&inventory.output).unwrap();
    for secret in [MOCK_MCP_SECRET, MOCK_HTTP_SECRET, MOCK_SSE_SECRET] {
        assert!(
            !inventory_json.contains(secret),
            "discovery leaked secret {secret}"
        );
    }
    let RemoteMcpListOutput::Servers { servers, .. } = inventory.output else {
        panic!("inventory must return servers");
    };
    assert_eq!(servers.len(), 4);
    for (name, expected_transport) in [
        ("mock-rea", "stdio"),
        ("mock-http", "http"),
        ("mock-sse", "sse"),
        ("project-rea", "stdio"),
    ] {
        let entry = servers
            .iter()
            .find(|server| server.name == name)
            .unwrap_or_else(|| panic!("missing discovered server {name}: {servers:?}"));
        assert_eq!(
            serde_json::to_value(entry.transport).unwrap(),
            expected_transport
        );
        assert!(entry.supported, "{name} must be supported");
        assert_eq!(entry.state, "stopped", "{name} must start stopped");
    }
    assert!(!root_path.join("mock-rea-started").exists());

    let catalog = list(None, Some("mock-rea"), None)
        .await
        .expect("lazily start and list the mock MCP server");
    let RemoteMcpListOutput::Tools {
        instructions,
        total_tools,
        tools,
        ..
    } = catalog.output
    else {
        panic!("server list must return its tool catalog");
    };
    assert_eq!(
        instructions.as_deref(),
        Some("Mock REA remote instructions")
    );
    assert!(total_tools >= 25);
    assert_eq!(tools.len(), total_tools);
    assert!(tools.iter().any(|tool| tool.name == "fixture_tool_17"));
    assert!(root_path.join("mock-rea-started").is_file());

    let call = |tool: &str, arguments, timeout_ms| {
        bridge.mcp_call(
            RemoteMcpCallRequest {
                host: BASH_HOST.to_owned(),
                server: "mock-rea".to_owned(),
                tool: tool.to_owned(),
                arguments,
                cwd: None,
                timeout_ms,
            },
            CancellationToken::new(),
        )
    };
    let opened = call(
        "open_session",
        Some(json!({"label": "first session"})),
        None,
    )
    .await
    .expect("open session and answer the server's ping");
    let opened = opened
        .structured_content
        .expect("open_session PID and label");
    let pid = u32::try_from(opened["pid"].as_u64().unwrap()).unwrap();
    assert_eq!(opened["label"], "first session");
    assert!(process_exists(pid));
    let persisted = call("read_session", None, None)
        .await
        .expect("read state in the same server process");
    assert_eq!(persisted.structured_content.as_ref(), Some(&opened));

    let env = call("check_env", None, None)
        .await
        .expect("inspect mock process environment");
    assert_eq!(
        env.structured_content,
        Some(json!({"secret_present": true, "secret_in_cmdline": false})),
    );

    let path = format!("{root}/mcp-buffered.txt");
    let body = "edit cache barrier\nremote file contents\n";
    bridge
        .write(
            WriteRequest {
                host: BASH_HOST.to_owned(),
                path: path.clone(),
                content: body.to_owned(),
                encoding: WriteEncoding::Utf8,
                mode: WriteMode::Create,
            },
            CancellationToken::new(),
        )
        .await
        .expect("buffer a new remote file");
    assert!(!Path::new(&path).exists(), "the edit must start buffered");
    let file = call("read_file", Some(json!({"path": path})), None)
        .await
        .expect("MCP call must flush the buffered edit before reading");
    assert_eq!(file.text, body);

    let timed_out = call("slow_op", Some(json!({"ms": 2_000})), Some(300))
        .await
        .expect_err("slow tool must time out");
    assert_eq!(timed_out.code, ErrorCode::CommandTimeout);
    let after_timeout = call("read_session", None, None)
        .await
        .expect("tool timeout must preserve the remote MCP session");
    assert_eq!(after_timeout.structured_content.as_ref(), Some(&opened));

    let crash = call("crash_now", None, None)
        .await
        .expect_err("crash must fail the interrupted call");
    assert!(crash.message.contains("FATAL_MOCK_CRASH"), "{crash:?}");
    let restarted = call("open_session", Some(json!({"label": "after crash"})), None)
        .await
        .expect("an explicit call after a crash must start a fresh server");
    let restarted = restarted
        .structured_content
        .expect("restarted PID and label");
    let restarted_pid = u32::try_from(restarted["pid"].as_u64().unwrap()).unwrap();
    assert_ne!(restarted_pid, pid);
    assert_eq!(restarted["label"], "after crash");

    let close = || {
        bridge.mcp_close(RemoteMcpCloseRequest {
            host: BASH_HOST.to_owned(),
            server: Some("mock-rea".to_owned()),
        })
    };
    assert_eq!(
        close().await.expect("close remote session").closed,
        ["mock-rea"]
    );
    assert!(
        close()
            .await
            .expect("close is idempotent")
            .closed
            .is_empty()
    );
    wait_process_absent(restarted_pid, Duration::from_secs(2))
        .expect("closing the MCP session must stop its remote process");

    // Streamable HTTP MCP flow over real sshd + ControlMaster (-W).
    let http_catalog = list(None, Some("mock-http"), None)
        .await
        .expect("lazily connect and list the Streamable HTTP MCP server");
    let RemoteMcpListOutput::Tools {
        instructions,
        total_tools,
        tools,
        ..
    } = http_catalog.output
    else {
        panic!("Streamable HTTP server list must return its tool catalog");
    };
    assert_eq!(
        instructions.as_deref(),
        Some("Mock Streamable HTTP instructions")
    );
    assert_eq!(total_tools, 4);
    assert_eq!(tools.len(), 4);
    for expected in [
        "stateful_echo",
        "stream_progress",
        "expire_session",
        "read_file",
    ] {
        assert!(
            tools.iter().any(|tool| tool.name == expected),
            "Streamable HTTP paginated catalog omitted {expected}: {tools:?}"
        );
    }
    assert!(
        !tools.iter().any(|tool| tool.name == "extra_after_refresh"),
        "extra_after_refresh must not appear before list_changed"
    );

    let http_schemas = list(
        None,
        Some("mock-http"),
        Some(vec![
            "stateful_echo".to_owned(),
            "missing_http_tool".to_owned(),
        ]),
    )
    .await
    .expect("load selective schemas from Streamable HTTP MCP server");
    let RemoteMcpListOutput::Schemas {
        tools: schema_tools,
        missing_tools,
        ..
    } = http_schemas.output
    else {
        panic!("selective schema list must return Schemas");
    };
    assert_eq!(schema_tools.len(), 1);
    assert_eq!(schema_tools[0].name, "stateful_echo");
    assert_eq!(missing_tools, ["missing_http_tool"]);

    let call_http = |tool: &str, arguments| {
        bridge.mcp_call(
            RemoteMcpCallRequest {
                host: BASH_HOST.to_owned(),
                server: "mock-http".to_owned(),
                tool: tool.to_owned(),
                arguments,
                cwd: None,
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
    };
    let echo1 = call_http("stateful_echo", Some(json!({"label": "first"})))
        .await
        .expect("first stateful_echo over Streamable HTTP")
        .structured_content
        .expect("stateful_echo structuredContent");
    assert_eq!(
        echo1,
        json!({"session_id": "sess-1", "count": 1, "label": "first"})
    );
    let echo2 = call_http("stateful_echo", Some(json!({"label": "second"})))
        .await
        .expect("second stateful_echo over Streamable HTTP")
        .structured_content
        .expect("stateful_echo structuredContent");
    assert_eq!(
        echo2,
        json!({"session_id": "sess-1", "count": 2, "label": "second"})
    );

    let streamed = call_http("stream_progress", Some(json!({"label": "sse-call"})))
        .await
        .expect("streamed SSE tools/call over Streamable HTTP")
        .structured_content
        .expect("stream_progress structuredContent");
    assert_eq!(
        streamed,
        json!({"session_id": "sess-1", "streamed": true, "label": "sse-call"})
    );
    let refreshed_catalog = list(None, Some("mock-http"), None)
        .await
        .expect("list Streamable HTTP tools after list_changed notification");
    let RemoteMcpListOutput::Tools {
        total_tools, tools, ..
    } = refreshed_catalog.output
    else {
        panic!("refreshed Streamable HTTP list must return Tools");
    };
    assert_eq!(total_tools, 5);
    assert!(
        tools.iter().any(|tool| tool.name == "extra_after_refresh"),
        "list_changed notification must invalidate and refresh the HTTP catalog: {tools:?}"
    );

    let http_buffered_path = format!("{root}/mcp-http-buffered.txt");
    let http_buffered_body = "http edit cache barrier\nremote file contents\n";
    bridge
        .write(
            WriteRequest {
                host: BASH_HOST.to_owned(),
                path: http_buffered_path.clone(),
                content: http_buffered_body.to_owned(),
                encoding: WriteEncoding::Utf8,
                mode: WriteMode::Create,
            },
            CancellationToken::new(),
        )
        .await
        .expect("buffer a remote file for HTTP MCP barrier");
    assert!(
        !Path::new(&http_buffered_path).exists(),
        "the edit must start buffered"
    );
    let http_file = call_http("read_file", Some(json!({"path": http_buffered_path})))
        .await
        .expect("Streamable HTTP MCP call must flush buffered edits before reading");
    assert_eq!(http_file.text, http_buffered_body);

    let expired = call_http("expire_session", None)
        .await
        .expect_err("expired Streamable HTTP session must fail cleanly without silent retry");
    assert_eq!(expired.code, ErrorCode::RemoteExit);
    let reinitialized = call_http("stateful_echo", Some(json!({"label": "after-expire"})))
        .await
        .expect("next call after expired HTTP session must transparently re-initialize")
        .structured_content
        .expect("reinitialized stateful_echo structuredContent");
    assert_eq!(
        reinitialized,
        json!({"session_id": "sess-2", "count": 1, "label": "after-expire"})
    );

    let close_http = || {
        bridge.mcp_close(RemoteMcpCloseRequest {
            host: BASH_HOST.to_owned(),
            server: Some("mock-http".to_owned()),
        })
    };
    assert_eq!(
        close_http()
            .await
            .expect("close Streamable HTTP MCP session")
            .closed,
        ["mock-http"]
    );
    assert!(
        close_http()
            .await
            .expect("closing Streamable HTTP MCP session is idempotent")
            .closed
            .is_empty()
    );
    let deleted_sessions = fs::read_to_string(&http_deleted_sessions)
        .expect("closing Streamable HTTP session must send DELETE teardown");
    assert!(
        deleted_sessions.lines().any(|line| line == "sess-2"),
        "DELETE teardown must record sess-2, got: {deleted_sessions:?}"
    );

    // Legacy HTTP+SSE MCP flow over real sshd + ControlMaster (-W).
    let sse_catalog = list(None, Some("mock-sse"), None)
        .await
        .expect("lazily connect and list the Legacy SSE MCP server");
    let RemoteMcpListOutput::Tools {
        instructions,
        total_tools,
        tools,
        ..
    } = sse_catalog.output
    else {
        panic!("Legacy SSE server list must return its tool catalog");
    };
    assert_eq!(
        instructions.as_deref(),
        Some("Mock Legacy SSE instructions")
    );
    assert_eq!(total_tools, 1);
    assert_eq!(tools[0].name, "sse_state");

    let call_sse = |value: &str| {
        bridge.mcp_call(
            RemoteMcpCallRequest {
                host: BASH_HOST.to_owned(),
                server: "mock-sse".to_owned(),
                tool: "sse_state".to_owned(),
                arguments: Some(json!({"value": value})),
                cwd: None,
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
    };
    let sse1 = call_sse("alpha")
        .await
        .expect("first sse_state call over Legacy SSE with server ping")
        .structured_content
        .expect("sse_state structuredContent");
    assert_eq!(sse1, json!({"values": ["alpha"], "ping_acked": true}));
    let sse2 = call_sse("beta")
        .await
        .expect("second sse_state call over Legacy SSE persisting state")
        .structured_content
        .expect("sse_state structuredContent");
    assert_eq!(
        sse2,
        json!({"values": ["alpha", "beta"], "ping_acked": true})
    );

    let close_sse = || {
        bridge.mcp_close(RemoteMcpCloseRequest {
            host: BASH_HOST.to_owned(),
            server: Some("mock-sse".to_owned()),
        })
    };
    assert_eq!(
        close_sse()
            .await
            .expect("close Legacy SSE MCP session")
            .closed,
        ["mock-sse"]
    );
    assert!(
        close_sse()
            .await
            .expect("closing Legacy SSE MCP session is idempotent")
            .closed
            .is_empty()
    );
}

async fn verify_remote_mcp_wire(tools: &impl ToolService, root: &str) {
    let call = |name: &str, arguments| {
        tools.call(
            name.to_owned(),
            arguments,
            ToolCallContext {
                cancel: CancellationToken::new(),
                wire_budget: WireBudget {
                    result_bytes: 16_384,
                    compact_fallback_bytes: 4_096,
                },
            },
        )
    };
    let inventory = call(
        "remote_mcp_list",
        json!({"host": BASH_HOST, "cwd": format!("{root}/mcp-project")}),
    )
    .await;
    assert!(!inventory.is_error, "{inventory:?}");
    let wire = serde_json::to_value(&inventory).unwrap();
    let wire_content = wire["content"].to_string();
    let wire_structured = wire["structuredContent"].to_string();
    for secret in [MOCK_MCP_SECRET, MOCK_HTTP_SECRET, MOCK_SSE_SECRET] {
        assert!(
            !wire_content.contains(secret),
            "wire content leaked secret {secret}"
        );
        assert!(
            !wire_structured.contains(secret),
            "wire structuredContent leaked secret {secret}"
        );
    }
    let discovered_servers = inventory.structured_content["servers"].as_array().unwrap();
    for (name, transport) in [
        ("mock-rea", "stdio"),
        ("mock-http", "http"),
        ("mock-sse", "sse"),
        ("project-rea", "stdio"),
    ] {
        let server = discovered_servers
            .iter()
            .find(|server| server["name"] == name)
            .unwrap_or_else(|| panic!("wire inventory omitted {name}: {discovered_servers:?}"));
        assert_eq!(server["transport"], transport);
        assert_eq!(server["supported"], true);
        assert_eq!(server["state"], "stopped");
    }
    let user_inventory = call("remote_mcp_list", json!({"host": BASH_HOST})).await;
    assert!(!user_inventory.is_error, "{user_inventory:?}");
    assert!(
        user_inventory.structured_content["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|server| server["name"] != "project-rea"),
        "project MCP config must only be included with its cwd",
    );

    let catalog = call(
        "remote_mcp_list",
        json!({"host": BASH_HOST, "server": "mock-rea"}),
    )
    .await;
    assert!(!catalog.is_error, "{catalog:?}");
    let content = serde_json::to_value(&catalog.content).unwrap().to_string();
    assert!(!content.contains("inputSchema"));
    assert!(
        catalog.structured_content["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|tool| {
                tool.get("inputSchema").is_none() && tool.get("input_schema").is_none()
            })
    );
    let schemas = call(
        "remote_mcp_list",
        json!({"host": BASH_HOST, "server": "mock-rea", "tools": ["open_session", "missing_tool"]}),
    )
    .await;
    assert!(!schemas.is_error, "{schemas:?}");
    let fetched = schemas.structured_content["tools"].as_array().unwrap();
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0]["name"], "open_session");
    assert_eq!(
        fetched[0]["input_schema"],
        json!({
            "type": "object",
            "properties": {"label": {"type": "string"}},
            "required": ["label"],
            "additionalProperties": false,
        }),
    );
    assert_eq!(
        schemas.structured_content["missing_tools"],
        json!(["missing_tool"])
    );

    let image = call(
        "remote_mcp_call",
        json!({"host": BASH_HOST, "server": "mock-rea", "tool": "emit_image"}),
    )
    .await;
    assert!(!image.is_error, "{image:?}");
    assert!(image.content.iter().any(|block| matches!(
        block,
        Content::Image(image) if image.mime_type == "image/png" && image.data == MOCK_MCP_PNG
    )));

    let size = 200 * 1024;
    let output = call(
        "remote_mcp_call",
        json!({
            "host": BASH_HOST,
            "server": "mock-rea",
            "tool": "emit_big_output",
            "arguments": {"size_bytes": size},
        }),
    )
    .await;
    assert!(!output.is_error, "{output:?}");
    assert_eq!(output.structured_content["truncated"], true);
    let output_ref = output.structured_content["output_ref"]
        .as_str()
        .expect("large MCP tool output must provide an output_ref");
    let mut retained = String::new();
    let mut offset = 0;
    loop {
        let page = call(
            "remote_output_read",
            json!({"output_ref": output_ref, "stream": "stdout", "offset": offset, "max_bytes": 4096}),
        )
        .await;
        assert!(!page.is_error, "{page:?}");
        let page = page.structured_content;
        retained.push_str(page["output"].as_str().expect("retained output page"));
        let next = page["next_offset"]
            .as_u64()
            .expect("retained output next offset");
        assert!(
            next > offset && next <= size,
            "invalid retained output offset: {page:?}"
        );
        if page["eof"] == true {
            assert_eq!(next, size);
            break;
        }
        offset = next;
    }
    assert!(
        retained == "x".repeat(size as usize),
        "retained output must match the full MCP result"
    );

    let closed = call(
        "remote_mcp_close",
        json!({"host": BASH_HOST, "server": "mock-rea"}),
    )
    .await;
    assert!(!closed.is_error, "{closed:?}");
    assert_eq!(closed.structured_content["closed"], json!(["mock-rea"]));
}

#[cfg(feature = "antigravity")]
async fn verify_antigravity_tools(bridge: Arc<RemoteBridge>, root: &str) {
    use codex_ssh_bridge::mcp::tools::AntigravityMcpTools;
    use codex_ssh_bridge::mcp::{ToolCallContext, ToolService, WireBudget};
    use serde_json::json;

    let tools = AntigravityMcpTools::new(bridge);
    let call = |name: &str, arguments| {
        tools.call(
            name.to_owned(),
            arguments,
            ToolCallContext {
                cancel: CancellationToken::new(),
                wire_budget: WireBudget {
                    result_bytes: 1_048_576,
                    compact_fallback_bytes: 16_384,
                },
            },
        )
    };
    let path = format!("{root}/antigravity.txt");
    let created = call(
        "remote_write",
        json!({
            "host":BASH_HOST,"path":path,"content":"old\nkeep\nold\n","encoding":"utf8","mode":{"kind":"create"}
        }),
    )
    .await;
    assert!(!created.is_error, "{created:?}");
    let edited = call(
        "remote_edit",
        json!({
            "host":BASH_HOST,"path":path,
            "edits":[
                {"start_line":1,"end_line":1,"target":"old","replacement":"first"},
                {"start_line":3,"end_line":3,"target":"old","replacement":"last"}
            ]
        }),
    )
    .await;
    assert!(!edited.is_error, "{edited:?}");
    let edited = call(
        "remote_edit",
        json!({
            "host":BASH_HOST,"path":path,
            "edits":[
                {"start_line":2,"end_line":2,"target":"keep","replacement":"second"}
            ]
        }),
    )
    .await;
    assert!(!edited.is_error, "{edited:?}");
    let viewed = call(
        "remote_read",
        json!({"host":BASH_HOST,"paths":[path],"start_line":2,"max_lines":1}),
    )
    .await;
    assert!(!viewed.is_error, "{viewed:?}");
    assert!(
        viewed.structured_content["output"]
            .as_str()
            .unwrap()
            .contains("second")
    );

    let read_on_disk = call(
        "remote_run",
        json!({"host":BASH_HOST,"cwd":root,"command":"cat antigravity.txt","shell":"sh"}),
    )
    .await;
    assert!(!read_on_disk.is_error, "{read_on_disk:?}");
    assert!(
        read_on_disk.structured_content["output"]
            .as_str()
            .unwrap()
            .contains("first\nsecond\nlast")
    );

    let started = call(
        "remote_run",
        json!({"host":BASH_HOST,"cwd":root,"command":"sleep 20","wait_ms":0}),
    )
    .await;
    assert!(!started.is_error, "{started:?}");
    let started = started.structured_content;
    assert_eq!(started["state"], "running");
    let id = &started["job_id"];
    let cancelled = call("remote_job_cancel", json!({"host":BASH_HOST,"job_id":id})).await;
    assert!(!cancelled.is_error, "{cancelled:?}");
    let deleted = call("remote_job_delete", json!({"host":BASH_HOST,"job_id":id})).await;
    assert!(!deleted.is_error, "{deleted:?}");
}

#[cfg(feature = "claude-code")]
async fn verify_claude_code_tools(bridge: Arc<RemoteBridge>, root: &str) {
    use codex_ssh_bridge::mcp::tools::ClaudeCodeMcpTools;
    use codex_ssh_bridge::mcp::{ToolCallContext, ToolService, WireBudget};
    use serde_json::json;

    let tools = ClaudeCodeMcpTools::new(bridge);
    let call = |name: &str, arguments| {
        tools.call(
            name.to_owned(),
            arguments,
            ToolCallContext {
                cancel: CancellationToken::new(),
                wire_budget: WireBudget {
                    result_bytes: 1_048_576,
                    compact_fallback_bytes: 16_384,
                },
            },
        )
    };
    let path = format!("{root}/claude_code.txt");
    let created = call(
        "remote_write",
        json!({
            "host": BASH_HOST, "path": path, "content": "alpha\nkeep\nalpha\n",
            "encoding": "utf8", "mode": {"kind": "create"}
        }),
    )
    .await;
    assert!(!created.is_error, "{created:?}");

    let ambiguous = call(
        "remote_edit",
        json!({"host": BASH_HOST, "path": path, "old_string": "alpha", "new_string": "beta"}),
    )
    .await;
    assert!(ambiguous.is_error, "{ambiguous:?}");
    assert_eq!(
        ambiguous.structured_content["error"]["code"], "WRITE_CONFLICT",
        "{ambiguous:?}"
    );

    let replaced_all = call(
        "remote_edit",
        json!({
            "host": BASH_HOST, "path": path, "old_string": "alpha", "new_string": "beta",
            "replace_all": true
        }),
    )
    .await;
    assert!(!replaced_all.is_error, "{replaced_all:?}");

    let replaced_one = call(
        "remote_edit",
        json!({"host": BASH_HOST, "path": path, "old_string": "keep", "new_string": "middle"}),
    )
    .await;
    assert!(!replaced_one.is_error, "{replaced_one:?}");

    let viewed = call("remote_read", json!({"host": BASH_HOST, "paths": [path]})).await;
    assert!(!viewed.is_error, "{viewed:?}");
    assert!(
        viewed.structured_content["output"]
            .as_str()
            .unwrap()
            .contains("beta\nmiddle\nbeta"),
        "{viewed:?}"
    );

    let read_on_disk = call(
        "remote_run",
        json!({"host": BASH_HOST, "cwd": root, "command": "cat claude_code.txt", "shell": "sh"}),
    )
    .await;
    assert!(!read_on_disk.is_error, "{read_on_disk:?}");
    assert!(
        read_on_disk.structured_content["output"]
            .as_str()
            .unwrap()
            .contains("beta\nmiddle\nbeta"),
        "{read_on_disk:?}"
    );

    let started = call(
        "remote_run",
        json!({"host": BASH_HOST, "cwd": root, "command": "sleep 20", "run_in_background": true}),
    )
    .await;
    assert!(!started.is_error, "{started:?}");
    assert_eq!(started.structured_content["state"], "running");
    let job_id = started.structured_content["job_id"].as_str().unwrap();
    let cancelled = call(
        "remote_job_cancel",
        json!({"host": BASH_HOST, "job_id": job_id}),
    )
    .await;
    assert!(!cancelled.is_error, "{cancelled:?}");
    let deleted = call(
        "remote_job_delete",
        json!({"host": BASH_HOST, "job_id": job_id}),
    )
    .await;
    assert!(!deleted.is_error, "{deleted:?}");
}

fn install_helper_fixture() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?;
    let profile = executable.parent()?.parent()?;
    let source = std::env::var("CARGO_BIN_EXE_codex-ssh-bridge-helper")
        .or_else(|_| std::env::var("CARGO_BIN_EXE_codex_ssh_bridge_helper"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| profile.join("codex-ssh-bridge-helper"));
    if !source.is_file() {
        return None;
    }
    let target = match std::env::consts::ARCH {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        "arm" => "armv7-unknown-linux-musleabihf",
        _ => return None,
    };
    let directory = profile.join("remote-helpers");
    fs::create_dir_all(&directory).ok()?;
    let destination = directory.join(target);
    fs::copy(source, &destination).ok()?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700)).ok()?;
    Some(destination)
}

async fn verify_port_forward_lifecycle(bridge: &RemoteBridge) {
    use codex_ssh_bridge::remote::{CloseForwardRequest, ForwardPortRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let target = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target_port = target.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = clients.join_next(), if !clients.is_empty() => {},
                accepted = target.accept() => {
                    let (mut socket, _) = accepted.unwrap();
                    clients.spawn(async move {
                        let mut request = [0; 4];
                        if socket.read_exact(&mut request).await.is_ok() {
                            assert_eq!(&request, b"ping");
                            socket.write_all(b"pong").await.unwrap();
                            // Keep the connection open to exercise close/shutdown.
                            let _ = socket.read(&mut request).await;
                        }
                    });
                }
            }
        }
    });
    let info = bridge
        .forward_port(
            ForwardPortRequest {
                host: BASH_HOST.to_owned(),
                remote_port: target_port,
                local_port: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(info.listen_address, "127.0.0.1");
    assert_eq!(info.listen_scope, "bridge_host");
    assert_eq!(info.target_reachable, None);
    assert_eq!(bridge.list_forwards().len(), 1);
    let address = (std::net::Ipv4Addr::LOCALHOST, info.local_port);
    let transfer = async {
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let mut socket = TcpStream::connect(address).await.unwrap();
            socket.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            socket.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            sockets.push(socket);
        }
        sockets
    };
    let mut sockets = tokio::time::timeout(Duration::from_secs(10), transfer)
        .await
        .unwrap();
    assert!(
        bridge
            .forward_port(
                ForwardPortRequest {
                    host: BASH_HOST.to_owned(),
                    remote_port: target_port,
                    local_port: Some(info.local_port),
                },
                CancellationToken::new()
            )
            .await
            .is_err()
    );
    assert!(
        bridge
            .close_forward(CloseForwardRequest {
                forward_id: info.forward_id.clone()
            })
            .await
    );
    assert!(
        !bridge
            .close_forward(CloseForwardRequest {
                forward_id: info.forward_id
            })
            .await
    );
    assert!(bridge.list_forwards().is_empty());
    assert!(TcpStream::connect(address).await.is_err());
    for socket in &mut sockets {
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(read, Ok(0)) || read.is_err());
    }
    let second = bridge
        .forward_port(
            ForwardPortRequest {
                host: BASH_HOST.to_owned(),
                remote_port: target_port,
                local_port: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    bridge.shutdown().await.unwrap();
    assert!(bridge.list_forwards().is_empty());
    assert!(
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, second.local_port))
            .await
            .is_err()
    );
    server.abort();
    let _ = server.await;
}

fn utf8(value: &EncodedValue) -> &str {
    assert_eq!(value.encoding, ValueEncoding::Utf8);
    &value.value
}

fn generate_ed25519_key(path: &Path) -> Result<(), String> {
    let output = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .output()
        .map_err(|error| format!("cannot execute ssh-keygen: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ssh-keygen exited {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn populate_path_without_bash(destination: &Path) -> Result<(), String> {
    for entry in fs::read_dir("/usr/bin").map_err(display_io("cannot inspect /usr/bin"))? {
        let entry = entry.map_err(display_io("cannot inspect /usr/bin entry"))?;
        if entry.file_name() == "bash" {
            continue;
        }
        symlink(entry.path(), destination.join(entry.file_name()))
            .map_err(display_io("cannot populate no-Bash PATH"))?;
    }
    if !destination.join("sh").exists() {
        symlink("/bin/sh", destination.join("sh"))
            .map_err(display_io("cannot add POSIX sh to no-Bash PATH"))?;
    }
    Ok(())
}

fn write_known_hosts(path: &Path, port: u16, public_key: &Path) -> Result<(), String> {
    let line = fs::read_to_string(public_key).map_err(display_io("cannot read host public key"))?;
    let mut fields = line.split_whitespace();
    let key_type = fields
        .next()
        .ok_or_else(|| "host public key has no type".to_owned())?;
    let key = fields
        .next()
        .ok_or_else(|| "host public key has no body".to_owned())?;
    fs::write(path, format!("[127.0.0.1]:{port} {key_type} {key}\n"))
        .map_err(display_io("cannot write known_hosts"))?;
    set_mode(path, 0o600)
}

fn validate_sshd_config(path: &Path) -> Result<(), String> {
    let output = Command::new("/usr/sbin/sshd")
        .args(["-t", "-f"])
        .arg(path)
        .output()
        .map_err(|error| format!("cannot validate sshd configuration: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "sshd rejected fixture configuration: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn current_username() -> Result<String, String> {
    // SAFETY: getpwuid returns either null or a process-global passwd record;
    // pw_name is NUL-terminated and is copied before another passwd call.
    unsafe {
        let passwd = libc::getpwuid(libc::geteuid());
        if passwd.is_null() || (*passwd).pw_name.is_null() {
            return Err("current uid has no passwd entry".to_owned());
        }
        CStr::from_ptr((*passwd).pw_name)
            .to_str()
            .map(str::to_owned)
            .map_err(|_| "current username is not UTF-8".to_owned())
    }
}

fn config_path(path: &Path) -> Result<&str, String> {
    let value = path
        .to_str()
        .ok_or_else(|| format!("fixture path is not UTF-8: {}", path.display()))?;
    if value.contains(['\n', '\r', ' ', '\t']) {
        return Err(format!(
            "fixture path is unsafe for OpenSSH configuration: {value:?}"
        ));
    }
    Ok(value)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("cannot chmod {} to {mode:o}: {error}", path.display()))
}

fn display_io(context: &'static str) -> impl FnOnce(io::Error) -> String {
    move |error| format!("{context}: {error}")
}

fn read_diagnostic(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|error| format!("cannot read {}: {error}", path.display()))
        .trim()
        .to_owned()
}

fn control_sockets(runtime: &RuntimePaths) -> Result<Vec<PathBuf>, String> {
    let mut sockets = Vec::new();
    for entry in fs::read_dir(runtime.directory())
        .map_err(|error| format!("cannot inspect runtime directory: {error}"))?
    {
        let entry = entry.map_err(|error| format!("cannot inspect runtime entry: {error}"))?;
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|error| format!("cannot inspect runtime entry type: {error}"))?;
        if metadata.file_type().is_socket() {
            sockets.push(entry.path());
        }
    }
    sockets.sort();
    Ok(sockets)
}

fn terminate_process_group(child: &mut Child, pid: u32) {
    // SAFETY: a negative pid targets only the isolated sshd process group.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut reaped = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => reaped = true,
            Ok(None) => {}
            Err(_) => break,
        }
        if !process_group_exists(pid) || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if process_group_exists(pid) {
        // SAFETY: the same isolated process group is forcibly stopped after grace.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    if !reaped {
        let _ = child.wait();
    }
}

fn process_exists(pid: u32) -> bool {
    // SAFETY: signal 0 performs a read-only existence/permission check.
    let status = unsafe { libc::kill(pid as i32, 0) };
    status == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn process_group_exists(pid: u32) -> bool {
    // SAFETY: signal 0 performs a read-only existence/permission check for the
    // fixture-owned process group whose leader pid was retained at spawn.
    let status = unsafe { libc::kill(-(pid as i32), 0) };
    status == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn read_pid(path: &Path) -> u32 {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .parse()
        .unwrap_or_else(|error| panic!("invalid pid in {}: {error}", path.display()))
}

#[derive(Clone, Copy)]
struct OwnedProcess {
    pid: u32,
    start_ticks: u64,
}

fn read_owned_process(path: &Path) -> OwnedProcess {
    let pid = read_pid(path);
    let proc_path = PathBuf::from(format!("/proc/{pid}"));
    let metadata = fs::metadata(&proc_path)
        .unwrap_or_else(|error| panic!("cannot inspect owned process {pid}: {error}"));
    // SAFETY: geteuid has no preconditions and only reads process credentials.
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    OwnedProcess {
        pid,
        start_ticks: process_start_ticks(pid)
            .unwrap_or_else(|error| panic!("cannot identify owned process {pid}: {error}")),
    }
}

fn process_start_ticks(pid: u32) -> Result<u64, String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("cannot read process stat: {error}"))?;
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| "process stat has no command delimiter".to_owned())?;
    fields
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| "process stat has no start time".to_owned())?
        .parse()
        .map_err(|error| format!("process start time is invalid: {error}"))
}

fn same_process_exists(process: OwnedProcess) -> bool {
    process_start_ticks(process.pid).is_ok_and(|start_ticks| start_ticks == process.start_ticks)
}

fn terminate_owned_process(process: OwnedProcess) -> Result<(), String> {
    if !same_process_exists(process) {
        return Ok(());
    }
    // SAFETY: the pid and start time were emitted by this fixture's command,
    // and ownership was checked against the current effective uid.
    unsafe {
        libc::kill(process.pid as i32, libc::SIGTERM);
    }
    let term_deadline = Instant::now() + Duration::from_millis(500);
    while same_process_exists(process) && Instant::now() < term_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if same_process_exists(process) {
        // SAFETY: identity is checked again immediately before forced cleanup.
        unsafe {
            libc::kill(process.pid as i32, libc::SIGKILL);
        }
    }
    let kill_deadline = Instant::now() + Duration::from_secs(2);
    while same_process_exists(process) && Instant::now() < kill_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if same_process_exists(process) {
        Err(format!(
            "owned process {} survived TERM and KILL",
            process.pid
        ))
    } else {
        Ok(())
    }
}

fn wait_process_absent(pid: u32, maximum: Duration) -> Result<(), String> {
    let deadline = Instant::now() + maximum;
    while process_exists(pid) {
        if Instant::now() >= deadline {
            return Err(format!("process {pid} still exists after {maximum:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
