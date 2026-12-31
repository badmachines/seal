//! Integration tests for `seal broker` and `seal init --mode broker`.
//!
//! Uses a mock `BrokerHost` backed by real filesystem metadata/symlinks/modes
//! so all security invariants run unprivileged on Linux and macOS without
//! touching `/etc`.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use seal::broker::config::{
    BrokerConfig, CommandRule, InterpreterSpec, MiseSubcommandRule, PolicyConfig,
};
use seal::broker::policy::{evaluate_command, evaluate_command_intersection};
use seal::broker::privilege::{BrokerHost, FileSecurityInfo, PasswdEntry};
use seal::broker::{
    BrokerInitOptions, DEFAULT_BROKER_CONFIG_PATH, SUDOERS_SECURE_PATH,
    broker_deliver_from_reader_with_host, broker_set_key_with_host, broker_unset_key_with_host,
    check_broker_with_host, enforce_sudo_config_lock, init_broker_with_host, list_broker_with_host,
    prepare_exec_execution, prepare_run_execution, render_sudoers_rule,
};
use seal::error::SealError;
use seal::model::{OpReference, SecretName, SecretValue, UnsetMode, WriteStatus};
use tempfile::TempDir;

struct TestHost {
    euid: u32,
    root_uid: u32,
    sudo_user: Option<String>,
    sudo_uid: Option<u32>,
    users: BTreeMap<String, PasswdEntry>,
    cwd: PathBuf,
    visudo_ok: AtomicBool,
    visudo_calls: AtomicUsize,
    chown_calls: Mutex<Vec<(u32, u32)>>,
}

impl TestHost {
    fn new(cwd: PathBuf) -> Self {
        let user_id = current_uid();
        let group_id = current_gid();
        let mut users = BTreeMap::new();
        users.insert(
            "dev".to_owned(),
            PasswdEntry {
                name: "dev".to_owned(),
                uid: user_id.max(1000),
                gid: group_id.max(1000),
                home: cwd.join("home-dev"),
            },
        );
        users.insert(
            "mcp-proxy".to_owned(),
            PasswdEntry {
                name: "mcp-proxy".to_owned(),
                uid: user_id.max(1000) + 1,
                gid: group_id.max(1000) + 1,
                home: cwd.join("home-mcp-proxy"),
            },
        );
        users.insert(
            "root".to_owned(),
            PasswdEntry {
                name: "root".to_owned(),
                uid: 0,
                gid: 0,
                home: PathBuf::from("/root"),
            },
        );
        Self {
            euid: 0,
            root_uid: user_id,
            sudo_user: None,
            sudo_uid: None,
            users,
            cwd,
            visudo_ok: AtomicBool::new(true),
            visudo_calls: AtomicUsize::new(0),
            chown_calls: Mutex::new(Vec::new()),
        }
    }

    fn target_uid(&self, name: &str) -> u32 {
        self.users[name].uid
    }
}

fn current_uid() -> u32 {
    fs::metadata("/proc/self")
        .or_else(|_| fs::metadata("."))
        .map_or(1000, |m| m.uid())
}

fn current_gid() -> u32 {
    fs::metadata("/proc/self")
        .or_else(|_| fs::metadata("."))
        .map_or(1000, |m| m.gid())
}

impl BrokerHost for TestHost {
    fn geteuid(&self) -> u32 {
        self.euid
    }

    fn root_uid(&self) -> u32 {
        self.root_uid
    }

    fn sudo_user(&self) -> Option<String> {
        self.sudo_user.clone()
    }

    fn sudo_uid(&self) -> Result<Option<u32>, SealError> {
        Ok(self.sudo_uid)
    }

    fn lookup_user(&self, username: &str) -> Result<PasswdEntry, SealError> {
        self.users
            .get(username)
            .cloned()
            .ok_or_else(|| SealError::BrokerPrivilege {
                context: format!("looking up user {username:?}"),
                reason: "user does not exist".to_owned(),
            })
    }

    fn lookup_uid(&self, uid: u32) -> Result<PasswdEntry, SealError> {
        self.users
            .values()
            .find(|entry| entry.uid == uid)
            .cloned()
            .ok_or_else(|| SealError::BrokerPrivilege {
                context: format!("looking up uid {uid}"),
                reason: "uid does not exist".to_owned(),
            })
    }

    fn current_dir(&self) -> Result<PathBuf, SealError> {
        Ok(self.cwd.clone())
    }

    fn lstat_security(&self, path: &Path) -> Result<FileSecurityInfo, SealError> {
        let meta = fs::symlink_metadata(path).map_err(|source| SealError::Io {
            context: format!("inspecting {}", path.display()),
            source,
        })?;
        let ft = meta.file_type();
        let effective_uid = if meta.uid() == 0 {
            self.root_uid
        } else {
            meta.uid()
        };
        Ok(FileSecurityInfo {
            is_symlink: ft.is_symlink(),
            is_file: ft.is_file(),
            is_dir: ft.is_dir(),
            uid: effective_uid,
            gid: meta.gid(),
            mode: meta.mode(),
        })
    }

    fn chown_owner(&self, _path: &Path, uid: u32, gid: u32) -> Result<(), SealError> {
        self.chown_calls
            .lock()
            .expect("chown mutex")
            .push((uid, gid));
        Ok(())
    }

    fn harden_process(&self) -> Result<(), SealError> {
        Ok(())
    }

    fn drop_privileges(&self, _target: &PasswdEntry, _no_new_privs: bool) -> Result<(), SealError> {
        Ok(())
    }

    fn validate_sudoers(&self, staged_path: &Path) -> Result<(), SealError> {
        self.visudo_calls.fetch_add(1, Ordering::SeqCst);
        assert!(
            staged_path.is_file(),
            "visudo must receive an existing staged file"
        );
        if self.visudo_ok.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(SealError::ExternalCommandFailed {
                program: "visudo".to_owned(),
                status: Some(1),
                stderr: "syntax error in staged sudoers".to_owned(),
            })
        }
    }
}

fn write_executable(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create executable parent dir");
    }
    fs::write(path, content).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

fn write_file_mode(path: &Path, content: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create file parent dir");
    }
    fs::write(path, content).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod file");
}

fn test_policy(forbidden_temp: PathBuf, repo_root: PathBuf) -> PolicyConfig {
    PolicyConfig {
        max_env_peel_depth: 2,
        safe_env_passthrough_exact: argv(&["TF_IN_AUTOMATION", "CI"]),
        safe_env_passthrough_prefixes: argv(&["TF_CLI_ARGS_"]),
        forbidden_temp_prefixes: vec![forbidden_temp],
        extra_denied_basenames: Vec::new(),
        allowed_repo_roots: vec![repo_root],
    }
}

fn env_binary_path() -> PathBuf {
    for candidate in ["/usr/bin/env", "/bin/env"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    panic!("could not find env binary");
}

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

struct PolicyFixture {
    _dir: TempDir,
    root: PathBuf,
    repo_root: PathBuf,
    fake_tmp: PathBuf,
    host: TestHost,
    policy: PolicyConfig,
    just_bin: PathBuf,
    caddy_bin: PathBuf,
    grafana_bin: PathBuf,
    py_bin: PathBuf,
    node_bin: PathBuf,
    mise_bin: PathBuf,
    uv_bin: PathBuf,
    good_py: PathBuf,
    good_ts: PathBuf,
    good_direct: PathBuf,
}

impl PolicyFixture {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path().to_path_buf();
        let repo_root = root.join("repo");
        let bin_dir = root.join("bin");
        let fake_tmp = root.join("forbidden-tmp");
        for d in [&repo_root, &bin_dir, &fake_tmp] {
            fs::create_dir_all(d).expect("mkdir");
        }

        let just_bin = bin_dir.join("just");
        let caddy_bin = bin_dir.join("caddy");
        let grafana_bin = bin_dir.join("mcp-grafana");
        let py_bin = bin_dir.join("python3");
        let node_bin = bin_dir.join("node");
        let mise_bin = bin_dir.join("mise");
        let uv_bin = bin_dir.join("uv");
        for bin in [
            &just_bin,
            &caddy_bin,
            &grafana_bin,
            &py_bin,
            &node_bin,
            &mise_bin,
            &uv_bin,
        ] {
            write_executable(bin, "#!/bin/sh\nexit 0\n");
        }

        let good_py = repo_root.join("scripts/job.py");
        let good_ts = repo_root.join("scripts/run.ts");
        let good_direct = repo_root.join("scripts/direct.sh");
        write_file_mode(&good_py, "print('ok')\n", 0o644);
        write_file_mode(&good_ts, "console.log('ok')\n", 0o644);
        write_executable(&good_direct, "#!/bin/sh\necho ok\n");

        let host = TestHost::new(repo_root.clone());
        let policy = test_policy(fake_tmp.clone(), repo_root.clone());
        Self {
            _dir: dir,
            root,
            repo_root,
            fake_tmp,
            host,
            policy,
            just_bin,
            caddy_bin,
            grafana_bin,
            py_bin,
            node_bin,
            mise_bin,
            uv_bin,
            good_py,
            good_ts,
            good_direct,
        }
    }

    fn target_uid(&self) -> u32 {
        self.host.target_uid("dev")
    }
}

#[test]
fn config_file_security_rejects_symlinks_writable_modes_and_non_root_owner() {
    let dir = TempDir::new().unwrap();
    let host = TestHost::new(dir.path().to_path_buf());
    let valid_toml = "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\nhost_key_file = \"/etc/seal/age.key\"\n";

    let real_cfg = dir.path().join("real.toml");
    write_file_mode(&real_cfg, valid_toml, 0o644);
    let sym_cfg = dir.path().join("link.toml");
    symlink(&real_cfg, &sym_cfg).unwrap();
    assert!(
        BrokerConfig::load(&sym_cfg, &host)
            .unwrap_err()
            .to_string()
            .contains("symlink")
    );

    let grp_cfg = dir.path().join("group-writable.toml");
    write_file_mode(&grp_cfg, valid_toml, 0o664);
    assert!(
        BrokerConfig::load(&grp_cfg, &host)
            .unwrap_err()
            .to_string()
            .contains("writable")
    );

    let world_cfg = dir.path().join("world-writable.toml");
    write_file_mode(&world_cfg, valid_toml, 0o646);
    assert!(
        BrokerConfig::load(&world_cfg, &host)
            .unwrap_err()
            .to_string()
            .contains("writable")
    );

    let mut wrong_owner_host = TestHost::new(dir.path().to_path_buf());
    wrong_owner_host.root_uid = current_uid() + 9999;
    assert!(
        BrokerConfig::load(&real_cfg, &wrong_owner_host)
            .unwrap_err()
            .to_string()
            .contains("owned by root")
    );
}

#[test]
fn config_schema_rejects_unknown_fields_duplicates_dangerous_prefixes_and_bad_flags() {
    let p = Path::new("/etc/seal/broker.toml");
    let cases = [
        (
            "schema_version = 2\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n",
            "schema_version",
        ),
        (
            "schema_version = 1\nunexpected = true\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n",
            "invalid TOML",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"root\"\ntarget_home = \"/root\"\nsops_binary = \"/usr/bin/sops\"\n",
            "root",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[policy]\nsafe_env_passthrough_prefixes = [\"L\"]\n",
            "dangerous env prefix",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[bundles]\nenabled = false\nallow_write = true\n",
            "allow_write = true requires bundles.enabled = true",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[profiles.demo]\nbundle = \"/etc/seal/profiles/demo.sops.json\"\nallowed_commands = [\n  { kind = \"exact_binary\", path = \"/usr/bin/just\" },\n  { kind = \"exact_binary\", path = \"/usr/bin/just\" },\n]\n",
            "duplicate command rule",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[profiles.demo]\nbundle = \"/etc/seal/profiles/demo.sops.json\"\nallowed_commands = [\n  { kind = \"repo_script\", roots = [\"/srv/repo\"], interpreters = [{ path = \"/usr/bin/python3\", allowed_flags = [\"-c\"] }] },\n]\n",
            "forbidden",
        ),
        (
            "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n[profiles.demo]\nbundle = \"/etc/seal/profiles/demo.sops.json\"\nallowed_commands = [\n  { kind = \"mise_exec\", mise_binary = \"/usr/local/bin/mise\", subcommands = [] },\n]\n",
            "subcommands must not be empty",
        ),
    ];

    for (toml_text, expected_substr) in cases {
        let err = BrokerConfig::parse(toml_text, p).unwrap_err().to_string();
        assert!(
            err.contains(expected_substr),
            "expected {expected_substr:?} in error: {err}"
        );
    }
}

#[test]
fn sudo_user_locks_config_to_default_path() {
    let dir = TempDir::new().unwrap();
    let custom_cfg = dir.path().join("custom.toml");
    write_file_mode(
        &custom_cfg,
        "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"/home/dev\"\nsops_binary = \"/usr/bin/sops\"\n",
        0o644,
    );

    let mut host = TestHost::new(dir.path().to_path_buf());
    host.sudo_user = Some("dev".to_owned());

    let err = enforce_sudo_config_lock(&custom_cfg, &host).unwrap_err();
    assert!(matches!(err, SealError::BrokerDenied { .. }));
    let _ = check_broker_with_host(&custom_cfg, &host).unwrap_err();
    let _ = list_broker_with_host(&custom_cfg, &host).unwrap_err();
    let _ = prepare_run_execution(
        &custom_cfg,
        "demo",
        &[],
        &argv(&["/bin/true"]),
        Vec::<(OsString, OsString)>::new(),
        &host,
    )
    .unwrap_err();

    enforce_sudo_config_lock(Path::new(DEFAULT_BROKER_CONFIG_PATH), &host).unwrap();

    host.sudo_user = None;
    let list = list_broker_with_host(&custom_cfg, &host).unwrap();
    assert!(!list.bundles_enabled);
}

#[test]
fn policy_exact_binary_allows_just_caddy_grafana_and_rejects_forbidden_flags() {
    let fx = PolicyFixture::new();
    let just_str = fx.just_bin.to_string_lossy().into_owned();
    let just_rule = CommandRule::ExactBinary {
        path: fx.just_bin.clone(),
        allowed_args: None,
        allowed_arg_prefixes: Vec::new(),
        forbidden_flags: argv(&["-f", "--justfile", "--evaluate", "--dump", "--shell"]),
        require_cwd_in_roots: vec![fx.repo_root.clone()],
    };

    let ok = evaluate_command(
        &argv(&[&just_str, "deploy"]),
        std::slice::from_ref(&just_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
    assert_eq!(ok.args, vec!["deploy"]);

    for bad in [
        argv(&[&just_str, "--evaluate"]),
        argv(&[&just_str, "--dump"]),
        argv(&[&just_str, "-f", "/tmp/evil"]),
        argv(&[&just_str, "--justfile=/tmp/evil"]),
        argv(&[&just_str, "--shell=/bin/sh"]),
        argv(&[&just_str, "-ef"]),
    ] {
        let _ = evaluate_command(
            &bad,
            std::slice::from_ref(&just_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }

    let caddy_str = fx.caddy_bin.to_string_lossy().into_owned();
    let caddy_rule = CommandRule::ExactBinary {
        path: fx.caddy_bin.clone(),
        allowed_args: Some(argv(&[
            "run",
            "--config",
            "/etc/mcp-proxy/Caddyfile",
            "--adapter",
            "caddyfile",
        ])),
        allowed_arg_prefixes: Vec::new(),
        forbidden_flags: Vec::new(),
        require_cwd_in_roots: Vec::new(),
    };
    evaluate_command(
        &argv(&[
            &caddy_str,
            "run",
            "--config",
            "/etc/mcp-proxy/Caddyfile",
            "--adapter",
            "caddyfile",
        ]),
        &[caddy_rule],
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();

    let grafana_str = fx.grafana_bin.to_string_lossy().into_owned();
    let grafana_rule = CommandRule::ExactBinary {
        path: fx.grafana_bin.clone(),
        allowed_args: Some(argv(&[
            "-t",
            "streamable-http",
            "-address",
            "-endpoint-path",
            "/mcp",
            "--disable-write",
            "--usage-stats",
            "disabled",
        ])),
        allowed_arg_prefixes: argv(&["127.0.0.1:"]),
        forbidden_flags: Vec::new(),
        require_cwd_in_roots: Vec::new(),
    };
    evaluate_command(
        &argv(&[
            &grafana_str,
            "-t",
            "streamable-http",
            "-address",
            "127.0.0.1:18404",
            "-endpoint-path",
            "/mcp",
            "--disable-write",
            "--usage-stats",
            "disabled",
        ]),
        &[grafana_rule],
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
}

#[test]
fn policy_hard_denylist_and_bounded_env_peeling() {
    let fx = PolicyFixture::new();
    let just_str = fx.just_bin.to_string_lossy().into_owned();
    let node_str = fx.node_bin.to_string_lossy().into_owned();
    let env_bin = env_binary_path().to_string_lossy().into_owned();
    let just_rule = CommandRule::ExactBinary {
        path: fx.just_bin.clone(),
        allowed_args: None,
        allowed_arg_prefixes: Vec::new(),
        forbidden_flags: Vec::new(),
        require_cwd_in_roots: Vec::new(),
    };

    for bad_cmd in [
        argv(&["printenv"]),
        argv(&["cat", "/etc/passwd"]),
        argv(&["ssh", "host"]),
        argv(&["jq", "."]),
        argv(&[&env_bin]),
        argv(&[&node_str, "-e", "1"]),
    ] {
        let _ = evaluate_command(
            &bad_cmd,
            std::slice::from_ref(&just_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }

    let peeled = evaluate_command(
        &argv(&[
            &env_bin,
            "TF_IN_AUTOMATION=true",
            "TF_CLI_ARGS_plan=-no-color",
            "--",
            &just_str,
            "plan",
        ]),
        std::slice::from_ref(&just_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
    assert_eq!(peeled.program, fs::canonicalize(&fx.just_bin).unwrap());
    assert_eq!(
        peeled.passthrough_env,
        vec![
            ("TF_IN_AUTOMATION".to_owned(), "true".to_owned()),
            ("TF_CLI_ARGS_plan".to_owned(), "-no-color".to_owned()),
        ]
    );

    for bad_env in [
        argv(&[&env_bin, "-S", "just deploy"]),
        argv(&[&env_bin, "-u", "HOME", &just_str]),
        argv(&[&env_bin, "-i", &just_str]),
        argv(&[&env_bin, "PATH=/evil", &just_str]),
        argv(&[&env_bin, "LD_PRELOAD=/evil.so", &just_str]),
        argv(&[&env_bin, "PYTHONPATH=/evil", &just_str]),
        argv(&[&env_bin, "RUBYOPT=-r/evil", &just_str]),
        argv(&[&env_bin, "NODE_OPTIONS=--eval", &just_str]),
        argv(&[&env_bin, "BASH_ENV=/evil", &just_str]),
        argv(&[&env_bin, "UNLISTED_VAR=1", &just_str]),
        argv(&[&env_bin, &env_bin, &env_bin, &just_str]),
    ] {
        let _ = evaluate_command(
            &bad_env,
            std::slice::from_ref(&just_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }
}

#[test]
fn policy_repo_script_allows_safe_flags_and_blocks_eval_symlinks_writable_and_temp() {
    let fx = PolicyFixture::new();
    let sym_py = fx.repo_root.join("scripts/link.py");
    symlink(&fx.good_py, &sym_py).unwrap();
    let sym_dir = fx.repo_root.join("sym-scripts");
    symlink(fx.repo_root.join("scripts"), &sym_dir).unwrap();
    let writable_py = fx.repo_root.join("scripts/writable.py");
    write_file_mode(&writable_py, "print('bad')\n", 0o666);
    let temp_script = fx.fake_tmp.join("evil.py");
    write_file_mode(&temp_script, "print('evil')\n", 0o644);
    let outside_script = fx.root.join("outside.py");
    write_file_mode(&outside_script, "print('outside')\n", 0o644);

    let script_rule = CommandRule::RepoScript {
        interpreters: vec![
            InterpreterSpec {
                path: fx.py_bin.clone(),
                allowed_flags: argv(&["-I", "-u"]),
            },
            InterpreterSpec {
                path: fx.node_bin.clone(),
                allowed_flags: Vec::new(),
            },
        ],
        allow_direct: true,
        roots: vec![fx.repo_root.clone()],
        allowed_script_prefixes: Vec::new(),
    };

    let py = fx.py_bin.to_string_lossy().into_owned();
    let node = fx.node_bin.to_string_lossy().into_owned();
    let good_py = fx.good_py.to_string_lossy().into_owned();

    let py_ok = evaluate_command(
        &argv(&[&py, "-I", &good_py, "--arg"]),
        std::slice::from_ref(&script_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
    assert_eq!(py_ok.args[0], "-I");
    assert_eq!(
        py_ok.args[1],
        fs::canonicalize(&fx.good_py).unwrap().to_string_lossy()
    );

    evaluate_command(
        &argv(&[&fx.good_direct.to_string_lossy()]),
        std::slice::from_ref(&script_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
    evaluate_command(
        &argv(&[&node, &fx.good_ts.to_string_lossy()]),
        std::slice::from_ref(&script_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();

    for bad in [
        argv(&[&py, "-c", "print(1)"]),
        argv(&[&py, "-m", "http.server"]),
        argv(&[&py, "-i", &good_py]),
        argv(&[&py, "-"]),
        argv(&[&py, "-Ic", "1"]),
        argv(&[&node, "-e", "1"]),
        argv(&[&node, "--eval", "1"]),
        argv(&[&py, &sym_py.to_string_lossy()]),
        argv(&[&py, &sym_dir.join("job.py").to_string_lossy()]),
        argv(&[&py, &writable_py.to_string_lossy()]),
        argv(&[&py, &temp_script.to_string_lossy()]),
        argv(&[&py, &outside_script.to_string_lossy()]),
    ] {
        let _ = evaluate_command(
            &bad,
            std::slice::from_ref(&script_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }
}

#[test]
fn policy_mise_exec_validates_packages_tools_scripts_and_mcp_remote() {
    let fx = PolicyFixture::new();
    let mise = fx.mise_bin.to_string_lossy().into_owned();
    let good_ts = fx.good_ts.to_string_lossy().into_owned();
    let mise_rule = CommandRule::MiseExec {
        mise_binary: fx.mise_bin.clone(),
        allowed_packages: argv(&["node@22.14.0", "bun@1.2.0", "npm:mcp-remote@0.1.0"]),
        subcommands: vec![
            MiseSubcommandRule::ExactTool {
                name: "wrangler".to_owned(),
                allowed_args: Some(argv(&["deploy", "whoami"])),
                allowed_arg_prefixes: Vec::new(),
                forbidden_flags: argv(&["--config"]),
            },
            MiseSubcommandRule::RepoScriptTool {
                name: "bun".to_owned(),
                allowed_flags: Vec::new(),
                roots: vec![fx.repo_root.clone()],
            },
            MiseSubcommandRule::McpRemote {
                name: "mcp-remote".to_owned(),
                allowed_hosts: argv(&["mcp.example.com"]),
                allowed_headers: argv(&["Authorization", "X-API-Key"]),
            },
        ],
    };

    for ok in [
        argv(&[&mise, "exec", "node@22.14.0", "--", "wrangler", "deploy"]),
        argv(&[&mise, "exec", "bun@1.2.0", "--", "bun", &good_ts]),
        argv(&[
            &mise,
            "exec",
            "npm:mcp-remote@0.1.0",
            "--",
            "mcp-remote",
            "https://mcp.example.com/v1/mcp",
            "--header",
            "Authorization: Bearer tok",
        ]),
    ] {
        evaluate_command(
            &ok,
            std::slice::from_ref(&mise_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap();
    }

    for bad in [
        argv(&[&mise, "exec", "--", "sh"]),
        argv(&[&mise, "exec", "python@3.12", "--", "wrangler", "whoami"]),
        argv(&[&mise, "exec", "bun@1.2.0", "--", "bun", "-e", "1"]),
        argv(&[
            &mise,
            "exec",
            "npm:mcp-remote@0.1.0",
            "--",
            "mcp-remote",
            "http://mcp.example.com/mcp",
        ]),
        argv(&[
            &mise,
            "exec",
            "npm:mcp-remote@0.1.0",
            "--",
            "mcp-remote",
            "https://mcp.example.com@evil.example/mcp",
        ]),
        argv(&[
            &mise,
            "exec",
            "npm:mcp-remote@0.1.0",
            "--",
            "mcp-remote",
            "https://mcp.example.com/mcp",
            "--header",
            "X-Evil: 1",
        ]),
    ] {
        let _ = evaluate_command(
            &bad,
            std::slice::from_ref(&mise_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }
}

#[test]
fn policy_uv_run_and_strict_multi_profile_intersection() {
    let fx = PolicyFixture::new();
    let uv = fx.uv_bin.to_string_lossy().into_owned();
    let py = fx.py_bin.to_string_lossy().into_owned();
    let just = fx.just_bin.to_string_lossy().into_owned();
    let good_py = fx.good_py.to_string_lossy().into_owned();
    let repo = fx.repo_root.to_string_lossy().into_owned();
    let root = fx.root.to_string_lossy().into_owned();

    let uv_rule = CommandRule::UvRun {
        uv_binary: fx.uv_bin.clone(),
        roots: vec![fx.repo_root.clone()],
        allowed_directories: vec![fx.repo_root.clone()],
        allowed_python_names: argv(&["python", "python3"]),
        allowed_python_flags: argv(&["-I"]),
    };

    evaluate_command(
        &argv(&[
            &uv,
            "run",
            "--frozen",
            "--directory",
            &repo,
            "python",
            "-I",
            &good_py,
        ]),
        std::slice::from_ref(&uv_rule),
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();

    for bad in [
        argv(&[&uv, "run", "python", &good_py]),
        argv(&[&uv, "run", "--frozen", "--with", "evil", "python", &good_py]),
        argv(&[&uv, "run", "--frozen", "python", "-c", "1"]),
        argv(&[&uv, "run", "--frozen", "python", "-m", "pdb"]),
        argv(&[&uv, "run", "--frozen", "python", "-"]),
        argv(&[
            &uv,
            "run",
            "--frozen",
            "--directory",
            &root,
            "python",
            &good_py,
        ]),
    ] {
        let _ = evaluate_command(
            &bad,
            std::slice::from_ref(&uv_rule),
            &fx.policy,
            fx.target_uid(),
            &fx.host,
        )
        .unwrap_err();
    }

    let script_rule = CommandRule::RepoScript {
        interpreters: vec![InterpreterSpec {
            path: fx.py_bin.clone(),
            allowed_flags: argv(&["-I"]),
        }],
        allow_direct: false,
        roots: vec![fx.repo_root.clone()],
        allowed_script_prefixes: Vec::new(),
    };
    let just_rule = CommandRule::ExactBinary {
        path: fx.just_bin.clone(),
        allowed_args: None,
        allowed_arg_prefixes: Vec::new(),
        forbidden_flags: Vec::new(),
        require_cwd_in_roots: Vec::new(),
    };
    let rules_a = [just_rule, script_rule.clone()];
    let rules_b = [script_rule, uv_rule];
    let inter: [&[CommandRule]; 2] = [&rules_a, &rules_b];

    evaluate_command_intersection(
        &argv(&[&py, "-I", &good_py]),
        &inter,
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap();
    let _ = evaluate_command_intersection(
        &argv(&[&just, "deploy"]),
        &inter,
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap_err();
    let _ = evaluate_command_intersection(
        &argv(&[&uv, "run", "--frozen", "python", &good_py]),
        &inter,
        &fx.policy,
        fx.target_uid(),
        &fx.host,
    )
    .unwrap_err();
}

struct RuntimeFixture {
    _dir: TempDir,
    repo_root: PathBuf,
    config_path: PathBuf,
    decrypt_marker: PathBuf,
    dump_env_tool: PathBuf,
    bundle_a: PathBuf,
    repo_bundle: PathBuf,
    tier0_bundle: PathBuf,
    host: TestHost,
}

fn write_mock_broker_scripts(bin_dir: &Path, decrypt_marker: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let mock_sops = bin_dir.join("mock-sops");
    write_executable(
        &mock_sops,
        &format!(
            r#"#!/bin/sh
set -eu
echo invoked >> "{marker}"
if [ -n "${{OP_SERVICE_ACCOUNT_TOKEN:-}}" ]; then
  echo "LEAKED OP TOKEN TO SOPS" >&2
  exit 9
fi
cmd=""
for a in "$@"; do
  case "$a" in decrypt|set|unset|encrypt) cmd="$a"; break ;; esac
done
case "$cmd" in
  decrypt)
    for arg in "$@"; do last="$arg"; done
    case "$last" in
      *fail-leak.sops.json) echo "error decoding AGE-SECRET-KEY-1TOPSECRETKEY999999 in bundle" >&2; exit 1 ;;
      *) cat "$last" ;;
    esac
    ;;
  set)
    prev=""; last=""
    for arg in "$@"; do prev="$last"; last="$arg"; done
    val=$(cat)
    key=$(printf '%s' "$last" | tr -d '[]"')
    python3 -c 'import json,sys; p,k,v=sys.argv[1:]; d=json.load(open(p)); d[k]=json.loads(v); json.dump(d,open(p,"w"))' "$prev" "$key" "$val"
    ;;
  unset)
    prev=""; last=""
    for arg in "$@"; do prev="$last"; last="$arg"; done
    key=$(printf '%s' "$last" | tr -d '[]"')
    python3 -c 'import json,sys; p,k=sys.argv[1:]; d=json.load(open(p)); d.pop(k,None); json.dump(d,open(p,"w"))' "$prev" "$key"
    ;;
  encrypt)
    cat
    ;;
esac
"#,
            marker = decrypt_marker.display()
        ),
    );

    let mock_op = bin_dir.join("mock-op");
    write_executable(
        &mock_op,
        "#!/bin/sh\nset -eu\n[ \"${OP_SERVICE_ACCOUNT_TOKEN:-}\" = \"ops_test_token_value\" ] || exit 1\nprintf 'AGE-SECRET-KEY-1MOCKKEYFORUNITTESTONLY000000000000000000000000'\n",
    );

    let dump_env_tool = bin_dir.join("dump-tool");
    write_executable(
        &dump_env_tool,
        r#"#!/bin/sh
set -eu
for k in API_KEY OTHER_KEY GRAFANA_TOKEN OP_SERVICE_ACCOUNT_TOKEN SOPS_AGE_KEY AGE_SECRET SEAL_FOO INFISICAL_TOKEN LD_PRELOAD PYTHONPATH RUBYOPT NODE_OPTIONS SUDO_USER HOME USER TF_IN_AUTOMATION; do
  eval "val=\${$k-__UNSET__}"
  printf '%s=%s\n' "$k" "$val"
done
"#,
    );
    (mock_sops, mock_op, dump_env_tool)
}

fn write_runtime_bundles(profiles_dir: &Path, repo_root: &Path) -> [PathBuf; 7] {
    let entries = [
        (
            profiles_dir.join("alpha.sops.json"),
            r#"{"API_KEY":"alpha-secret","OTHER_KEY":"other"}"#,
        ),
        (
            profiles_dir.join("beta.sops.json"),
            r#"{"API_KEY":"beta-conflict"}"#,
        ),
        (
            profiles_dir.join("obs.sops.json"),
            r#"{"API_KEY":"obs-api","GRAFANA_TOKEN":"graf-secret"}"#,
        ),
        (profiles_dir.join("fail-leak.sops.json"), "{}"),
        (
            profiles_dir.join("bad-env.sops.json"),
            r#"{"LD_PRELOAD":"/tmp/pwn.so"}"#,
        ),
        (
            repo_root.join("secrets/app.sops.json"),
            r#"{"API_KEY":"repo-secret-val"}"#,
        ),
        (
            repo_root.join("secrets/tier0-root.sops.json"),
            r#"{"API_KEY":"tier0-secret"}"#,
        ),
    ];
    for (path, content) in &entries {
        write_file_mode(path, content, 0o600);
    }
    write_file_mode(&repo_root.join(".sops.yaml"), "creation_rules: []\n", 0o644);
    entries.map(|(path, _)| path)
}

impl RuntimeFixture {
    fn new(bundles_enabled: bool, allow_write: bool) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path().to_path_buf();
        let repo_root = root.join("repo");
        let bin_dir = root.join("bin");
        let etc_dir = root.join("etc-seal");
        let profiles_dir = etc_dir.join("profiles");
        let fake_tmp = root.join("forbidden-tmp");
        for d in [&repo_root, &bin_dir, &profiles_dir, &fake_tmp] {
            fs::create_dir_all(d).expect("mkdir");
        }

        let decrypt_marker = root.join("sops-was-invoked");
        let (mock_sops, mock_op, dump_env_tool) =
            write_mock_broker_scripts(&bin_dir, &decrypt_marker);

        let host_key_file = etc_dir.join("age.key");
        write_file_mode(&host_key_file, "AGE-SECRET-KEY-1FAKEHOSTKEY\n", 0o400);
        let op_token_file = etc_dir.join("op-sa-token");
        write_file_mode(&op_token_file, "ops_test_token_value\n", 0o400);

        let [
            bundle_a,
            bundle_b,
            bundle_obs,
            bundle_leak,
            bundle_bad_env,
            repo_bundle,
            tier0_bundle,
        ] = write_runtime_bundles(&profiles_dir, &repo_root);

        let config_path = etc_dir.join("broker.toml");
        write_file_mode(
            &config_path,
            &format!(
                "schema_version = 1\n[runtime]\ntarget_user = \"dev\"\ntarget_home = \"{home}\"\nsops_binary = \"{sops}\"\nop_binary = \"{op}\"\nop_token_file = \"{tok}\"\nop_ref = \"op://Vault/Item/private key\"\nhost_key_file = \"{key}\"\nno_new_privs = true\n[policy]\nforbidden_temp_prefixes = [\"{tmp}\"]\nallowed_repo_roots = [\"{repo}\"]\n[profiles.alpha]\nbundle = \"{ba}\"\ncompany = \"acme\"\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n[profiles.beta]\nbundle = \"{bb}\"\ncompany = \"acme\"\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n[profiles.mcp-obs]\nbundle = \"{bo}\"\ntarget_user = \"mcp-proxy\"\nallowed_callers = [\"root\"]\nallowed_keys = [\"API_KEY\", \"GRAFANA_TOKEN\"]\nop_ref = \"op://Vault/McpKey/private key\"\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n[profiles.fail-leak]\nbundle = \"{bl}\"\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n[profiles.bad-env]\nbundle = \"{be}\"\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n[bundles]\nenabled = {bundles_enabled}\nallow_write = {allow_write}\nallowed_roots = [\"{repo}\"]\ndenied_path_patterns = [\"tier0-root\\\\.sops\\\\.json$\"]\nallowed_commands = [{{ kind = \"exact_binary\", path = \"{tool}\" }}]\n",
                home = root.join("home-dev").display(),
                sops = mock_sops.display(),
                op = mock_op.display(),
                tok = op_token_file.display(),
                key = host_key_file.display(),
                tmp = fake_tmp.display(),
                repo = repo_root.display(),
                ba = bundle_a.display(),
                bb = bundle_b.display(),
                bo = bundle_obs.display(),
                bl = bundle_leak.display(),
                be = bundle_bad_env.display(),
                tool = dump_env_tool.display(),
            ),
            0o644,
        );

        let host = TestHost::new(repo_root.clone());
        Self {
            _dir: dir,
            repo_root,
            config_path,
            decrypt_marker,
            dump_env_tool,
            bundle_a,
            repo_bundle,
            tier0_bundle,
            host,
        }
    }
}

#[test]
fn pre_decryption_gates_block_policy_caller_target_user_and_allowed_keys_before_sops() {
    let fx = RuntimeFixture::new(true, false);
    let dump_str = fx.dump_env_tool.to_string_lossy().into_owned();

    let check = check_broker_with_host(&fx.config_path, &fx.host).unwrap();
    assert!(check.ok, "unexpected check errors: {:?}", check.errors);
    assert_eq!(check.profiles_checked, 5);
    assert!(!fx.decrypt_marker.exists());

    let err = prepare_run_execution(
        &fx.config_path,
        "alpha",
        &[],
        &argv(&["cat", "/etc/passwd"]),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(matches!(err, SealError::BrokerDenied { .. }));
    assert!(!fx.decrypt_marker.exists());

    let mut dev_host = TestHost::new(fx.repo_root.clone());
    dev_host.sudo_uid = Some(dev_host.target_uid("dev"));
    let err = prepare_run_execution(
        &fx.config_path,
        "mcp-obs",
        &[],
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &dev_host,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not authorized"));
    assert!(!fx.decrypt_marker.exists());

    let err = prepare_run_execution(
        &fx.config_path,
        "alpha,mcp-obs",
        &[],
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(err.to_string().contains("disagree on target_user"));
    assert!(!fx.decrypt_marker.exists());

    let err = prepare_run_execution(
        &fx.config_path,
        "mcp-obs",
        &[SecretName::parse("NOT_ALLOWED").unwrap()],
        &[dump_str],
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(err.to_string().contains("allowed_keys"));
    assert!(!fx.decrypt_marker.exists());
}

#[test]
fn end_to_end_run_scrubs_env_filters_only_redacts_errors_and_rejects_bad_keys() {
    let fx = RuntimeFixture::new(true, false);
    let dump_str = fx.dump_env_tool.to_string_lossy().into_owned();
    let toxic = [
        ("OP_SERVICE_ACCOUNT_TOKEN", "ops_leak"),
        ("SOPS_AGE_KEY", "AGE-SECRET-KEY-1LEAK"),
        ("AGE_SECRET", "age_leak"),
        ("SEAL_FOO", "seal_leak"),
        ("INFISICAL_TOKEN", "inf_leak"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("PYTHONPATH", "/tmp/py"),
        ("RUBYOPT", "-r/tmp/rb"),
        ("NODE_OPTIONS", "--require=/tmp/n"),
        ("SUDO_USER", "dev"),
    ]
    .into_iter()
    .map(|(k, v)| (OsString::from(k), OsString::from(v)));

    let env_bin = env_binary_path().to_string_lossy().into_owned();
    let prepared = prepare_run_execution(
        &fx.config_path,
        "mcp-obs",
        &[SecretName::parse("API_KEY").unwrap()],
        &argv(&[&env_bin, "TF_IN_AUTOMATION=1", "--", &dump_str]),
        toxic,
        &fx.host,
    )
    .unwrap();

    let debug_str = format!("{prepared:?}");
    assert!(!debug_str.contains("obs-api"));
    assert!(!debug_str.contains("graf-secret"));
    assert_eq!(prepared.target.name, "mcp-proxy");

    let output = prepared.to_command().output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("API_KEY=obs-api\n"));
    assert!(stdout.contains("GRAFANA_TOKEN=__UNSET__\n"));
    assert!(stdout.contains("USER=mcp-proxy\n"));
    assert!(stdout.contains("TF_IN_AUTOMATION=1\n"));
    for scrubbed in [
        "OP_SERVICE_ACCOUNT_TOKEN=__UNSET__",
        "SOPS_AGE_KEY=__UNSET__",
        "AGE_SECRET=__UNSET__",
        "SEAL_FOO=__UNSET__",
        "INFISICAL_TOKEN=__UNSET__",
        "LD_PRELOAD=__UNSET__",
        "PYTHONPATH=__UNSET__",
        "RUBYOPT=__UNSET__",
        "NODE_OPTIONS=__UNSET__",
        "SUDO_USER=__UNSET__",
    ] {
        assert!(
            stdout.contains(scrubbed),
            "expected {scrubbed} in:\n{stdout}"
        );
    }

    let err = prepare_run_execution(
        &fx.config_path,
        "fail-leak",
        &[],
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(!err.to_string().contains("TOPSECRETKEY999999"));
    assert!(err.to_string().contains("[REDACTED]"));

    let dup = prepare_run_execution(
        &fx.config_path,
        "alpha,beta",
        &[],
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(matches!(dup, SealError::DuplicateKeyAcrossSources { .. }));

    let bad = prepare_run_execution(
        &fx.config_path,
        "bad-env",
        &[],
        &[dump_str],
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    assert!(matches!(bad, SealError::SessionSecretName { .. }));
}

#[test]
fn exec_bundles_enforces_enabled_flag_roots_and_denied_patterns() {
    let disabled_fx = RuntimeFixture::new(false, false);
    let disabled_dump = disabled_fx.dump_env_tool.to_string_lossy().into_owned();
    let err = prepare_exec_execution(
        &disabled_fx.config_path,
        &disabled_fx.repo_bundle.to_string_lossy(),
        &[disabled_dump],
        Vec::<(OsString, OsString)>::new(),
        &disabled_fx.host,
    )
    .unwrap_err();
    assert!(err.to_string().contains("disabled"));
    assert!(!disabled_fx.decrypt_marker.exists());

    let fx = RuntimeFixture::new(true, false);
    let dump_str = fx.dump_env_tool.to_string_lossy().into_owned();
    let exec_prepared = prepare_exec_execution(
        &fx.config_path,
        &fx.repo_bundle.to_string_lossy(),
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap();
    let exec_out = exec_prepared.to_command().output().unwrap();
    assert!(exec_out.status.success());
    assert!(
        String::from_utf8(exec_out.stdout)
            .unwrap()
            .contains("API_KEY=repo-secret-val\n")
    );

    let _ = prepare_exec_execution(
        &fx.config_path,
        &fx.tier0_bundle.to_string_lossy(),
        std::slice::from_ref(&dump_str),
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
    let _ = prepare_exec_execution(
        &fx.config_path,
        &fx.bundle_a.to_string_lossy(),
        &[dump_str],
        Vec::<(OsString, OsString)>::new(),
        &fx.host,
    )
    .unwrap_err();
}

#[test]
fn broker_write_set_unset_deliver_enforce_allow_write_roots_and_target_ownership() {
    // Fail-closed when allow_write = false.
    let ro = RuntimeFixture::new(true, false);
    let key = SecretName::parse("NEW_KEY").unwrap();
    let val = SecretValue::try_new("secret-value-1".to_owned()).unwrap();
    let err = broker_set_key_with_host(&ro.config_path, &ro.repo_bundle, &key, &val, &ro.host)
        .unwrap_err();
    assert!(err.to_string().contains("allow_write"));
    assert!(!ro.decrypt_marker.exists());

    // Opt-in allow_write = true succeeds and preserves target_user ownership.
    let fx = RuntimeFixture::new(true, true);
    let out1 =
        broker_set_key_with_host(&fx.config_path, &fx.repo_bundle, &key, &val, &fx.host).unwrap();
    assert_eq!(out1.status, WriteStatus::Written);
    let expected_owner = (fx.host.users["dev"].uid, fx.host.users["dev"].gid);
    assert!(
        fx.host
            .chown_calls
            .lock()
            .unwrap()
            .contains(&expected_owner)
    );

    // Re-setting the exact same value is idempotent (`Unchanged`).
    let out2 =
        broker_set_key_with_host(&fx.config_path, &fx.repo_bundle, &key, &val, &fx.host).unwrap();
    assert_eq!(out2.status, WriteStatus::Unchanged);

    // Unset removes the key; --if-exists reports removed=false on second unset.
    let unset1 = broker_unset_key_with_host(
        &fx.config_path,
        &fx.repo_bundle,
        &key,
        UnsetMode::RequirePresent,
        &fx.host,
    )
    .unwrap();
    assert!(unset1.removed);
    let unset2 = broker_unset_key_with_host(
        &fx.config_path,
        &fx.repo_bundle,
        &key,
        UnsetMode::IfExists,
        &fx.host,
    )
    .unwrap();
    assert!(!unset2.removed);

    // Deliver writes relative bundle path inside allowed_roots (including creating a new bundle).
    let payload = r#"{"secrets/app.sops.json":{"DELIVERED":"v1"},"secrets/brand-new.sops.json":{"CREATED_KEY":"v2"}}"#;
    let delivered = broker_deliver_from_reader_with_host(
        &fx.config_path,
        &fx.repo_root,
        Cursor::new(payload),
        &fx.host,
    )
    .unwrap();
    assert_eq!(delivered.len(), 2);
    assert!(fx.repo_root.join("secrets/brand-new.sops.json").is_file());

    // Refuses Tier-0 denied pattern and out-of-root bundles.
    let _ = broker_set_key_with_host(&fx.config_path, &fx.tier0_bundle, &key, &val, &fx.host)
        .unwrap_err();
    let _ =
        broker_set_key_with_host(&fx.config_path, &fx.bundle_a, &key, &val, &fx.host).unwrap_err();
}

#[test]
fn init_broker_rejects_unsafe_inputs_and_rolls_back_on_visudo_failure() {
    let dir = TempDir::new().unwrap();
    let seal_bin = dir.path().join("usr-local-bin/seal");
    write_executable(&seal_bin, "#!/bin/sh\nexit 0\n");
    let config_path = dir.path().join("etc/seal/broker.toml");
    let sudoers_dir = dir.path().join("etc/sudoers.d");
    let sudoers_path = sudoers_dir.join("90-seal-broker");

    let base_opts = || BrokerInitOptions {
        target_user: "dev".to_owned(),
        seal_bin: seal_bin.clone(),
        sops_bin: PathBuf::from("/usr/local/bin/sops"),
        op_bin: Some(PathBuf::from("/usr/local/bin/op")),
        host_key_file: None,
        op_token_file: Some(PathBuf::from("/etc/seal/op-sa-token")),
        op_ref: Some(OpReference::parse("op://Vault/Item/private key").unwrap()),
        repo_roots: vec![PathBuf::from("/home/dev/src")],
        config_path: config_path.clone(),
        sudoers_path: sudoers_path.clone(),
        no_sudoers: false,
        force: false,
        dry_run: false,
    };

    let mut non_root_host = TestHost::new(dir.path().to_path_buf());
    non_root_host.euid = 1000;
    assert!(matches!(
        init_broker_with_host(&base_opts(), &non_root_host).unwrap_err(),
        SealError::BrokerNotRoot { .. }
    ));

    let host = TestHost::new(dir.path().to_path_buf());

    let mut root_target = base_opts();
    root_target.target_user = "root".to_owned();
    let _ = init_broker_with_host(&root_target, &host).unwrap_err();

    let writable_bin = dir.path().join("usr-local-bin/writable-seal");
    write_file_mode(&writable_bin, "#!/bin/sh\n", 0o775);
    let mut writable_opts = base_opts();
    writable_opts.seal_bin = writable_bin;
    assert!(
        init_broker_with_host(&writable_opts, &host)
            .unwrap_err()
            .to_string()
            .contains("writable")
    );

    let sym_bin = dir.path().join("usr-local-bin/sym-seal");
    symlink(&seal_bin, &sym_bin).unwrap();
    let mut sym_opts = base_opts();
    sym_opts.seal_bin = sym_bin;
    assert!(
        init_broker_with_host(&sym_opts, &host)
            .unwrap_err()
            .to_string()
            .contains("symlink")
    );

    let mut bad_owner_host = TestHost::new(dir.path().to_path_buf());
    bad_owner_host.root_uid = current_uid() + 9999;
    assert!(
        init_broker_with_host(&base_opts(), &bad_owner_host)
            .unwrap_err()
            .to_string()
            .contains("owned by root")
    );

    host.visudo_ok.store(false, Ordering::SeqCst);
    assert!(matches!(
        init_broker_with_host(&base_opts(), &host).unwrap_err(),
        SealError::ExternalCommandFailed { .. }
    ));
    assert!(!config_path.exists());
    assert!(!sudoers_path.exists());
    let leftovers: Vec<_> = fs::read_dir(&sudoers_dir).unwrap().collect();
    assert!(leftovers.is_empty());
}

#[test]
fn init_broker_dry_run_and_atomic_write_permissions() {
    let dir = TempDir::new().unwrap();
    let seal_bin = dir.path().join("usr-local-bin/seal");
    write_executable(&seal_bin, "#!/bin/sh\nexit 0\n");
    let etc_seal = dir.path().join("etc/seal");
    let config_path = etc_seal.join("broker.toml");
    let sudoers_path = dir.path().join("etc/sudoers.d/90-seal-broker");
    let host = TestHost::new(dir.path().to_path_buf());

    let base_opts = || BrokerInitOptions {
        target_user: "dev".to_owned(),
        seal_bin: seal_bin.clone(),
        sops_bin: PathBuf::from("/usr/local/bin/sops"),
        op_bin: Some(PathBuf::from("/usr/local/bin/op")),
        host_key_file: None,
        op_token_file: Some(PathBuf::from("/etc/seal/op-sa-token")),
        op_ref: Some(OpReference::parse("op://Vault/Item/private key").unwrap()),
        repo_roots: vec![PathBuf::from("/home/dev/src")],
        config_path: config_path.clone(),
        sudoers_path: sudoers_path.clone(),
        no_sudoers: false,
        force: false,
        dry_run: false,
    };

    let mut dry_opts = base_opts();
    dry_opts.dry_run = true;
    let dry_out = init_broker_with_host(&dry_opts, &host).unwrap();
    assert!(dry_out.dry_run);
    assert!(!config_path.exists());
    assert!(!sudoers_path.exists());
    let cfg_preview = dry_out.config_preview.as_deref().unwrap();
    let parsed_preview = BrokerConfig::parse(cfg_preview, &config_path).unwrap();
    assert!(!parsed_preview.bundles.enabled);
    assert!(!parsed_preview.bundles.allow_write);
    let sudoers_preview = dry_out.sudoers_preview.as_deref().unwrap();
    assert_eq!(sudoers_preview, render_sudoers_rule("dev", &seal_bin));
    assert!(sudoers_preview.contains(&format!("secure_path=\"{SUDOERS_SECURE_PATH}\"")));
    assert!(sudoers_preview.contains("broker set *"));
    assert!(sudoers_preview.contains("broker unset *"));
    assert!(sudoers_preview.contains("broker deliver"));

    let outcome = init_broker_with_host(&base_opts(), &host).unwrap();
    assert!(!outcome.dry_run);
    assert_eq!(host.visudo_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fs::metadata(&etc_seal).unwrap().mode() & 0o777, 0o755);
    assert_eq!(
        fs::metadata(etc_seal.join("profiles")).unwrap().mode() & 0o777,
        0o750
    );
    assert_eq!(fs::metadata(&config_path).unwrap().mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(&sudoers_path).unwrap().mode() & 0o777, 0o440);

    let loaded = BrokerConfig::load(&config_path, &host).unwrap();
    assert_eq!(loaded.runtime.target_user, "dev");
    assert!(!loaded.bundles.enabled);
    assert!(!loaded.bundles.allow_write);

    assert!(matches!(
        init_broker_with_host(&base_opts(), &host).unwrap_err(),
        SealError::ConfigAlreadyExists { .. }
    ));

    let mut force_opts = base_opts();
    force_opts.force = true;
    force_opts.no_sudoers = true;
    let outcome2 = init_broker_with_host(&force_opts, &host).unwrap();
    assert!(outcome2.sudoers_path.is_none());
}

#[test]
fn cli_binary_enforces_sudo_user_config_lock_and_root_requirement() {
    let seal_exe = env!("CARGO_BIN_EXE_seal");
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("custom-broker.toml");
    write_file_mode(&cfg, "schema_version = 1\n", 0o644);

    let out = Command::new(seal_exe)
        .env("SUDO_USER", "dev")
        .args(["broker", "--config"])
        .arg(&cfg)
        .arg("list")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("overriding --config under sudo is forbidden")
    );

    if current_uid() != 0 {
        let out = Command::new(seal_exe)
            .args(["init", "--mode", "broker", "--user", "dev"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("sudo"));
    }
}
