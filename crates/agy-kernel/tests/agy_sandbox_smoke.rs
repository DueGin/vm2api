//! Zero-credential real `agy` CLI sandbox smoke test.
//!
//! Runs ONLY when an installed `agy` binary is found (`AGY_TEST_BIN` or `/Users/duegin/.local/bin/agy`).
//! Never touches `~/.gemini` or host OS keyring: forces isolated temporary HOME/XDG/`--gemini-dir`
//! + `SSH_CONNECTION` + unreachable loopback proxy (`http://127.0.0.1:1`).

use agy_kernel::{
    acp::AcpProcess,
    config::{AccountConfig, SecretString},
    fifo_diag::FifoDiagnostics,
    fingerprint::derive_installation_id,
    protocol::{MIN_AGY_VERSION, semver_meets_min},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

fn find_agy_bin() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("AGY_TEST_BIN") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
    }
    let default_local = PathBuf::from("/Users/duegin/.local/bin/agy");
    if default_local.is_file() {
        return Some(default_local);
    }
    None
}

#[tokio::test]
async fn real_agy_zero_credential_isolated_acp_probe() {
    let Some(agy_bin) = find_agy_bin() else {
        eprintln!("skipping real_agy_zero_credential_isolated_acp_probe: agy binary not found");
        return;
    };

    let root = std::env::temp_dir().join(format!(
        "agy-real-smoke-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let home = root.join("home");
    let gemini = root.join("gemini-root");
    let work = root.join("work");
    let run = root.join("run");
    for d in [&home, &gemini, &work, &run] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let seed_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let account = AccountConfig {
        account_id: "smoke-acct-1".into(),
        env_id: "smoke-acct-1".into(),
        agy_home: home,
        gemini_dir: Some(gemini.clone()),
        app_data_dir: "antigravity-cli".into(),
        work_dir: work.clone(),
        run_dir: run.clone(),
        proxy_id: "px-smoke".into(),
        proxy_sha256: "0".repeat(64),
        proxy_url: Some("http://127.0.0.1:1".into()),
        netns_transparent_egress: false,
        oauth_proxy_required: true,
        max_concurrency: 1,
        slot_seed: Some(SecretString::new(seed_hex.into())),
        enable_telemetry: false,
        include_default_customizations: false,
        ..Default::default()
    };

    let fifo = FifoDiagnostics::create(&run, "real-smoke").unwrap();
    let mut proc = AcpProcess::spawn(&agy_bin, &account, &fifo)
        .await
        .expect("real agy acp initialize must succeed in isolated temp sandbox");

    // 1) Verify real agy 1.6.x ACP capabilities parsed cleanly!
    let ver = proc
        .capabilities
        .version
        .as_deref()
        .expect("agy reports version");
    assert!(
        semver_meets_min(ver, MIN_AGY_VERSION),
        "agy version {ver} must be >= {MIN_AGY_VERSION}"
    );
    assert!(proc.capabilities.mcp_http, "agy 1.6.x supports HTTP MCP");
    assert!(proc.capabilities.image, "agy 1.6.x supports image input");
    assert!(proc.capabilities.resume, "agy 1.6.x supports session resume");
    assert!(
        proc.capabilities.antigravity_turn_usage,
        "agy 1.6.x supports per-turn usage"
    );
    assert!(
        proc.capabilities.antigravity_system_prompt_append,
        "agy 1.6.x supports systemPrompt.append"
    );

    // 2) Verify HMAC installation_id was deterministically seeded inside isolated gemini_dir!
    let inst_path = gemini.join("antigravity-cli").join("installation_id");
    assert!(inst_path.is_file());
    let expected_inst = derive_installation_id(&hex::decode(seed_hex).unwrap(), "smoke-acct-1");
    assert_eq!(fs::read_to_string(&inst_path).unwrap().trim(), expected_inst);

    // 3) Verify SSH_CONNECTION completely blocks host keyring access: session/new MUST fail with OAuth required!
    let err = proc
        .new_session(Path::new(&work), vec![], None)
        .await
        .expect_err("unauthenticated isolated sandbox must NOT inherit host keyring credentials");
    assert_eq!(
        err.code, "gemini_oauth_required",
        "expected gemini_oauth_required, got: {err:?}"
    );

    proc.shutdown().await;
    drop(fifo);
    let _ = fs::remove_dir_all(&root);
}
