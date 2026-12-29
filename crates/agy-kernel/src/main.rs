use agy_kernel::error::KernelError;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    // Defense-in-depth on Linux: prevent same-UID ptrace / `/proc/<pid>/mem` reads of
    // `internal_token` and `session_salt` held in kernel memory (R1).
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    if let Err(error) = run().await {
        eprintln!("kin-agy-kernel: {} ({})", error.message, error.code);
        std::process::exit(2);
    }
}

async fn run() -> Result<(), KernelError> {
    let mut args = std::env::args_os().skip(1);
    let mut gateway_worker = false;
    let mut config_path = None;
    let mut config_stdin = false;
    let mut listen_fd: Option<std::os::unix::io::RawFd> = None;
    let mut probe = false;
    let mut agy_bin = None;
    let mut show_version = false;
    while let Some(arg) = args.next() {
        match arg.to_string_lossy().as_ref() {
            "--gateway-worker" => gateway_worker = true,
            "--probe-acp" => probe = true,
            "--version" => show_version = true,
            "--config" => config_path = args.next().map(PathBuf::from),
            "--config-stdin" => config_stdin = true,
            "--listen-fd" => {
                let raw = args
                    .next()
                    .ok_or_else(|| KernelError::bad_request("--listen-fd requires a file descriptor"))?;
                let parsed = raw
                    .to_string_lossy()
                    .parse::<std::os::unix::io::RawFd>()
                    .map_err(|_| KernelError::bad_request("invalid --listen-fd value"))?;
                listen_fd = Some(parsed);
            }
            "--agy-bin" => agy_bin = args.next().map(PathBuf::from),
            unknown => {
                return Err(KernelError::bad_request(format!(
                    "unknown argument: {unknown}"
                )));
            }
        }
    }
    if show_version {
        println!("kin-agy-kernel {}", agy_kernel::KERNEL_VERSION);
        return Ok(());
    }
    if probe {
        let bin =
            agy_bin.ok_or_else(|| KernelError::bad_request("--probe-acp requires --agy-bin"))?;
        let capability = agy_kernel::acp::probe_async(&bin, &std::env::temp_dir()).await?;
        println!(
            "{}",
            serde_json::json!({
                "version": capability.version,
                "mcp_http": capability.mcp_http,
                "image": capability.image,
                "audio": capability.audio,
                "embedded_context": capability.embedded_context,
                "session_resume": capability.resume,
                "session_close": capability.close,
                "session_fork": capability.fork,
                "antigravity_tier": capability.antigravity_tier,
                "antigravity_system_prompt_append": capability.antigravity_system_prompt_append,
                "antigravity_turn_usage": capability.antigravity_turn_usage
            })
        );
        return Ok(());
    }
    if !gateway_worker {
        return Err(KernelError::bad_request(
            "expected --gateway-worker (--config <path> | --config-stdin)",
        ));
    }
    let config = if config_stdin {
        use std::io::Read;
        let mut raw = Vec::new();
        std::io::stdin()
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| KernelError::bad_request(format!("cannot read config from stdin: {e}")))?;
        agy_kernel::config::load_from_bytes(&raw)?
    } else {
        let path = config_path.ok_or_else(|| {
            KernelError::bad_request("--gateway-worker requires --config <path> or --config-stdin")
        })?;
        agy_kernel::config::load(&path)?
    };
    agy_kernel::server::serve_with_listen_fd(config, listen_fd).await
}
