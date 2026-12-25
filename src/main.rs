use anyhow::{Context, Result};
use clap::Parser;
use claude_shield::{
    adapters, claude_desktop, config::ShieldConfig, daemon, geoip, runner, tui,
};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "claude-shield",
    version,
    about = "Zero-leak Windows WFP kill-switch, hidden background guard, Job Object custody, and TUI for Claude Desktop & Claude Code"
)]
struct Cli {
    /// Path to config.toml
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Launch the interactive ratatui terminal UI
    #[arg(long)]
    tui: bool,

    /// Run pre-flight checks, install dynamic WFP rules, and launch Claude Code inside a Job Object
    #[arg(long)]
    run: bool,

    /// Run the persistent background WFP guard in the current terminal (prefer claude-shield-daemon.exe for hidden mode)
    #[arg(long)]
    daemon: bool,

    /// Show status of the hidden background daemon and recent log tail
    #[arg(long)]
    status: bool,

    /// Stop the running background daemon cleanly
    #[arg(long)]
    stop_daemon: bool,

    /// Register hidden Windows logon Scheduled Task (ClaudeShieldDaemon, RunLevel Highest) and start it
    #[arg(long)]
    install_autostart: bool,

    /// Stop the daemon and unregister the Windows logon Scheduled Task
    #[arg(long)]
    uninstall_autostart: bool,

    /// Discover installed Claude Desktop (MSIX/Squirrel), embedded CLI, and helper executables
    #[arg(long)]
    discover_desktop: bool,

    /// Launch Claude Desktop with sanitized env and Electron proxy/QUIC/WebRTC flags
    #[arg(long)]
    launch_desktop: bool,

    /// Run OS leak audit, policy plan preview, and routed pre-flight check without launching Claude
    #[arg(long)]
    check_only: bool,

    /// Write a default config.toml (copy of config.example.toml) if missing
    #[arg(long)]
    init_config: bool,

    /// List Windows network adapters (with Alias, GUID, IfIndex, LUID, IPv4, DNS)
    #[arg(long)]
    list_adapters: bool,

    /// Print the dry-run dynamic WFP policy plan (does not require Administrator)
    #[arg(long)]
    dump_wfp_plan: bool,

    /// Download/update aggregated IPv4/IPv6 CIDR zone files for blocked_countries from ipdeny.com
    #[arg(long)]
    update_geoip: bool,

    /// Additional arguments forwarded to Claude Code when using --run
    #[arg(last = true)]
    claude_args: Vec<String>,
}

fn find_daemon_exe() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("claude-shield-daemon.exe");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("claude-shield-daemon.exe")
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.init_config {
        if cli.config.exists() {
            println!("Config already exists at {}", cli.config.display());
        } else {
            std::fs::write(&cli.config, include_str!("../config.example.toml"))?;
            println!("Wrote default configuration to {}", cli.config.display());
        }
        return Ok(());
    }

    if cli.list_adapters {
        let list = adapters::list_adapters()?;
        println!("{}", adapters::format_adapter_table(&list));
        return Ok(());
    }

    if cli.status {
        let running = daemon::is_daemon_running();
        println!("Daemon running: {}", if running { "YES" } else { "NO" });
        if let Some(st) = daemon::read_status() {
            println!("{}", serde_json::to_string_pretty(&st)?);
        } else {
            println!("Status file not found yet ({})", daemon::status_path().display());
        }
        let lp = daemon::log_path();
        if lp.is_file()
            && let Ok(text) = std::fs::read_to_string(&lp)
        {
            println!("\n--- Recent log ({}) ---", lp.display());
            let lines: Vec<&str> = text.lines().collect();
            for line in lines.iter().rev().take(15).rev() {
                println!("{line}");
            }
        }
        return Ok(());
    }

    if cli.stop_daemon {
        daemon::signal_stop_daemon()?;
        println!("Stop signal sent to claude-shield-daemon.");
        return Ok(());
    }

    if cli.uninstall_autostart {
        daemon::uninstall_autostart()?;
        println!("Stopped daemon and removed Scheduled Task '{}'.", daemon::TASK_NAME);
        return Ok(());
    }

    let (cfg, loaded) = ShieldConfig::load_or_default(&cli.config)?;
    if !loaded && !cli.daemon {
        eprintln!(
            "[claude-shield] {} not found; using built-in defaults (run --init-config to generate one).",
            cli.config.display()
        );
    }

    if cli.discover_desktop {
        let disc = claude_desktop::discover_claude_desktop(&cfg);
        println!("Package Families: {:?}", disc.package_families);
        println!("Install Roots:");
        for r in &disc.install_roots {
            println!("  - {}", r.display());
        }
        println!(
            "Primary Desktop EXE: {}",
            disc.primary_desktop_exe
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!(
            "Embedded/Native CLI: {}",
            disc.embedded_cli_exe
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!("Discovered Executables ({}):", disc.executables.len());
        for exe in &disc.executables {
            println!("  - {}", exe.display());
        }
        for n in &disc.notes {
            println!("[INFO] {n}");
        }
        return Ok(());
    }

    if cli.install_autostart {
        let daemon_exe = find_daemon_exe();
        daemon::install_autostart(&daemon_exe, &cli.config, true).with_context(|| {
            format!(
                "ensure '{}' exists and run from an elevated Administrator terminal",
                daemon_exe.display()
            )
        })?;
        println!(
            "Installed and started hidden logon task '{}' -> {}",
            daemon::TASK_NAME,
            daemon_exe.display()
        );
        println!("Log file: {}", daemon::log_path().display());
        return Ok(());
    }

    if cli.daemon {
        return daemon::run_daemon(&cli.config).await;
    }

    if cli.launch_desktop {
        let proxy = if cfg.network.mode == claude_shield::config::NetworkMode::Proxy {
            Some(cfg.parse_proxy()?)
        } else {
            None
        };
        let pid = claude_desktop::launch_claude_desktop(&cfg, proxy.as_ref())?;
        println!("Launched Claude Desktop (PID {pid}).");
        return Ok(());
    }

    if cli.update_geoip {
        let countries = cfg.normalized_blocked_countries();
        let results =
            geoip::update_geoip_zones(Path::new(&cfg.security.geoip_dir), &countries).await?;
        for line in results {
            println!("{line}");
        }
        return Ok(());
    }

    if cli.dump_wfp_plan {
        let prep = runner::prepare_session(&cfg, false)?;
        for w in &prep.warnings {
            eprintln!("[WARN] {w}");
        }
        println!("{}", prep.plan.summarize());
        return Ok(());
    }

    if cli.check_only {
        let ok = runner::run_check_only(&cfg).await?;
        if !ok {
            std::process::exit(1);
        }
        return Ok(());
    }

    if cli.run {
        let code = runner::run_supervised(&cfg, &cli.claude_args).await?;
        std::process::exit(code as i32);
    }

    match tui::run_tui(cfg, cli.config).await? {
        tui::TuiOutcome::Quit => Ok(()),
        tui::TuiOutcome::Launch { config } => {
            let code = runner::run_supervised(&config, &cli.claude_args).await?;
            std::process::exit(code as i32);
        }
    }
}
