#![windows_subsystem = "windows"]

use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "claude-shield-daemon", about = "Headless background WFP guard for Claude Desktop and Claude Code")]
struct Args {
    /// Path to config.toml (defaults to <exe_dir>\config.toml if present)
    #[arg(short, long)]
    config: Option<PathBuf>,
}

fn default_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("config.toml");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("config.toml")
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let cfg_path = args.config.unwrap_or_else(default_config_path);
    if let Err(e) = claude_shield::daemon::run_daemon(&cfg_path).await {
        claude_shield::daemon::append_log(&format!("claude-shield-daemon error: {e:#}"));
    }
}
