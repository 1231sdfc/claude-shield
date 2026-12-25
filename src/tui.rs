use crate::adapters::{AdapterInfo, list_adapters};
use crate::config::{NetworkMode, ShieldConfig};
use crate::os_audit::{FindingLevel, OsAuditReport, run_os_audit};
use crate::preflight::{PreflightReport, format_preflight, run_preflight};
use crate::runner::prepare_session;
use anyhow::Result;
use chrono::Local;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;

pub enum TuiOutcome {
    Quit,
    Launch { config: ShieldConfig },
}

enum BgMessage {
    PreflightDone(Result<PreflightReport, String>),
}

struct App {
    cfg: ShieldConfig,
    cfg_path: PathBuf,
    tab: usize,
    selected_row: usize,
    adapters: Vec<AdapterInfo>,
    audit: OsAuditReport,
    preflight: Option<PreflightReport>,
    preflight_running: bool,
    plan_preview: String,
    logs: Vec<String>,
    bg_rx: mpsc::UnboundedReceiver<BgMessage>,
    bg_tx: mpsc::UnboundedSender<BgMessage>,
}

const CONTROL_COUNT: usize = 14;

impl App {
    fn new(cfg: ShieldConfig, cfg_path: PathBuf) -> Self {
        let (bg_tx, bg_rx) = mpsc::unbounded_channel();
        let mut app = Self {
            cfg,
            cfg_path,
            tab: 0,
            selected_row: 0,
            adapters: Vec::new(),
            audit: run_os_audit(),
            preflight: None,
            preflight_running: false,
            plan_preview: String::new(),
            logs: Vec::new(),
            bg_rx,
            bg_tx,
        };
        app.log("Initialized claude-shield TUI.");
        app.refresh_system();
        app
    }

    fn log(&mut self, msg: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {}", msg.into()));
        if self.logs.len() > 200 {
            self.logs.remove(0);
        }
    }

    fn refresh_system(&mut self) {
        self.audit = run_os_audit();
        match list_adapters() {
            Ok(list) => {
                self.adapters = list;
                self.log(format!("Discovered {} network adapters.", self.adapters.len()));
            }
            Err(e) => {
                self.log(format!("Adapter enumeration error: {e}"));
            }
        }
        self.refresh_plan_preview();
    }

    fn refresh_plan_preview(&mut self) {
        match prepare_session(&self.cfg, false) {
            Ok(prep) => {
                let mut text = prep.plan.summarize();
                if !prep.warnings.is_empty() {
                    text.push_str("\n\nWarnings:\n");
                    for w in &prep.warnings {
                        text.push_str(&format!("  - {w}\n"));
                    }
                }
                self.plan_preview = text;
            }
            Err(e) => {
                self.plan_preview = format!("Policy plan unavailable:\n{e:#}");
            }
        }
    }

    fn trigger_preflight(&mut self) {
        if self.preflight_running {
            return;
        }
        match prepare_session(&self.cfg, false) {
            Ok(prep) => {
                self.preflight_running = true;
                self.log("Running routed pre-flight check (ip-api.com, ipinfo.io, icanhazip.com)...");
                let cfg_clone = self.cfg.clone();
                let bind_ip = prep.local_bind_ip;
                let proxy = prep.proxy.clone();
                let tx = self.bg_tx.clone();
                tokio::spawn(async move {
                    let res = run_preflight(&cfg_clone, bind_ip, proxy.as_ref())
                        .await
                        .map_err(|e| format!("{e:#}"));
                    let _ = tx.send(BgMessage::PreflightDone(res));
                });
            }
            Err(e) => {
                self.log(format!("Pre-flight setup error: {e:#}"));
            }
        }
    }

    fn drain_bg(&mut self) {
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                BgMessage::PreflightDone(Ok(report)) => {
                    let ok = report.passed;
                    let summary = format!(
                        "Pre-flight {}: ip={} cc={} dc={}",
                        if ok { "PASS" } else { "FAIL" },
                        report
                            .observed_ip
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "-".into()),
                        report.observed_country.as_deref().unwrap_or("-"),
                        report.datacenter_detected
                    );
                    self.preflight = Some(report);
                    self.preflight_running = false;
                    self.log(summary);
                }
                BgMessage::PreflightDone(Err(err)) => {
                    self.preflight_running = false;
                    self.log(format!("Pre-flight error: {err}"));
                }
            }
        }
    }

    fn adjust_selected(&mut self, dir: i32) {
        match self.selected_row {
            0 => {
                self.cfg.preset = if dir >= 0 {
                    self.cfg.preset.next()
                } else {
                    self.cfg.preset.prev()
                };
                self.log(format!("Preset -> {}", self.cfg.preset));
            }
            1 => {
                self.cfg.network.mode = match self.cfg.network.mode {
                    NetworkMode::Tun => NetworkMode::Proxy,
                    NetworkMode::Proxy => NetworkMode::Tun,
                };
                self.log(format!("Network Mode -> {}", self.cfg.network.mode));
            }
            2 => {
                // Cycle through non-loopback adapter friendly names for convenience.
                let names: Vec<String> = self
                    .adapters
                    .iter()
                    .filter(|a| !a.is_loopback)
                    .map(|a| a.friendly_name.clone())
                    .collect();
                if !names.is_empty() {
                    let cur = names
                        .iter()
                        .position(|n| n.eq_ignore_ascii_case(&self.cfg.network.adapter_match))
                        .unwrap_or(0);
                    let next = if dir >= 0 {
                        (cur + 1) % names.len()
                    } else {
                        (cur + names.len() - 1) % names.len()
                    };
                    self.cfg.network.adapter_match = names[next].clone();
                    self.log(format!("Adapter -> {}", self.cfg.network.adapter_match));
                }
            }
            3 => {
                self.cfg.network.tunnel_supports_ipv6 = !self.cfg.network.tunnel_supports_ipv6;
            }
            4 => {
                self.cfg.security.block_quic_udp_443 = !self.cfg.security.block_quic_udp_443;
            }
            5 => {
                self.cfg.security.block_dot_853 = !self.cfg.security.block_dot_853;
            }
            6 => {
                self.cfg.security.block_doh_known_ips = !self.cfg.security.block_doh_known_ips;
            }
            7 => {
                self.cfg.security.block_stun_webrtc = !self.cfg.security.block_stun_webrtc;
            }
            8 => {
                self.cfg.security.block_local_discovery = !self.cfg.security.block_local_discovery;
            }
            9 => {
                self.cfg.security.block_ipv6_when_ipv4_only =
                    !self.cfg.security.block_ipv6_when_ipv4_only;
            }
            10 => {
                self.cfg.security.block_icmp_leaks = !self.cfg.security.block_icmp_leaks;
            }
            11 => {
                self.cfg.security.block_ssh_in_proxy_mode =
                    !self.cfg.security.block_ssh_in_proxy_mode;
            }
            12 => {
                self.cfg.security.allow_datacenter_ip = !self.cfg.security.allow_datacenter_ip;
            }
            13 => {
                self.cfg.claude.auto_patch_settings = !self.cfg.claude.auto_patch_settings;
            }
            _ => {}
        }
        self.refresh_plan_preview();
    }

    fn save_config(&mut self) {
        match self.cfg.save(&self.cfg_path) {
            Ok(()) => self.log(format!(
                "Saved config to {} (running daemon hot-reloads automatically)",
                self.cfg_path.display()
            )),
            Err(e) => self.log(format!("Save failed: {e:#}")),
        }
    }
}

pub async fn run_tui(cfg: ShieldConfig, cfg_path: PathBuf) -> Result<TuiOutcome> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(cfg, cfg_path);
    let outcome = loop {
        app.drain_bg();
        terminal.draw(|f| draw_ui(f, &app))?;

        if event::poll(Duration::from_millis(120))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break TuiOutcome::Quit,
                KeyCode::Char('1') => app.tab = 0,
                KeyCode::Char('2') => app.tab = 1,
                KeyCode::Char('3') => app.tab = 2,
                KeyCode::Char('4') => app.tab = 3,
                KeyCode::Char('5') => app.tab = 4,
                KeyCode::Tab => app.tab = (app.tab + 1) % 5,
                KeyCode::Up | KeyCode::Char('k') if app.tab == 0 => {
                    app.selected_row = app.selected_row.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') if app.tab == 0 => {
                    app.selected_row = (app.selected_row + 1).min(CONTROL_COUNT - 1);
                }
                KeyCode::Left | KeyCode::Char('h') if app.tab == 0 => app.adjust_selected(-1),
                KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(' ') | KeyCode::Enter
                    if app.tab == 0 =>
                {
                    app.adjust_selected(1);
                }
                KeyCode::Char('a') => app.refresh_system(),
                KeyCode::Char('p') => {
                    app.trigger_preflight();
                    app.tab = 2;
                }
                KeyCode::Char('s') => app.save_config(),
                KeyCode::Char('r') => {
                    break TuiOutcome::Launch {
                        config: app.cfg.clone(),
                    };
                }
                _ => {}
            }
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(outcome)
}

fn draw_ui(f: &mut ratatui::Frame<'_>, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(f.area());

    let profile = app.cfg.resolved_profile();
    let elev_span = if app.audit.is_elevated {
        Span::styled(
            " ADMIN ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " NO ADMIN ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        )
    };
    let daemon_span = if crate::daemon::is_daemon_running() {
        Span::styled(
            " DAEMON ON ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " DAEMON OFF ",
            Style::default().fg(Color::Black).bg(Color::DarkGray),
        )
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " claude-shield ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("│ "),
        elev_span,
        Span::raw(" "),
        daemon_span,
        Span::raw(" │ "),
        Span::styled(
            format!("{} ", profile.timezone),
            Style::default().fg(Color::Yellow),
        ),
        Span::raw("│ "),
        Span::styled(
            format!("Mode: {} ", app.cfg.network.mode),
            Style::default().fg(Color::Magenta),
        ),
        Span::raw("│ "),
        Span::raw(format!("Blocked: {}", app.cfg.normalized_blocked_countries().join(","))),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Supervisor Status"));
    f.render_widget(header, chunks[0]);

    let titles = [
        "1: Controls",
        "2: Adapters",
        "3: Pre-flight & Audit",
        "4: WFP Policy Plan",
        "5: Event Log",
    ];
    let tabs = Tabs::new(titles)
        .select(app.tab)
        .block(Block::default().borders(Borders::ALL).title("Views"))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[1]);

    match app.tab {
        0 => draw_controls(f, chunks[2], app),
        1 => draw_adapters(f, chunks[2], app),
        2 => draw_preflight_audit(f, chunks[2], app),
        3 => draw_plan(f, chunks[2], app),
        _ => draw_logs(f, chunks[2], app),
    }

    let footer = Paragraph::new(
        " [1-5/Tab] Switch view  [↑/↓] Select  [←/→/Space] Toggle  [p] Pre-flight  [a] Refresh  [s] Save config  [r] Launch Claude  [q] Quit",
    )
    .style(Style::default().fg(Color::Gray));
    f.render_widget(footer, chunks[3]);
}

fn on_off(b: bool) -> &'static str {
    if b { "ON" } else { "OFF" }
}

fn draw_controls(f: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let profile = app.cfg.resolved_profile();
    let rows = vec![
        format!("Location Preset             : {}", profile.preset),
        format!("Network Mode                : {}", app.cfg.network.mode),
        format!("TUN Adapter Match           : {}", app.cfg.network.adapter_match),
        format!(
            "TUN Supports IPv6           : {}",
            on_off(app.cfg.network.tunnel_supports_ipv6)
        ),
        format!(
            "Block QUIC (UDP 443)        : {}",
            on_off(app.cfg.security.block_quic_udp_443)
        ),
        format!(
            "Block DoT (TCP/UDP 853)     : {}",
            on_off(app.cfg.security.block_dot_853)
        ),
        format!(
            "Block Known DoH IPs         : {}",
            on_off(app.cfg.security.block_doh_known_ips)
        ),
        format!(
            "Block STUN / WebRTC         : {}",
            on_off(app.cfg.security.block_stun_webrtc)
        ),
        format!(
            "Block LLMNR/mDNS/NB/SMB     : {}",
            on_off(app.cfg.security.block_local_discovery)
        ),
        format!(
            "Block IPv6 when IPv4-only   : {}",
            on_off(app.cfg.security.block_ipv6_when_ipv4_only)
        ),
        format!(
            "Block ICMPv4/v6 Leaks       : {}",
            on_off(app.cfg.security.block_icmp_leaks)
        ),
        format!(
            "Block SSH/22 in Proxy Mode  : {}",
            on_off(app.cfg.security.block_ssh_in_proxy_mode)
        ),
        format!(
            "Allow Datacenter Exit IP    : {}",
            on_off(app.cfg.security.allow_datacenter_ip)
        ),
        format!(
            "Auto-patch settings.json    : {}",
            on_off(app.cfg.claude.auto_patch_settings)
        ),
    ];

    let items: Vec<ListItem> = rows.into_iter().map(ListItem::new).collect();
    let mut state = ListState::default();
    state.select(Some(app.selected_row));
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Configuration & Hardening (config.toml)"),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, cols[0], &mut state);

    let summary = format!(
        "Resolved Profile\n\
         TZ:           {}\n\
         Locale:       {}\n\
         Country:      {}\n\
         Time Format:  {}\n\
         Proxy URL:    {}\n\
         Git Identity: {} <{}>\n\
         Browser:      {}\n\
         Telemetry Off:{}\n\
         Config File:  {}\n\
         Pre-flight:   {}\n",
        profile.timezone,
        profile.locale,
        profile.country_code,
        profile.time_format,
        app.cfg.network.proxy_url,
        profile.git_author_name,
        profile.git_author_email,
        profile
            .browser_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(unset)".into()),
        on_off(app.cfg.claude.disable_nonessential_traffic),
        app.cfg_path.display(),
        if app.preflight_running {
            "RUNNING..."
        } else if let Some(r) = &app.preflight {
            if r.passed { "PASS" } else { "FAIL" }
        } else {
            "not run (press 'p')"
        }
    );
    let side = Paragraph::new(summary)
        .block(Block::default().borders(Borders::ALL).title("Effective Profile"))
        .wrap(Wrap { trim: false });
    f.render_widget(side, cols[1]);
}

fn draw_adapters(f: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let lines: Vec<Line> = app
        .adapters
        .iter()
        .map(|a| {
            let color = if a.is_tunnel && a.is_up {
                Color::Green
            } else if a.is_up {
                Color::White
            } else {
                Color::DarkGray
            };
            let v4 = a
                .ipv4_addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            Line::from(Span::styled(
                format!(
                    "[{}] {:22} if={:<3} luid=0x{:016x} IPv4={} ({})",
                    if a.is_up { "UP  " } else { "DOWN" },
                    a.friendly_name,
                    a.if_index,
                    a.luid,
                    if v4.is_empty() { "-" } else { &v4 },
                    a.description
                ),
                Style::default().fg(color),
            ))
        })
        .collect();
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Windows Network Adapters (press 'a' to refresh)"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_preflight_audit(f: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let pf_text = if app.preflight_running {
        "Querying ip-api.com, ipinfo.io, and icanhazip.com strictly through configured route...".into()
    } else if let Some(rep) = &app.preflight {
        format_preflight(rep)
    } else {
        "Pre-flight gate has not run yet. Press 'p' to test egress strictly through your VPN/Proxy."
            .into()
    };
    let pf_block = Paragraph::new(pf_text)
        .block(Block::default().borders(Borders::ALL).title("Pre-flight Security Gate"))
        .wrap(Wrap { trim: false });
    f.render_widget(pf_block, split[0]);

    let audit_lines: Vec<Line> = app
        .audit
        .findings
        .iter()
        .map(|item| {
            let (tag, col) = match item.level {
                FindingLevel::Pass => ("PASS", Color::Green),
                FindingLevel::Warn => ("WARN", Color::Yellow),
                FindingLevel::Info => ("INFO", Color::Cyan),
            };
            Line::from(vec![
                Span::styled(format!("[{tag:4}] "), Style::default().fg(col)),
                Span::styled(
                    format!("{:16}", item.check),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(&item.summary),
            ])
        })
        .collect();
    let audit_block = Paragraph::new(audit_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Read-Only Windows OS Leak Audit"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(audit_block, split[1]);
}

fn draw_plan(f: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let p = Paragraph::new(app.plan_preview.as_str())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Dynamic WFP Policy Plan (Dry-Run)"),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_logs(f: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let lines: Vec<Line> = app.logs.iter().rev().map(|l| Line::from(l.as_str())).collect();
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("Event Log (newest first)"))
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}
