use crate::config::{NetworkMode, ParsedProxy, ShieldConfig};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ProviderResult {
    pub provider: &'static str,
    pub ip: Option<IpAddr>,
    pub country_code: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub is_datacenter: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PreflightReport {
    pub route_desc: String,
    pub target_country: String,
    pub observed_ip: Option<IpAddr>,
    pub observed_country: Option<String>,
    pub asn_summary: Option<String>,
    pub datacenter_detected: bool,
    pub passed: bool,
    pub warnings: Vec<String>,
    pub failures: Vec<String>,
    pub results: Vec<ProviderResult>,
}

const DATACENTER_KEYWORDS: &[&str] = &[
    "hetzner",
    "digitalocean",
    "ovh",
    "linode",
    "akamai",
    "vultr",
    "choopa",
    "contabo",
    "amazon",
    "aws",
    "google cloud",
    "microsoft",
    "azure",
    "oracle",
    "scaleway",
    "leaseweb",
    "m247",
    "datacamp",
    "fly.io",
    "cloudflare",
    "hosting",
    "vps",
    "cloud",
    "datacenter",
    "data center",
    "server",
    "colocation",
];

fn matches_datacenter_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    DATACENTER_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn build_routed_client(
    cfg: &ShieldConfig,
    local_bind_ip: Option<IpAddr>,
    proxy: Option<&ParsedProxy>,
) -> Result<(reqwest::Client, String)> {
    let timeout = Duration::from_secs(cfg.security.preflight_timeout_secs);
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy() // Never leak via ambient HTTP(S)_PROXY or Windows system proxy settings.
        .user_agent("claude-shield/0.1");

    let route_desc = match cfg.network.mode {
        NetworkMode::Tun => {
            let ip = local_bind_ip
                .context("TUN mode pre-flight requires a bound adapter IPv4/IPv6 address")?;
            builder = builder.local_address(ip);
            format!("TUN local_address={ip}")
        }
        NetworkMode::Proxy => {
            let p = proxy.context("Proxy mode pre-flight requires a parsed proxy URL")?;
            let req_proxy = reqwest::Proxy::all(&p.effective_url)
                .with_context(|| format!("invalid proxy URL '{}'", p.effective_url))?;
            builder = builder.proxy(req_proxy);
            format!("Proxy {}", p.effective_url)
        }
    };

    let client = builder
        .build()
        .context("failed to construct routed pre-flight HTTP client")?;
    Ok((client, route_desc))
}

#[derive(Deserialize)]
struct IpApiResp {
    status: Option<String>,
    query: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    as_field: Option<String>,
    hosting: Option<bool>,
    message: Option<String>,
}

#[derive(Deserialize)]
struct IpInfoResp {
    ip: Option<String>,
    country: Option<String>,
    org: Option<String>,
}

pub async fn run_preflight(
    cfg: &ShieldConfig,
    local_bind_ip: Option<IpAddr>,
    proxy: Option<&ParsedProxy>,
) -> Result<PreflightReport> {
    let (client, route_desc) = build_routed_client(cfg, local_bind_ip, proxy)?;

    let (r1, r2, r3) = tokio::join!(
        query_ip_api(&client),
        query_ipinfo(&client),
        query_icanhazip(&client),
    );
    let results = vec![r1, r2, r3];
    Ok(evaluate_preflight(cfg, route_desc, results))
}

async fn query_ip_api(client: &reqwest::Client) -> ProviderResult {
    // Note: ip-api free tier is HTTP-only; we intentionally do not send sensitive data here.
    let url = "http://ip-api.com/json/?fields=status,message,countryCode,isp,org,as,hosting,query";
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return ProviderResult {
                provider: "ip-api.com",
                ip: None,
                country_code: None,
                asn: None,
                org: None,
                is_datacenter: None,
                error: Some(e.to_string()),
            };
        }
    };
    match resp.json::<IpApiResp>().await {
        Ok(body) => {
            if body.status.as_deref() != Some("success") {
                return ProviderResult {
                    provider: "ip-api.com",
                    ip: None,
                    country_code: None,
                    asn: None,
                    org: None,
                    is_datacenter: None,
                    error: Some(body.message.unwrap_or_else(|| "non-success status".into())),
                };
            }
            let ip = body.query.as_deref().and_then(|s| s.parse().ok());
            let org_text = [body.isp.as_deref(), body.org.as_deref(), body.as_field.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" / ");
            let kw_dc = matches_datacenter_keyword(&org_text);
            let is_dc = Some(body.hosting.unwrap_or(false) || kw_dc);
            ProviderResult {
                provider: "ip-api.com",
                ip,
                country_code: body.country_code.map(|c| c.to_ascii_uppercase()),
                asn: body.as_field,
                org: body.org.or(body.isp),
                is_datacenter: is_dc,
                error: None,
            }
        }
        Err(e) => ProviderResult {
            provider: "ip-api.com",
            ip: None,
            country_code: None,
            asn: None,
            org: None,
            is_datacenter: None,
            error: Some(e.to_string()),
        },
    }
}

async fn query_ipinfo(client: &reqwest::Client) -> ProviderResult {
    let url = "https://ipinfo.io/json";
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return ProviderResult {
                provider: "ipinfo.io",
                ip: None,
                country_code: None,
                asn: None,
                org: None,
                is_datacenter: None,
                error: Some(e.to_string()),
            };
        }
    };
    match resp.json::<IpInfoResp>().await {
        Ok(body) => {
            let ip = body.ip.as_deref().and_then(|s| s.parse().ok());
            let org = body.org.clone();
            let is_dc = org.as_deref().map(matches_datacenter_keyword);
            let asn = org
                .as_deref()
                .and_then(|o| o.split_whitespace().next())
                .filter(|t| t.starts_with("AS"))
                .map(ToString::to_string);
            ProviderResult {
                provider: "ipinfo.io",
                ip,
                country_code: body.country.map(|c| c.to_ascii_uppercase()),
                asn,
                org,
                is_datacenter: is_dc,
                error: None,
            }
        }
        Err(e) => ProviderResult {
            provider: "ipinfo.io",
            ip: None,
            country_code: None,
            asn: None,
            org: None,
            is_datacenter: None,
            error: Some(e.to_string()),
        },
    }
}

async fn query_icanhazip(client: &reqwest::Client) -> ProviderResult {
    let url = "https://icanhazip.com";
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return ProviderResult {
                provider: "icanhazip.com",
                ip: None,
                country_code: None,
                asn: None,
                org: None,
                is_datacenter: None,
                error: Some(e.to_string()),
            };
        }
    };
    match resp.text().await {
        Ok(text) => {
            let ip = text.trim().parse::<IpAddr>().ok();
            let error = if ip.is_none() {
                Some(format!("unparseable IP response: '{}'", text.trim()))
            } else {
                None
            };
            ProviderResult {
                provider: "icanhazip.com",
                ip,
                country_code: None,
                asn: None,
                org: None,
                is_datacenter: None,
                error,
            }
        }
        Err(e) => ProviderResult {
            provider: "icanhazip.com",
            ip: None,
            country_code: None,
            asn: None,
            org: None,
            is_datacenter: None,
            error: Some(e.to_string()),
        },
    }
}

pub fn evaluate_preflight(
    cfg: &ShieldConfig,
    route_desc: String,
    results: Vec<ProviderResult>,
) -> PreflightReport {
    let target_country = cfg.resolved_profile().country_code;
    let blocked = cfg.normalized_blocked_countries();
    let mut warnings = Vec::new();
    let mut failures = Vec::new();

    let ok_ips: Vec<IpAddr> = results.iter().filter_map(|r| r.ip).collect();
    let ok_countries: Vec<String> = results
        .iter()
        .filter_map(|r| r.country_code.clone())
        .collect();

    let observed_ip = ok_ips.first().copied();
    let observed_country = ok_countries.first().cloned();

    let asn_summary = results
        .iter()
        .find_map(|r| match (&r.asn, &r.org) {
            (Some(a), Some(o)) if !o.contains(a) => Some(format!("{a} {o}")),
            (_, Some(o)) => Some(o.clone()),
            (Some(a), None) => Some(a.clone()),
            _ => None,
        });

    if ok_ips.len() < cfg.security.min_preflight_consensus {
        failures.push(format!(
            "only {} provider(s) returned a valid egress IP (required minimum consensus: {})",
            ok_ips.len(),
            cfg.security.min_preflight_consensus
        ));
    }

    // Detect egress IP inconsistency across providers (possible split tunneling or leak).
    if let Some(first_ip) = observed_ip
        && ok_ips.iter().any(|ip| *ip != first_ip)
    {
        warnings.push(
            "providers reported differing egress IPs (possible round-robin proxy pool or split-tunnel leak)".into(),
        );
    }

    for r in &results {
        if let Some(cc) = &r.country_code
            && blocked.contains(cc)
        {
            failures.push(format!(
                "provider {} reported blocked egress country '{cc}'",
                r.provider
            ));
        }
        if let Some(err) = &r.error {
            warnings.push(format!("provider {} error: {err}", r.provider));
        }
    }

    if ok_countries.is_empty() {
        failures.push("no provider returned country metadata to verify egress policy".into());
    } else if cfg.security.require_country_match {
        for r in &results {
            if let Some(cc) = &r.country_code
                && cc != &target_country
            {
                failures.push(format!(
                    "egress country mismatch from {}: got '{cc}', expected '{target_country}'",
                    r.provider
                ));
            }
        }
    }

    let datacenter_detected = results.iter().any(|r| r.is_datacenter == Some(true));
    if datacenter_detected {
        let msg = format!(
            "egress IP appears to belong to a commercial datacenter/hosting ASN ({})",
            asn_summary.as_deref().unwrap_or("unknown")
        );
        if cfg.security.allow_datacenter_ip {
            warnings.push(format!("WARNING: {msg}"));
        } else {
            failures.push(format!("BLOCKED: {msg} (allow_datacenter_ip = false)"));
        }
    }

    let passed = failures.is_empty();
    PreflightReport {
        route_desc,
        target_country,
        observed_ip,
        observed_country,
        asn_summary,
        datacenter_detected,
        passed,
        warnings,
        failures,
        results,
    }
}

pub fn format_preflight(report: &PreflightReport) -> String {
    let mut lines = Vec::new();
    let status = if report.passed { "PASS" } else { "FAIL" };
    lines.push(format!(
        "Pre-flight Gate: [{status}] route={} target={} observed_ip={} observed_country={}",
        report.route_desc,
        report.target_country,
        report
            .observed_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".into()),
        report.observed_country.as_deref().unwrap_or("-"),
    ));
    if let Some(asn) = &report.asn_summary {
        lines.push(format!("  ASN/Org: {asn}"));
    }
    for r in &report.results {
        let ip = r.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
        let cc = r.country_code.as_deref().unwrap_or("-");
        let dc = match r.is_datacenter {
            Some(true) => "DATACENTER",
            Some(false) => "ISP/OTHER",
            None => "?",
        };
        let err = r
            .error
            .as_deref()
            .map(|e| format!(" err={e}"))
            .unwrap_or_default();
        lines.push(format!("  - {:14} ip={ip} cc={cc} type={dc}{err}", r.provider));
    }
    for w in &report.warnings {
        lines.push(format!("  [WARN] {w}"));
    }
    for f in &report.failures {
        lines.push(format!("  [FAIL] {f}"));
    }
    lines.join("\n")
}

pub fn ensure_preflight_passed(report: &PreflightReport) -> Result<()> {
    if !report.passed {
        bail!(
            "pre-flight security gate aborted launch:\n{}",
            report.failures.join("\n")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cfg() -> ShieldConfig {
        ShieldConfig::default() // DE / Europe/Berlin, blocked RU, BY
    }

    #[test]
    fn rejects_blocked_country() {
        let cfg = mk_cfg();
        let results = vec![
            ProviderResult {
                provider: "ip-api.com",
                ip: Some("198.51.100.1".parse().unwrap()),
                country_code: Some("RU".into()),
                asn: None,
                org: None,
                is_datacenter: Some(false),
                error: None,
            },
            ProviderResult {
                provider: "ipinfo.io",
                ip: Some("198.51.100.1".parse().unwrap()),
                country_code: Some("RU".into()),
                asn: None,
                org: None,
                is_datacenter: Some(false),
                error: None,
            },
        ];
        let report = evaluate_preflight(&cfg, "test".into(), results);
        assert!(!report.passed);
        assert!(report.failures.iter().any(|f| f.contains("blocked egress")));
    }

    #[test]
    fn warns_on_datacenter_but_passes_when_allowed() {
        let cfg = mk_cfg();
        let results = vec![
            ProviderResult {
                provider: "ip-api.com",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: Some("DE".into()),
                asn: Some("AS24940".into()),
                org: Some("Hetzner Online GmbH".into()),
                is_datacenter: Some(true),
                error: None,
            },
            ProviderResult {
                provider: "icanhazip.com",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: None,
                asn: None,
                org: None,
                is_datacenter: None,
                error: None,
            },
        ];
        let report = evaluate_preflight(&cfg, "test".into(), results);
        assert!(report.passed);
        assert!(report.datacenter_detected);
        assert!(report.warnings.iter().any(|w| w.contains("Hetzner")));
    }

    #[test]
    fn fails_on_datacenter_when_disallowed() {
        let mut cfg = mk_cfg();
        cfg.security.allow_datacenter_ip = false;
        let results = vec![
            ProviderResult {
                provider: "ip-api.com",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: Some("DE".into()),
                asn: Some("AS14061".into()),
                org: Some("DigitalOcean".into()),
                is_datacenter: Some(true),
                error: None,
            },
            ProviderResult {
                provider: "ipinfo.io",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: Some("DE".into()),
                asn: Some("AS14061".into()),
                org: Some("DigitalOcean, LLC".into()),
                is_datacenter: Some(true),
                error: None,
            },
        ];
        let report = evaluate_preflight(&cfg, "test".into(), results);
        assert!(!report.passed);
    }

    #[test]
    fn fails_on_country_mismatch() {
        let cfg = mk_cfg();
        let results = vec![
            ProviderResult {
                provider: "ip-api.com",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: Some("NL".into()),
                asn: None,
                org: None,
                is_datacenter: Some(false),
                error: None,
            },
            ProviderResult {
                provider: "ipinfo.io",
                ip: Some("203.0.113.10".parse().unwrap()),
                country_code: Some("NL".into()),
                asn: None,
                org: None,
                is_datacenter: Some(false),
                error: None,
            },
        ];
        let report = evaluate_preflight(&cfg, "test".into(), results);
        assert!(!report.passed);
    }
}
