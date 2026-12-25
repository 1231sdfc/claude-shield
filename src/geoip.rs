use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct GeoBlockList {
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
    pub loaded_files: Vec<String>,
    pub missing_countries: Vec<String>,
    pub per_country_counts: BTreeMap<String, usize>,
}

impl GeoBlockList {
    pub fn total_prefixes(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.iter().any(|n| n.contains(&v4)),
            IpAddr::V6(v6) => self.v6.iter().any(|n| n.contains(&v6)),
        }
    }

    /// Load CIDR zone files from `dir` for each ISO-2 country code.
    /// Recognized filenames per country code `<cc>` (lowercase):
    ///   - `<cc>.zone`, `<cc>-aggregated.zone`, `<cc>_v4.zone`
    ///   - `<cc>_v6.zone`, `<cc>-ipv6.zone`, `<cc>-v6-aggregated.zone`
    pub fn load_from_dir(dir: &Path, countries: &[String]) -> Result<Self> {
        let mut out = Self::default();
        if !dir.exists() {
            out.missing_countries = countries.to_vec();
            return Ok(out);
        }

        for code in countries {
            let cc = code.to_ascii_lowercase();
            let candidates = [
                format!("{cc}.zone"),
                format!("{cc}-aggregated.zone"),
                format!("{cc}_v4.zone"),
                format!("{cc}_v6.zone"),
                format!("{cc}-ipv6.zone"),
                format!("{cc}-v6-aggregated.zone"),
            ];
            let mut country_count = 0usize;
            for name in &candidates {
                let path = dir.join(name);
                if !path.is_file() {
                    continue;
                }
                let content = std::fs::read_to_string(&path)
                    .with_context(|| format!("failed to read GeoIP zone file {}", path.display()))?;
                let (v4, v6) = parse_zone_text(&content)
                    .with_context(|| format!("invalid CIDR entry in {}", path.display()))?;
                country_count += v4.len() + v6.len();
                out.v4.extend(v4);
                out.v6.extend(v6);
                out.loaded_files.push(path.display().to_string());
            }
            if country_count == 0 {
                out.missing_countries.push(code.to_ascii_uppercase());
            } else {
                out.per_country_counts
                    .insert(code.to_ascii_uppercase(), country_count);
            }
        }

        // Aggregate overlapping / adjacent CIDRs to minimize WFP rule count.
        out.v4 = Ipv4Net::aggregate(&out.v4);
        out.v6 = Ipv6Net::aggregate(&out.v6);
        Ok(out)
    }
}

pub fn parse_zone_text(text: &str) -> Result<(Vec<Ipv4Net>, Vec<Ipv6Net>)> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        let net: IpNet = line
            .parse()
            .with_context(|| format!("line {}: cannot parse CIDR '{line}'", idx + 1))?;
        match net.trunc() {
            IpNet::V4(n) => v4.push(n),
            IpNet::V6(n) => v6.push(n),
        }
    }
    Ok((v4, v6))
}

/// Optional explicit fetch of aggregated country CIDR zones from ipdeny.com.
/// Note: only invoked when the user explicitly runs `--update-geoip`.
pub async fn update_geoip_zones(dir: &Path, countries: &[String]) -> Result<Vec<String>> {
    if countries.is_empty() {
        bail!("no blocked countries configured");
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create geoip directory {}", dir.display()))?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("claude-shield/0.1")
        .build()
        .context("failed to build HTTP client for GeoIP update")?;

    let mut summary = Vec::new();
    for code in countries {
        let cc = code.trim().to_ascii_lowercase();
        if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
            bail!("invalid ISO-2 country code '{code}'");
        }

        let v4_url = format!("https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone");
        let v4_text = fetch_zone(&client, &v4_url).await?;
        let (v4_nets, _) = parse_zone_text(&v4_text)
            .with_context(|| format!("invalid IPv4 zone payload from {v4_url}"))?;
        let v4_path = dir.join(format!("{cc}-aggregated.zone"));
        std::fs::write(&v4_path, &v4_text)
            .with_context(|| format!("failed to write {}", v4_path.display()))?;
        summary.push(format!("{}: {} IPv4 prefixes -> {}", cc.to_uppercase(), v4_nets.len(), v4_path.display()));

        let v6_url =
            format!("https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone");
        match fetch_zone(&client, &v6_url).await {
            Ok(v6_text) => {
                let (_, v6_nets) = parse_zone_text(&v6_text)
                    .with_context(|| format!("invalid IPv6 zone payload from {v6_url}"))?;
                let v6_path = dir.join(format!("{cc}-v6-aggregated.zone"));
                std::fs::write(&v6_path, &v6_text)
                    .with_context(|| format!("failed to write {}", v6_path.display()))?;
                summary.push(format!(
                    "{}: {} IPv6 prefixes -> {}",
                    cc.to_uppercase(),
                    v6_nets.len(),
                    v6_path.display()
                ));
            }
            Err(e) => {
                summary.push(format!(
                    "{}: IPv6 zone unavailable ({e:#}); skipped",
                    cc.to_uppercase()
                ));
            }
        }
    }
    Ok(summary)
}

async fn fetch_zone(client: &reqwest::Client, url: &str) -> Result<String> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    if !resp.status().is_success() {
        bail!("GET {url} returned HTTP {}", resp.status());
    }
    let body = resp.text().await.context("failed to read zone body")?;
    if body.trim().is_empty() {
        bail!("empty zone payload from {url}");
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_and_aggregates_cidrs() {
        let sample = "
            # test zone
            198.51.100.0/25
            198.51.100.128/25 ; adjacent
            2001:db8::/32
        ";
        let (v4, v6) = parse_zone_text(sample).unwrap();
        let agg4 = Ipv4Net::aggregate(&v4);
        assert_eq!(agg4.len(), 1);
        assert_eq!(agg4[0].to_string(), "198.51.100.0/24");
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].to_string(), "2001:db8::/32");
    }

    #[test]
    fn rejects_invalid_cidr() {
        assert!(parse_zone_text("not-a-cidr\n").is_err());
    }

    #[test]
    fn missing_dir_marks_all_countries_missing() {
        let missing = Path::new("Z:\\definitely_missing_geoip_dir_987654");
        let list = GeoBlockList::load_from_dir(missing, &["RU".into(), "BY".into()]).unwrap();
        assert_eq!(list.missing_countries, vec!["RU", "BY"]);
        assert_eq!(list.total_prefixes(), 0);
    }
}
