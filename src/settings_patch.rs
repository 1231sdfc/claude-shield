use crate::config::ShieldConfig;
use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PatchReport {
    pub settings_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub updated_keys: Vec<String>,
}

/// Safely merges official Claude Code configuration and privacy env keys into `settings.json`,
/// preserving all unrelated user keys and creating a timestamped backup if the file existed.
pub fn patch_settings(cfg: &ShieldConfig) -> Result<PatchReport> {
    let path = cfg.settings_path()?;
    patch_settings_at(&path, cfg)
}

pub fn patch_settings_at(path: &Path, cfg: &ShieldConfig) -> Result<PatchReport> {
    let profile = cfg.resolved_profile();
    let mut backup_path = None;

    let mut root: Value = if path.exists() {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let bak = path.with_extension(format!("json.{ts}.bak"));
        std::fs::copy(path, &bak)
            .with_context(|| format!("failed to create backup {}", bak.display()))?;
        backup_path = Some(bak);
        let parsed: Value = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse JSON in {}", path.display()))?;
        if !parsed.is_object() {
            Value::Object(Map::new())
        } else {
            parsed
        }
    } else {
        Value::Object(Map::new())
    };

    let obj = root.as_object_mut().expect("root ensured to be object");
    let mut updated_keys = Vec::new();

    obj.insert("timeZone".to_string(), Value::String(profile.timezone));
    updated_keys.push("timeZone".to_string());

    obj.insert("timeFormat".to_string(), Value::String(profile.time_format));
    updated_keys.push("timeFormat".to_string());

    obj.insert(
        "skipWebFetchPreflight".to_string(),
        Value::Bool(cfg.claude.skip_web_fetch_preflight),
    );
    updated_keys.push("skipWebFetchPreflight".to_string());

    // Mirror official privacy/telemetry flags under `settings.json`'s `env` block.
    let env_entry = obj
        .entry("env".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !env_entry.is_object() {
        *env_entry = Value::Object(Map::new());
    }
    let env_obj = env_entry.as_object_mut().expect("env ensured to be object");

    let toggles = [
        (
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            cfg.claude.disable_nonessential_traffic,
        ),
        ("DISABLE_TELEMETRY", cfg.claude.disable_telemetry),
        ("DO_NOT_TRACK", cfg.claude.do_not_track),
        ("DISABLE_ERROR_REPORTING", cfg.claude.disable_error_reporting),
        ("DISABLE_FEEDBACK_COMMAND", cfg.claude.disable_feedback_command),
        (
            "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
            cfg.claude.disable_feedback_survey,
        ),
        ("DISABLE_AUTOUPDATER", cfg.claude.disable_autoupdater),
        ("DISABLE_BUG_COMMAND", cfg.claude.disable_bug_command),
    ];
    for (k, enabled) in toggles {
        if enabled {
            env_obj.insert(k.to_string(), Value::String("1".to_string()));
            updated_keys.push(format!("env.{k}"));
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let rendered =
        serde_json::to_string_pretty(&root).context("failed to serialize settings.json")?;
    std::fs::write(path, format!("{rendered}\n"))
        .with_context(|| format!("failed to write {}", path.display()))?;

    Ok(PatchReport {
        settings_path: path.to_path_buf(),
        backup_path,
        updated_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_keys_preserving_existing_settings_and_writes_backup() {
        let dir = std::env::temp_dir().join(format!("claude_shield_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(
            &file,
            r#"{"model":"opus","permissions":{"allow":["Read"]},"env":{"CUSTOM_FLAG":"yes"}}"#,
        )
        .unwrap();

        let cfg = ShieldConfig::default();
        let report = patch_settings_at(&file, &cfg).unwrap();
        assert!(report.backup_path.as_ref().unwrap().exists());

        let updated: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(updated["model"], "opus");
        assert_eq!(updated["permissions"]["allow"][0], "Read");
        assert_eq!(updated["env"]["CUSTOM_FLAG"], "yes");
        assert_eq!(updated["timeZone"], "Europe/Berlin");
        assert_eq!(updated["timeFormat"], "24-hour");
        assert_eq!(updated["skipWebFetchPreflight"], true);
        assert_eq!(updated["env"]["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
