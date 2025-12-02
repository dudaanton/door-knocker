use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    pub ufw: UfwConfig,
    pub tokens: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub bind: String,
    #[serde(default)]
    pub cors_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UfwConfig {
    pub rule_ttl_seconds: u64,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read config file {:?}: {}", path, e))?;

        let config: Config =
            toml::from_str(&content).map_err(|e| format!("Failed to parse config: {}", e))?;

        if config.tokens.is_empty() {
            return Err("No tokens configured".into());
        }

        if config.ufw.rule_ttl_seconds == 0 {
            return Err("rule_ttl_seconds must be greater than 0".into());
        }

        for key_name in config.tokens.keys() {
            if key_name.is_empty() {
                return Err("Token key name cannot be empty".into());
            }
            if key_name.len() > 64 {
                return Err(
                    format!("Token key name '{}' too long (max 64 chars)", key_name).into(),
                );
            }
            if !key_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(format!(
                    "Token key name '{}' contains invalid characters. Only alphanumeric, dash and underscore allowed",
                    key_name
                ).into());
            }
        }

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_name_validation_valid() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let config_content = r#"
[server]
bind = "0.0.0.0:8080"

[ufw]
rule_ttl_seconds = 3600

[tokens]
alice = "secret1"
bob-smith = "secret2"
user_123 = "secret3"
"#;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(config_content.as_bytes()).unwrap();

        let result = Config::load(file.path());
        assert!(result.is_ok(), "Valid key names should be accepted");
    }

    #[test]
    fn test_key_name_validation_invalid_chars() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let config_content = r#"
[server]
bind = "0.0.0.0:8080"

[ufw]
rule_ttl_seconds = 3600

[tokens]
"user;drop" = "secret1"
"#;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(config_content.as_bytes()).unwrap();

        let result = Config::load(file.path());
        assert!(
            result.is_err(),
            "Key names with special chars should be rejected"
        );
    }

    #[test]
    fn test_key_name_validation_too_long() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let long_name = "a".repeat(65);
        let config_content = format!(
            r#"
[server]
bind = "0.0.0.0:8080"

[ufw]
rule_ttl_seconds = 3600

[tokens]
{} = "secret1"
"#,
            long_name
        );

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(config_content.as_bytes()).unwrap();

        let result = Config::load(file.path());
        assert!(
            result.is_err(),
            "Key names over 64 chars should be rejected"
        );
    }
}
