use chrono::{DateTime, Utc};
use std::net::IpAddr;
use std::process::Command;
use tracing::{error, info, warn};

#[derive(Debug)]
#[allow(dead_code)]
pub struct UfwResult {
    pub success: bool,
    pub message: String,
}

fn validate_ip(ip: &str) -> Result<IpAddr, String> {
    ip.parse::<IpAddr>()
        .map_err(|_| format!("Invalid IP address: {}", ip))
}

fn validate_username(username: &str) -> Result<(), String> {
    if username.is_empty() {
        return Err("Username cannot be empty".to_string());
    }
    if username.len() > 64 {
        return Err("Username too long (max 64 chars)".to_string());
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Username contains invalid characters: {}. Only alphanumeric, dash and underscore allowed",
            username
        ));
    }
    Ok(())
}

pub async fn add_rule(
    ip: &str,
    username: &str,
    timestamp: DateTime<Utc>,
) -> Result<UfwResult, String> {
    let validated_ip = validate_ip(ip)?;
    validate_username(username)?;

    let comment = format!("door-knocker:{}:{}", username, timestamp.timestamp());
    let ip_str = validated_ip.to_string();

    info!("Adding UFW rule for IP {} (user: {})", ip_str, username);

    let output = tokio::task::spawn_blocking(move || {
        Command::new("ufw")
            .args(["insert", "1", "allow", "from", &ip_str, "comment", &comment])
            .output()
    })
    .await
    .map_err(|e| format!("Failed to spawn UFW command: {}", e))?
    .map_err(|e| format!("Failed to execute UFW command: {}", e))?;

    let ip_for_log = validated_ip.to_string();
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        info!(
            "UFW rule added successfully for {}: {}",
            ip_for_log,
            stdout.trim()
        );
        Ok(UfwResult {
            success: true,
            message: stdout.trim().to_string(),
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        error!("Failed to add UFW rule for {}: {}", ip_for_log, stderr);
        Err(format!("UFW command failed: {}", stderr))
    }
}

pub async fn remove_rule(ip: &str) -> Result<UfwResult, String> {
    let validated_ip = validate_ip(ip)?;
    let ip_str = validated_ip.to_string();

    info!("Removing UFW rule for IP {}", ip_str);
    let output = tokio::task::spawn_blocking(move || {
        Command::new("ufw")
            .args(["delete", "allow", "from", &ip_str])
            .output()
    })
    .await
    .map_err(|e| format!("Failed to spawn UFW command: {}", e))?
    .map_err(|e| format!("Failed to execute UFW command: {}", e))?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        info!(
            "UFW rule removed successfully for {}: {}",
            ip,
            stdout.trim()
        );
        Ok(UfwResult {
            success: true,
            message: stdout.trim().to_string(),
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("Could not delete") {
            warn!("UFW rule for {} already removed or doesn't exist", ip);
            Ok(UfwResult {
                success: true,
                message: "Rule already removed".to_string(),
            })
        } else {
            error!("Failed to remove UFW rule for {}: {}", ip, stderr);
            Err(format!("UFW command failed: {}", stderr))
        }
    }
}

pub async fn check_ufw_available() -> bool {
    let result = tokio::task::spawn_blocking(|| Command::new("ufw").arg("status").output()).await;

    match result {
        Ok(Ok(output)) => output.status.success(),
        _ => false,
    }
}

/// Removes all old UFW rules with comments starting with "door-knocker:"
pub async fn cleanup_old_rules() -> Result<usize, String> {
    info!("Cleaning up old door-knocker UFW rules");

    let output =
        tokio::task::spawn_blocking(|| Command::new("ufw").args(["status", "numbered"]).output())
            .await
            .map_err(|e| format!("Failed to spawn UFW command: {}", e))?
            .map_err(|e| format!("Failed to execute UFW command: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("UFW status command failed: {}", stderr));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse rule numbers with door-knocker comment
    // Format: [ 1] Anywhere                   ALLOW IN    123.123.123.123             # door-knocker:...
    let mut rule_numbers: Vec<u32> = Vec::new();

    for line in stdout.lines() {
        if line.contains("# door-knocker:") {
            // Extract number from "[ 1]" or "[10]"
            if let Some(start) = line.find('[') {
                if let Some(end) = line.find(']') {
                    if let Ok(num) = line[start + 1..end].trim().parse::<u32>() {
                        rule_numbers.push(num);
                    }
                }
            }
        }
    }

    if rule_numbers.is_empty() {
        info!("No old door-knocker rules found");
        return Ok(0);
    }

    // Delete from the end so that numbers don't shift
    rule_numbers.sort_by(|a, b| b.cmp(a));

    let mut removed_count = 0;
    for rule_num in &rule_numbers {
        let num_str = rule_num.to_string();
        let result = tokio::task::spawn_blocking(move || {
            Command::new("ufw")
                .args(["--force", "delete", &num_str])
                .output()
        })
        .await
        .map_err(|e| format!("Failed to spawn UFW delete command: {}", e))?
        .map_err(|e| format!("Failed to execute UFW delete command: {}", e))?;

        if result.status.success() {
            removed_count += 1;
        } else {
            let stderr = String::from_utf8_lossy(&result.stderr);
            warn!("Failed to delete rule {}: {}", rule_num, stderr);
        }
    }

    info!("Cleaned up {} old door-knocker rules", removed_count);
    Ok(removed_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_ip_valid_ipv4() {
        assert!(validate_ip("192.168.1.1").is_ok());
        assert!(validate_ip("10.0.0.1").is_ok());
        assert!(validate_ip("255.255.255.255").is_ok());
        assert!(validate_ip("0.0.0.0").is_ok());
    }

    #[test]
    fn test_validate_ip_valid_ipv6() {
        assert!(validate_ip("::1").is_ok());
        assert!(validate_ip("2001:db8::1").is_ok());
        assert!(validate_ip("fe80::1").is_ok());
    }

    #[test]
    fn test_validate_ip_invalid() {
        assert!(validate_ip("").is_err());
        assert!(validate_ip("not-an-ip").is_err());
        assert!(validate_ip("192.168.1.256").is_err());
        assert!(validate_ip("192.168.1").is_err());
        assert!(validate_ip("192.168.1.1; rm -rf /").is_err());
        assert!(validate_ip("$(whoami)").is_err());
        assert!(validate_ip("127.0.0.1\nallow from any").is_err());
    }

    #[test]
    fn test_validate_username_valid() {
        assert!(validate_username("alice").is_ok());
        assert!(validate_username("bob-smith").is_ok());
        assert!(validate_username("user_123").is_ok());
        assert!(validate_username("Alice123").is_ok());
        assert!(validate_username("a").is_ok());
    }

    #[test]
    fn test_validate_username_invalid() {
        assert!(validate_username("").is_err());
        assert!(validate_username("user name").is_err());
        assert!(validate_username("user;drop").is_err());
        assert!(validate_username("user\nname").is_err());
        assert!(validate_username("user$(cmd)").is_err());
        assert!(validate_username("user`cmd`").is_err());
        assert!(validate_username(&"a".repeat(65)).is_err());
    }

    #[test]
    fn test_validate_username_max_length() {
        let max_len_name = "a".repeat(64);
        assert!(validate_username(&max_len_name).is_ok());
    }
}
