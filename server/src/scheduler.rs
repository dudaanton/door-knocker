use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tracing::{error, info};

use crate::ufw;

#[derive(Debug, Clone)]
pub struct ActiveRule {
    pub ip: String,
    pub username: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct RuleScheduler {
    rules: Arc<RwLock<HashMap<String, ActiveRule>>>,
}

impl RuleScheduler {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn add_rule(&self, ip: String, username: String, ttl_seconds: u64) -> ActiveRule {
        let now = Utc::now();
        let expires_at = now + chrono::Duration::seconds(ttl_seconds as i64);

        let rule = ActiveRule {
            ip: ip.clone(),
            username,
            expires_at,
            created_at: now,
        };

        let mut rules = self.rules.write().await;
        rules.insert(ip, rule.clone());

        info!(
            "Rule scheduled for removal at {}",
            rule.expires_at.to_rfc3339()
        );

        rule
    }

    #[allow(dead_code)]
    pub async fn has_rule(&self, ip: &str) -> bool {
        let rules = self.rules.read().await;
        rules.contains_key(ip)
    }

    pub async fn get_rule(&self, ip: &str) -> Option<ActiveRule> {
        let rules = self.rules.read().await;
        rules.get(ip).cloned()
    }

    pub fn start_cleanup_task(self) {
        tokio::spawn(async move {
            info!("Starting cleanup task for expired rules");
            loop {
                sleep(Duration::from_secs(60)).await;

                let now = Utc::now();
                let expired: Vec<String>;

                {
                    let rules = self.rules.read().await;
                    expired = rules
                        .iter()
                        .filter(|(_, rule)| rule.expires_at <= now)
                        .map(|(ip, _)| ip.clone())
                        .collect();
                }

                for ip in expired {
                    info!("Rule for {} has expired, removing...", ip);

                    match ufw::remove_rule(&ip).await {
                        Ok(_) => {
                            let mut rules = self.rules.write().await;
                            rules.remove(&ip);
                            info!("Successfully removed expired rule for {}", ip);
                        }
                        Err(e) => {
                            error!("Failed to remove expired rule for {}: {}", ip, e);
                        }
                    }
                }
            }
        });
    }
}

impl Default for RuleScheduler {
    fn default() -> Self {
        Self::new()
    }
}
