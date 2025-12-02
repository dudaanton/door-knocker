use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{sleep, Duration};
use tracing::info;

#[derive(Clone)]
pub struct JtiStore {
    /// jti -> expiration time
    store: Arc<RwLock<HashMap<String, DateTime<Utc>>>>,
}

impl JtiStore {
    pub fn new() -> Self {
        Self {
            store: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn is_used(&self, jti: &str) -> bool {
        let store = self.store.read().await;
        store.contains_key(jti)
    }

    /// Mark JTI as used
    /// Returns true if JTI was added, false if it already existed
    pub async fn mark_used(&self, jti: String, expires_at: DateTime<Utc>) -> bool {
        let mut store = self.store.write().await;
        if store.contains_key(&jti) {
            false
        } else {
            store.insert(jti, expires_at);
            true
        }
    }

    /// Start background task to clean up expired JTIs
    pub fn start_cleanup_task(self) {
        tokio::spawn(async move {
            info!("Starting JTI cleanup task");
            loop {
                sleep(Duration::from_secs(60)).await;

                let now = Utc::now();
                let mut store = self.store.write().await;

                let before_count = store.len();
                store.retain(|_, exp| *exp > now);
                let after_count = store.len();

                let removed = before_count - after_count;
                if removed > 0 {
                    info!("Cleaned up {} expired JTI entries", removed);
                }
            }
        });
    }
}

impl Default for JtiStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_jti_store() {
        let store = JtiStore::new();
        let jti = "test-jti-123".to_string();
        let expires_at = Utc::now() + chrono::Duration::seconds(60);

        assert!(!store.is_used(&jti).await);

        assert!(store.mark_used(jti.clone(), expires_at).await);

        assert!(store.is_used(&jti).await);

        assert!(!store.mark_used(jti.clone(), expires_at).await);
    }
}
