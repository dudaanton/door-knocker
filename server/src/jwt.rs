use chrono::Utc;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::warn;
use uuid::Uuid;

/// JWT token payload
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Client IP address
    pub ip: String,
    /// Key name from config
    pub key_name: String,
    /// Creation time (Unix timestamp)
    pub iat: i64,
    /// Expiration time (Unix timestamp)
    pub exp: i64,
    /// Unique token identifier (to prevent reuse)
    pub jti: String,
}

impl Claims {
    #[allow(dead_code)]
    pub fn new(ip: String, key_name: String, ttl_seconds: i64) -> Self {
        let now = Utc::now().timestamp();
        Self {
            ip,
            key_name,
            iat: now,
            exp: now + ttl_seconds,
            jti: Uuid::new_v4().to_string(),
        }
    }

    pub fn validate_timestamps(&self, clock_skew_seconds: i64) -> Result<(), String> {
        let now = Utc::now().timestamp();

        if self.iat > now + clock_skew_seconds {
            return Err(format!(
                "Token issued in the future: iat={}, now={}",
                self.iat, now
            ));
        }

        if self.exp < now - clock_skew_seconds {
            return Err(format!("Token expired: exp={}, now={}", self.exp, now));
        }

        Ok(())
    }
}

pub fn validate_jwt(
    token: &str,
    tokens: &HashMap<String, String>,
    clock_skew_seconds: i64,
) -> Result<Claims, String> {
    let mut validation_insecure = Validation::new(Algorithm::HS256);
    validation_insecure.insecure_disable_signature_validation();
    validation_insecure.validate_exp = false;
    validation_insecure.validate_nbf = false;

    let unverified = decode::<Claims>(token, &DecodingKey::from_secret(&[]), &validation_insecure)
        .map_err(|e| format!("Failed to decode JWT: {}", e))?;

    let claims = unverified.claims;

    let secret = tokens
        .get(&claims.key_name)
        .ok_or_else(|| format!("Unknown key_name: {}", claims.key_name))?;

    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = false;
    validation.validate_nbf = false;

    let verified = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|e| {
        warn!("JWT signature verification failed: {}", e);
        "Invalid JWT signature".to_string()
    })?;

    let claims = verified.claims;

    claims.validate_timestamps(clock_skew_seconds)?;

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    #[test]
    fn test_validate_timestamps() {
        let now = Utc::now().timestamp();

        let valid_claims = Claims {
            ip: "127.0.0.1".to_string(),
            key_name: "test".to_string(),
            iat: now - 10,
            exp: now + 50,
            jti: Uuid::new_v4().to_string(),
        };
        assert!(valid_claims.validate_timestamps(30).is_ok());

        let expired_claims = Claims {
            ip: "127.0.0.1".to_string(),
            key_name: "test".to_string(),
            iat: now - 100,
            exp: now - 50,
            jti: Uuid::new_v4().to_string(),
        };
        assert!(expired_claims.validate_timestamps(30).is_err());

        let future_claims = Claims {
            ip: "127.0.0.1".to_string(),
            key_name: "test".to_string(),
            iat: now + 100,
            exp: now + 200,
            jti: Uuid::new_v4().to_string(),
        };
        assert!(future_claims.validate_timestamps(30).is_err());
    }

    #[test]
    fn test_validate_jwt() {
        let mut tokens = HashMap::new();
        tokens.insert("alice".to_string(), "secret123".to_string());

        let claims = Claims::new("127.0.0.1".to_string(), "alice".to_string(), 60);

        let token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret("secret123".as_bytes()),
        )
        .unwrap();

        let result = validate_jwt(&token, &tokens, 30);
        assert!(result.is_ok());
        let validated_claims = result.unwrap();
        assert_eq!(validated_claims.ip, "127.0.0.1");
        assert_eq!(validated_claims.key_name, "alice");

        tokens.insert("alice".to_string(), "wrong_secret".to_string());
        let result = validate_jwt(&token, &tokens, 30);
        assert!(result.is_err());

        tokens.remove(&"alice".to_string());
        let result = validate_jwt(&token, &tokens, 30);
        assert!(result.is_err());
    }
}
