use axum::{
    extract::State,
    http::{HeaderValue, Method, StatusCode},
    response::Json,
    routing::post,
    Router,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tower_governor::{
    governor::GovernorConfigBuilder, key_extractor::SmartIpKeyExtractor, GovernorLayer,
};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{error, info, warn};

use crate::{config::Config, jti_store::JtiStore, jwt, scheduler::RuleScheduler, ufw};

#[derive(Clone)]
struct AppState {
    config: Arc<Config>,
    scheduler: RuleScheduler,
    jti_store: JtiStore,
}

#[derive(Debug, Serialize, Deserialize)]
struct KnockRequest {
    token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct KnockResponse {
    status: String,
    ip: String,
    expires_at: String,
    ttl_seconds: u64,
}

pub async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    if !ufw::check_ufw_available().await {
        error!("UFW is not available or not installed");
        return Err("UFW is not available".into());
    }
    info!("UFW is available");

    if let Err(e) = ufw::cleanup_old_rules().await {
        warn!("Failed to cleanup old UFW rules: {}", e);
    }

    let scheduler = RuleScheduler::new();
    scheduler.clone().start_cleanup_task();

    let jti_store = JtiStore::new();
    jti_store.clone().start_cleanup_task();

    let state = AppState {
        config: Arc::new(config.clone()),
        scheduler,
        jti_store,
    };

    let governor_config = GovernorConfigBuilder::default()
        .per_second(10)
        .burst_size(10)
        .key_extractor(SmartIpKeyExtractor)
        .finish()
        .expect("Failed to create rate limiter config");

    let cors = if config.server.cors_origins.is_empty() {
        info!("CORS: permissive mode (all origins allowed)");
        CorsLayer::permissive()
    } else {
        info!("CORS: restricted to {} origins", config.server.cors_origins.len());
        let origins: Vec<HeaderValue> = config
            .server
            .cors_origins
            .iter()
            .filter_map(|o| {
                o.parse().map_err(|e| {
                    warn!("Invalid CORS origin '{}': {}", o, e);
                    e
                }).ok()
            })
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::POST])
            .allow_headers([axum::http::header::CONTENT_TYPE])
    };

    let app = Router::new()
        .route("/knock", post(knock_handler))
        .layer(cors)
        .layer(GovernorLayer {
            config: Arc::new(governor_config),
        })
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = config
        .server
        .bind
        .parse()
        .map_err(|e| format!("Invalid bind address: {}", e))?;

    info!("Starting server on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

async fn knock_handler(
    State(state): State<AppState>,
    Json(request): Json<KnockRequest>,
) -> Result<Json<KnockResponse>, StatusCode> {
    let claims = jwt::validate_jwt(&request.token, &state.config.tokens, 30).map_err(|e| {
        warn!("JWT validation failed: {}", e);
        StatusCode::UNAUTHORIZED
    })?;

    let client_ip: IpAddr = claims.ip.parse().map_err(|_| {
        warn!("Invalid IP address in JWT: {}", claims.ip);
        StatusCode::BAD_REQUEST
    })?;
    let client_ip_str = client_ip.to_string();

    info!(
        "Knock request from {} (user: {})",
        client_ip_str, claims.key_name
    );

    if state.jti_store.is_used(&claims.jti).await {
        warn!("JWT replay attack detected: jti={}", claims.jti);
        return Err(StatusCode::UNAUTHORIZED);
    }

    let expires_at =
        chrono::DateTime::from_timestamp(claims.exp, 0).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    if !state
        .jti_store
        .mark_used(claims.jti.clone(), expires_at)
        .await
    {
        warn!("JWT already used (race condition): jti={}", claims.jti);
        return Err(StatusCode::UNAUTHORIZED);
    }

    if let Some(existing_rule) = state.scheduler.get_rule(&client_ip_str).await {
        info!(
            "Rule for {} already exists, returning existing",
            client_ip_str
        );
        return Ok(Json(KnockResponse {
            status: "ok".to_string(),
            ip: client_ip_str,
            expires_at: existing_rule.expires_at.to_rfc3339(),
            ttl_seconds: state.config.ufw.rule_ttl_seconds,
        }));
    }

    match ufw::add_rule(&client_ip_str, &claims.key_name, chrono::Utc::now()).await {
        Ok(_) => {
            let rule = state
                .scheduler
                .add_rule(
                    client_ip_str.clone(),
                    claims.key_name,
                    state.config.ufw.rule_ttl_seconds,
                )
                .await;

            Ok(Json(KnockResponse {
                status: "ok".to_string(),
                ip: client_ip_str,
                expires_at: rule.expires_at.to_rfc3339(),
                ttl_seconds: state.config.ufw.rule_ttl_seconds,
            }))
        }
        Err(e) => {
            error!("Failed to add UFW rule: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}
