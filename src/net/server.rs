use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last: f64,
}

pub struct TokenBucketLimiter {
    rate_per_s: f64,
    burst: f64,
    max_keys: usize,
    key_ttl_s: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
    last_sweep: Mutex<f64>,
}

impl TokenBucketLimiter {
    pub fn new(rate_per_s: f64, burst: f64, max_keys: usize, key_ttl_s: f64) -> Self {
        Self {
            rate_per_s,
            burst,
            max_keys,
            key_ttl_s,
            buckets: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(0.0),
        }
    }

    fn sweep(
        buckets: &mut HashMap<String, Bucket>,
        last_sweep: &mut f64,
        now: f64,
        key_ttl_s: f64,
        max_keys: usize,
        force: bool,
    ) {
        let cutoff = now - key_ttl_s;
        buckets.retain(|_, b| b.last >= cutoff);

        if force && buckets.len() > max_keys {
            let mut entries: Vec<_> = buckets.iter().map(|(k, b)| (k.clone(), b.last)).collect();
            entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

            let overage = entries.len() - max_keys;
            for (k, _) in entries.iter().take(overage) {
                buckets.remove(k);
            }
        }
        *last_sweep = now;
    }

    pub fn allow(&self, key: &str, cost: f64) -> (bool, u64) {
        let now = now_ms() as f64 / 1000.0;

        let mut buckets = self.buckets.lock().unwrap();
        let mut last_sweep = self.last_sweep.lock().unwrap();

        if (now - *last_sweep) > 5.0 {
            Self::sweep(
                &mut buckets,
                &mut last_sweep,
                now,
                self.key_ttl_s,
                self.max_keys,
                false,
            );
        }

        if !buckets.contains_key(key) {
            if buckets.len() >= self.max_keys {
                Self::sweep(
                    &mut buckets,
                    &mut last_sweep,
                    now,
                    self.key_ttl_s,
                    self.max_keys,
                    true,
                );
            }
            if buckets.len() >= self.max_keys {
                return (false, 1000); // System overloaded
            }
            buckets.insert(
                key.to_string(),
                Bucket {
                    tokens: self.burst,
                    last: now,
                },
            );
        }

        let b = buckets.get_mut(key).unwrap();
        let dt = (now - b.last).max(0.0);
        b.tokens = (b.tokens + dt * self.rate_per_s).min(self.burst);
        b.last = now;

        if b.tokens >= cost {
            b.tokens -= cost;
            (true, 0)
        } else {
            let need = cost - b.tokens;
            if self.rate_per_s <= 1e-9 {
                (false, 1000)
            } else {
                let retry_s = need / self.rate_per_s;
                (false, (retry_s * 1000.0).max(1.0) as u64)
            }
        }
    }
}

// ---------------------------------------------------------
// SERVER ROUTES
// ---------------------------------------------------------

#[derive(Clone)]
pub struct ServerState {
    pub node_id: String,
    pub challenge_limiter: Arc<TokenBucketLimiter>,
    pub verify_limiter: Arc<TokenBucketLimiter>,
    pub idre_node: Arc<crate::node::IdreNode>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    proto: &'static str,
    server_time_ms: u64,
}

async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: "hive_v12_node_server",
        proto: "HIVE-P2P/1.2-rs",
        server_time_ms: now_ms(),
    })
}

#[derive(Serialize)]
struct HelloResponse {
    #[serde(rename = "type")]
    msg_type: &'static str,
    node_id: String,
    version: &'static str,
    server_time_ms: u64,
}

async fn hello_handler(State(state): State<ServerState>) -> Json<HelloResponse> {
    Json(HelloResponse {
        msg_type: "HELLO",
        node_id: state.node_id.clone(),
        version: "HIVE-P2P/1.2-rs",
        server_time_ms: now_ms(),
    })
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
}

fn rate_limit_error(retry_ms: u64) -> (StatusCode, HeaderMap, Json<ErrorResponse>) {
    let mut headers = HeaderMap::new();
    let seconds_str = (retry_ms / 1000).max(1).to_string();
    if let Ok(val) = seconds_str.parse() {
        headers.insert("Retry-After", val);
    }

    let resp = ErrorResponse {
        error: "rate_limited",
        retry_after_ms: Some(retry_ms),
    };

    (StatusCode::TOO_MANY_REQUESTS, headers, Json(resp))
}

#[derive(Deserialize)]
struct ChallengeReq {
    peer_id: String,
}

#[derive(Serialize)]
struct ChallengeResp {
    status: &'static str,
    challenge: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    server_time_ms: u64,
}

async fn challenge_handler(
    State(state): State<ServerState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(payload): Json<ChallengeReq>,
) -> impl IntoResponse {
    let _ip = addr.ip().to_string();
    let (ok, retry_ms) = state.challenge_limiter.allow(&_ip, 1.0);
    if !ok {
        return rate_limit_error(retry_ms).into_response();
    }

    let rec = state.idre_node.issue_challenge(&payload.peer_id);

    let resp = ChallengeResp {
        status: "ok",
        challenge: rec.challenge,
        issued_at_ms: rec.issued_at_ms,
        expires_at_ms: rec.expires_at_ms,
        server_time_ms: now_ms(),
    };

    (StatusCode::OK, Json(resp)).into_response()
}

#[derive(Deserialize)]
struct VerifyProcessReq {
    peer_id: String,
    session_id: String,
    ephemeral_salt: u32,
    msg: Vec<u8>,
}

#[derive(Serialize)]
struct VerifyProcessResp {
    status: &'static str,
    verified: bool,
}

async fn verify_req_process_handler(
    State(state): State<ServerState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(payload): Json<VerifyProcessReq>,
) -> impl IntoResponse {
    let _ip = addr.ip().to_string();
    let (ok, retry_ms) = state.verify_limiter.allow(&_ip, 1.0);
    if !ok {
        return rate_limit_error(retry_ms).into_response();
    }

    let verified = match state.idre_node.process_verify_req(
        &payload.msg,
        &payload.peer_id,
        &payload.session_id,
        payload.ephemeral_salt,
    ) {
        Ok(v) => v,
        Err(_) => false,
    };

    let resp = VerifyProcessResp {
        status: "ok",
        verified,
    };

    (StatusCode::OK, Json(resp)).into_response()
}

pub fn create_router(state: ServerState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/hive/v12/hello", post(hello_handler))
        .route("/hive/v12/challenge", post(challenge_handler))
        .route(
            "/hive/v12/verify_req/process",
            post(verify_req_process_handler),
        )
        .with_state(state)
}
