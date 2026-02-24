use axum::serve;
use idre_rs::net::server::{create_router, ServerState, TokenBucketLimiter};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    println!("Starting IDRE V2 Standalone Node (Rust)...");

    let node_id = "RUST_NODE_1".to_string();
    let seed = 12345;
    let idre_node = Arc::new(idre_rs::node::IdreNode::new(node_id.clone(), seed));

    let state = ServerState {
        node_id: node_id.clone(),
        challenge_limiter: Arc::new(TokenBucketLimiter::new(10.0, 50.0, 10_000, 300.0)),
        verify_limiter: Arc::new(TokenBucketLimiter::new(5.0, 20.0, 10_000, 300.0)),
        idre_node,
    };

    let app = create_router(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 9500));
    println!("Node {} listening on http://{}", node_id, addr);

    let listener = TcpListener::bind(addr).await.unwrap();

    // Axum 0.8 uses axum::serve
    serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}
