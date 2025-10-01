mod api;
mod db;
mod dns;
mod models;

use std::sync::Arc;
use tower_http::cors::{CorsLayer, Any};
use tracing_subscriber;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    // Initialize database
    let pool = Arc::new(db::schema::init_db().await?);
    tracing::info!("Database initialized");

    // Start DNS forwarder in background
    let dns_pool = pool.clone();
    tokio::spawn(async move {
        let forwarder = dns::forwarder::DnsForwarder::new(
            dns_pool,
            "8.8.8.8".to_string(), // Google DNS as upstream
        );
        
        if let Err(e) = forwarder.start("127.0.0.1:5377").await {
            tracing::error!("DNS forwarder error: {}", e);
        }
    });
    tracing::info!("DNS forwarder started on 127.0.0.1:5377");

    // Create API router
    let app = api::routes::create_router(pool)
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        );

    // Start API server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3009")
        .await?;
    tracing::info!("API server listening on http://127.0.0.1:3009");

    axum::serve(listener, app).await?;

    Ok(())
}