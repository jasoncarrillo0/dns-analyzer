use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::Json,
    routing::{get, post},
    Router,
};
use sqlx::SqlitePool;
use std::sync::Arc;

use crate::db;
use crate::models::query::BlockDomainRequest;

pub fn create_router(pool: Arc<SqlitePool>) -> Router {
    Router::new()
        .route("/api/queries", get(get_queries))
        .route("/api/stats", get(get_stats))
        .route("/api/domains/{domain}", get(get_domain))
        .route("/api/blocklist", get(get_blocklist).post(add_to_blocklist))
        .with_state(pool)
}

async fn get_queries(
    State(pool): State<Arc<SqlitePool>>,
) -> Result<Json<Vec<crate::models::query::DnsQuery>>, StatusCode> {
    db::get_recent_queries(&pool, 100)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_stats(
    State(pool): State<Arc<SqlitePool>>,
) -> Result<Json<crate::models::query::QueryStats>, StatusCode> {
    db::get_stats(&pool)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_domain(
    State(pool): State<Arc<SqlitePool>>,
    Path(domain): Path<String>,
) -> Result<Json<crate::models::query::DomainInfo>, StatusCode> {
    db::get_domain_info(&pool, &domain)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn get_blocklist(
    State(pool): State<Arc<SqlitePool>>,
) -> Result<Json<Vec<String>>, StatusCode> {
    db::get_blocklist(&pool)
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn add_to_blocklist(
    State(pool): State<Arc<SqlitePool>>,
    Json(payload): Json<BlockDomainRequest>,
) -> Result<StatusCode, StatusCode> {
    db::add_to_blocklist(&pool, &payload.domain, payload.reason)
        .await
        .map(|_| StatusCode::CREATED)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}