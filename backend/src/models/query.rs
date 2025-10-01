use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Serialize, Deserialize, FromRow)]
pub struct DnsQuery {
    #[serde(skip_deserializing)]
    pub id: Option<i64>,
    pub domain: String,
    pub query_type: String,
    pub timestamp: i64,
    pub client_ip: Option<String>,
    pub response_code: Option<String>,
    pub is_blocked: bool,
    pub category: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct QueryStats {
    pub total_queries: i64,
    pub blocked_queries: i64,
    pub top_domains: Vec<(String, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DomainInfo {
    pub domain: String,
    pub query_count: u64,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Deserialize)]
pub struct BlockDomainRequest {
    pub domain: String,
    pub reason: Option<String>,
}