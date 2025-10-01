pub mod schema;

use sqlx::SqlitePool;
use crate::models::query::{DnsQuery, QueryStats, DomainInfo};
use anyhow::Result;

pub async fn insert_query(pool: &SqlitePool, query: &DnsQuery) -> Result<()> {
    sqlx::query(
        "INSERT INTO dns_queries (domain, query_type, timestamp, client_ip, response_code, is_blocked, category) 
         VALUES (?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(&query.domain)
    .bind(&query.query_type)
    .bind(query.timestamp)
    .bind(&query.client_ip)
    .bind(&query.response_code)
    .bind(query.is_blocked)
    .bind(&query.category)
    .execute(pool)
    .await?;
    
    Ok(())
}

pub async fn get_recent_queries(pool: &SqlitePool, limit: i64) -> Result<Vec<DnsQuery>> {
    let queries = sqlx::query_as::<_, DnsQuery>(
        "SELECT id, domain, query_type, timestamp, client_ip, response_code, is_blocked, category 
         FROM dns_queries 
         ORDER BY timestamp DESC 
         LIMIT ?"
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    
    Ok(queries)
}

pub async fn get_stats(pool: &SqlitePool) -> Result<QueryStats> {
    let total: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dns_queries WHERE timestamp > ?"
    )
    .bind(chrono::Utc::now().timestamp() - 3600)
    .fetch_one(pool)
    .await?;

    let blocked: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dns_queries WHERE is_blocked = 1 AND timestamp > ?"
    )
    .bind(chrono::Utc::now().timestamp() - 3600)
    .fetch_one(pool)
    .await?;

    let top_domains = sqlx::query_as::<_, (String, i64)>(
        "SELECT domain, COUNT(*) as count 
         FROM dns_queries 
         WHERE timestamp > ? 
         GROUP BY domain 
         ORDER BY count DESC 
         LIMIT 10"
    )
    .bind(chrono::Utc::now().timestamp() - 3600)
    .fetch_all(pool)
    .await?;

    Ok(QueryStats {
        total_queries: total.0,
        blocked_queries: blocked.0,
        top_domains: top_domains.into_iter().map(|(d, c)| (d, c as u64)).collect(),
    })
}

pub async fn get_domain_info(pool: &SqlitePool, domain: &str) -> Result<DomainInfo> {
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM dns_queries WHERE domain = ?"
    )
    .bind(domain)
    .fetch_one(pool)
    .await?;

    let first_seen: (i64,) = sqlx::query_as(
        "SELECT MIN(timestamp) FROM dns_queries WHERE domain = ?"
    )
    .bind(domain)
    .fetch_one(pool)
    .await?;

    let last_seen: (i64,) = sqlx::query_as(
        "SELECT MAX(timestamp) FROM dns_queries WHERE domain = ?"
    )
    .bind(domain)
    .fetch_one(pool)
    .await?;
    Ok(DomainInfo {
        domain: domain.to_string(),
        query_count: count.0 as u64,
        first_seen: first_seen.0,
        last_seen: last_seen.0,
    })
}

pub async fn is_blocked(pool: &SqlitePool, domain: &str) -> Result<bool> {
    let result: Option<(i64,)> = sqlx::query_as(
        "SELECT id FROM blocklist WHERE domain = ?"
    )
    .bind(domain)
    .fetch_optional(pool)
    .await?;
    
    Ok(result.is_some())
}

pub async fn add_to_blocklist(pool: &SqlitePool, domain: &str, reason: Option<String>) -> Result<()> {
    sqlx::query(
        "INSERT OR IGNORE INTO blocklist (domain, reason, added_at) VALUES (?, ?, ?)"
    )
    .bind(domain)
    .bind(reason)
    .bind(chrono::Utc::now().timestamp())
    .execute(pool)
    .await?;
    
    Ok(())
}

pub async fn get_blocklist(pool: &SqlitePool) -> Result<Vec<String>> {
    let domains = sqlx::query_as::<_, (String,)>(
        "SELECT domain FROM blocklist ORDER BY added_at DESC"
    )
    .fetch_all(pool)
    .await?;
    
    Ok(domains.into_iter().map(|(d,)| d).collect())
}