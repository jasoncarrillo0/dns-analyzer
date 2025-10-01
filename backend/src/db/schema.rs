use sqlx::{sqlite::SqlitePool, Result};

pub async fn init_db() -> Result<SqlitePool> {
    let pool = SqlitePool::connect("sqlite://dns_queries.db?mode=rwc").await?;
    
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS dns_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            query_type TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            client_ip TEXT,
            response_code TEXT,
            is_blocked BOOLEAN DEFAULT 0,
            category TEXT
        )
        "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
        CREATE INDEX IF NOT EXISTS idx_domain ON dns_queries(domain);
        CREATE INDEX IF NOT EXISTS idx_timestamp ON dns_queries(timestamp);
        "#,
    )
    .execute(&pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS blocklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT UNIQUE NOT NULL,
            reason TEXT,
            added_at INTEGER NOT NULL
        )
        "#,
    )
    .execute(&pool)
    .await?;

    Ok(pool)
}