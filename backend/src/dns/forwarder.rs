use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use trust_dns_client::client::{AsyncClient, ClientHandle};
use trust_dns_client::udp::UdpClientStream;
use trust_dns_client::rr::{DNSClass, Name, RecordType};
use sqlx::SqlitePool;
use crate::models::query::DnsQuery;
use crate::db;
use anyhow::Result;

pub struct DnsForwarder {
    pool: Arc<SqlitePool>,
    upstream: String,
}

impl DnsForwarder {
    pub fn new(pool: Arc<SqlitePool>, upstream: String) -> Self {
        Self { pool, upstream }
    }

    pub async fn start(&self, bind_addr: &str) -> Result<()> {
        let socket = UdpSocket::bind(bind_addr).await?;
        tracing::info!("DNS forwarder listening on {}", bind_addr);

        let mut buf = vec![0u8; 512];
        
        loop {
            let (len, peer) = socket.recv_from(&mut buf).await?;
            let request = buf[..len].to_vec();
            
            let pool = self.pool.clone();
            let upstream = self.upstream.clone();
            
            tokio::spawn(async move {
                if let Err(e) = handle_query(request, peer, pool, upstream).await {
                    tracing::error!("Error handling query: {}", e);
                }
            });
        }
    }
}

async fn handle_query(
    request: Vec<u8>,
    peer: SocketAddr,
    pool: Arc<SqlitePool>,
    upstream: String,
) -> Result<()> {
    // Parse the DNS query to extract domain
    let domain = extract_domain_from_query(&request);
    
    // Check if blocked
    let is_blocked = if let Some(ref d) = domain {
        db::is_blocked(&pool, d).await.unwrap_or(false)
    } else {
        false
    };

    // Log query
    if let Some(domain_name) = &domain {
        let query = DnsQuery {
            id: None,
            domain: domain_name.clone(),
            query_type: "A".to_string(), // Simplified - should parse actual type
            timestamp: chrono::Utc::now().timestamp(),
            client_ip: Some(peer.ip().to_string()),
            response_code: None,
            is_blocked,
            category: categorize_domain(domain_name),
        };
        
        if let Err(e) = db::insert_query(&pool, &query).await {
            tracing::error!("Failed to log query: {}", e);
        }
    }

    // If blocked, return NXDOMAIN
    if is_blocked {
        let blocked_response = create_blocked_response(&request);
        let response_socket = UdpSocket::bind("0.0.0.0:0").await?;
        response_socket.send_to(&blocked_response, peer).await?;
        return Ok(());
    }

    // Forward to upstream DNS
    let upstream_addr: SocketAddr = format!("{}:53", upstream).parse()?;
    let upstream_socket = UdpSocket::bind("0.0.0.0:0").await?;
    upstream_socket.send_to(&request, upstream_addr).await?;

    let mut response_buf = vec![0u8; 512];
    let (response_len, _) = upstream_socket.recv_from(&mut response_buf).await?;
    
    // Send response back to client
    let response_socket = UdpSocket::bind("0.0.0.0:0").await?;
    response_socket.send_to(&response_buf[..response_len], peer).await?;
    
    Ok(())
}

fn extract_domain_from_query(query: &[u8]) -> Option<String> {
    if query.len() < 12 {
        return None;
    }

    let mut pos = 12; // Skip header
    let mut domain_parts = Vec::new();

    while pos < query.len() {
        let len = query[pos] as usize;
        if len == 0 {
            break;
        }
        
        pos += 1;
        if pos + len > query.len() {
            return None;
        }
        
        let part = String::from_utf8_lossy(&query[pos..pos + len]);
        domain_parts.push(part.to_string());
        pos += len;
    }

    if domain_parts.is_empty() {
        None
    } else {
        Some(domain_parts.join("."))
    }
}

fn categorize_domain(domain: &str) -> Option<String> {
    // Simple categorization - expand with real threat intelligence
    let ad_keywords = ["ads", "doubleclick", "adservice", "analytics"];
    let tracker_keywords = ["tracker", "telemetry", "pixel"];
    
    let lower = domain.to_lowercase();
    
    for keyword in ad_keywords {
        if lower.contains(keyword) {
            return Some("ads".to_string());
        }
    }
    
    for keyword in tracker_keywords {
        if lower.contains(keyword) {
            return Some("tracker".to_string());
        }
    }
    
    None
}

fn create_blocked_response(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    
    if response.len() < 12 {
        return response;
    }
    
    // Set response flag and NXDOMAIN code
    response[2] = 0x81; // QR=1, Opcode=0, AA=0, TC=0, RD=1
    response[3] = 0x83; // RA=1, Z=0, RCODE=3 (NXDOMAIN)
    
    response
}