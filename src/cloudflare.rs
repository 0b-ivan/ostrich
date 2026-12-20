//! Minimaler Cloudflare-DNS-Client: TXT-Records für ACME DNS-01 anlegen und löschen.
use crate::upstream::{HttpsClient, request};
use serde_json::{Value, json};

const API: &str = "https://api.cloudflare.com/client/v4";

pub struct Cloudflare<'a> {
    client: &'a HttpsClient,
    token: String,
}

/// `a.b.example.com` -> [`a.b.example.com`, `b.example.com`, `example.com`] (Zonen-Kandidaten, mindestens 2 Labels).
pub fn zone_candidates(domain: &str) -> Vec<String> {
    let parts: Vec<&str> = domain.trim_matches('.').split('.').collect();
    (0..parts.len().saturating_sub(1))
        .map(|i| parts[i..].join("."))
        .collect()
}

impl<'a> Cloudflare<'a> {
    pub fn new(client: &'a HttpsClient, token: String) -> Self {
        Self { client, token }
    }

    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let auth = format!("Bearer {}", self.token);
        let (status, text) = request(
            self.client,
            method,
            &format!("{API}{path}"),
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            body.map(|b| b.to_string()),
        )
        .await?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|_| format!("Cloudflare: keine JSON-Antwort (HTTP {status})"))?;
        if v.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "Cloudflare (HTTP {status}): {}",
                v.get("errors")
                    .map(std::string::ToString::to_string)
                    .unwrap_or_default()
            ));
        }
        Ok(v)
    }

    pub async fn zone_id(&self, domain: &str) -> Result<String, String> {
        for cand in zone_candidates(domain) {
            let v = self
                .call("GET", &format!("/zones?name={cand}"), None)
                .await?;
            if let Some(id) = v["result"][0]["id"].as_str() {
                return Ok(id.to_string());
            }
        }
        Err(format!(
            "Keine Cloudflare-Zone für {domain} gefunden (Token braucht Zone:Read und DNS:Edit)"
        ))
    }

    pub async fn add_txt(&self, zone: &str, name: &str, value: &str) -> Result<String, String> {
        let v = self
            .call(
                "POST",
                &format!("/zones/{zone}/dns_records"),
                Some(json!({"type":"TXT","name":name,"content":value,"ttl":60})),
            )
            .await?;
        v["result"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "Cloudflare: keine Record-ID".into())
    }

    pub async fn delete(&self, zone: &str, id: &str) -> Result<(), String> {
        self.call("DELETE", &format!("/zones/{zone}/dns_records/{id}"), None)
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn candidates() {
        assert_eq!(
            zone_candidates("dns.example.com"),
            ["dns.example.com", "example.com"]
        );
        assert_eq!(zone_candidates("example.com."), ["example.com"]);
        assert!(zone_candidates("localhost").is_empty());
    }
}
