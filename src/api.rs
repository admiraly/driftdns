use crate::{config::Config, log};
use serde_json::{Value, json};
use std::{collections::HashMap, net::IpAddr, time::Duration};
use ureq::{
    Agent,
    config::IpFamily,
    http::{Request, Uri},
};

pub fn client(seconds: u64, family: IpFamily) -> Agent {
    Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .ip_family(family)
        .timeout_global(Some(Duration::from_secs(seconds)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .build()
        .into()
}

/// Describes a transport error without its full text, which may hold a secret URL.
pub fn reason(error: &ureq::Error) -> String {
    use ureq::Error::*;
    match error {
        HostNotFound => "DNS lookup failed".into(),
        ConnectionFailed => "connection failed".into(),
        Timeout(t) => format!("timeout ({t})"),
        Rustls(e) => format!("TLS error: {e}"),
        Io(e) => format!("network error: {}", e.kind()),
        _ => "request failed".into(),
    }
}

pub struct Cloudflare {
    agent: Agent,
    zones: HashMap<String, String>,
    #[cfg(test)]
    pub base: String,
}

fn id(item: &Value) -> Option<&str> {
    item["id"].as_str().filter(|s| {
        !s.is_empty()
            && !matches!(*s, "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    })
}

impl Cloudflare {
    pub fn new() -> Self {
        Self {
            agent: client(20, IpFamily::Any),
            zones: HashMap::new(),
            #[cfg(test)]
            base: String::new(),
        }
    }

    fn call(&self, cfg: &Config, method: &str, path: &str, body: Value) -> Result<Value, String> {
        if crate::STOP.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("stopped".into());
        }
        #[cfg(not(test))]
        let base = "https://api.cloudflare.com/client/v4";
        #[cfg(test)]
        let base = &self.base;
        let req = Request::builder()
            .method(method)
            .uri(format!("{base}{path}"))
            .header("Authorization", format!("Bearer {}", cfg.token))
            .header("Content-Type", "application/json")
            .body(if body.is_null() {
                String::new()
            } else {
                body.to_string()
            })
            .map_err(|_| "Cloudflare: invalid request")?;
        let mut response = self
            .agent
            .run(req)
            .map_err(|e| format!("Cloudflare: {}", reason(&e)))?;
        let status = response.status().as_u16();
        let reply: Value = response
            .body_mut()
            .with_config()
            .limit(1 << 20)
            .read_to_vec()
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| format!("Cloudflare returned HTTP {status} without valid JSON"))?;
        if status != 200 || reply["success"] != true {
            let mut msg = format!("Cloudflare returned HTTP {status}");
            if let Some(errors) = reply["errors"].as_array() {
                for e in errors {
                    if let (Some(text), Some(code)) = (e["message"].as_str(), e["code"].as_i64()) {
                        msg.push_str(&format!(": {text} ({code})"));
                        if msg.len() > 1024 {
                            break;
                        }
                    }
                }
            }
            msg = msg.replace(&cfg.token, "[redacted]");
            if let Some(url) = &cfg.notify {
                msg = msg.replace(&url.to_string(), "[redacted]")
            }
            return Err(msg.chars().take(1024).collect());
        }
        Ok(reply["result"].clone())
    }

    fn zone(&mut self, cfg: &Config, name: &str) -> Result<String, String> {
        if let Some(zone) = self.zones.get(name) {
            return Ok(zone.clone());
        }
        let mut candidate = name.strip_prefix("*.").unwrap_or(name);
        while let Some((_, parent)) = candidate.split_once('.') {
            let zones = self.call(cfg, "GET", &format!("/zones?name={candidate}"), Value::Null)?;
            for zone in zones
                .as_array()
                .ok_or("Cloudflare returned an unexpected result")?
            {
                if zone["name"] == candidate
                    && let Some(zone) = id(zone)
                {
                    self.zones.insert(name.into(), zone.into());
                    return Ok(zone.into());
                }
            }
            candidate = parent;
        }
        Err(format!(
            "no Cloudflare zone for {name}; check the domain and the token's zone access"
        ))
    }

    pub fn ensure(&mut self, cfg: &Config, name: &str, ip: IpAddr) -> Result<bool, String> {
        let kind = if ip.is_ipv6() { "AAAA" } else { "A" };
        let zone = self.zone(cfg, name)?;
        let path = format!("/zones/{zone}/dns_records");
        let result = self.call(
            cfg,
            "GET",
            &format!("{path}?name={name}&type={kind}"),
            Value::Null,
        )?;
        let records = result
            .as_array()
            .ok_or("Cloudflare returned an unexpected result")?;
        for r in records {
            if r["type"] != kind
                || !r["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
                || id(r).is_none()
            {
                return Err("Cloudflare returned an unrelated record, nothing changed".into());
            }
        }
        match records.as_slice() {
            [] => {
                if !cfg.dry {
                    let record = json!({
                        "type": kind, "name": name, "content": ip,
                        "ttl": cfg.ttl, "proxied": cfg.proxied,
                        "comment": "managed by driftdns"
                    });
                    self.call(cfg, "POST", &path, record)?;
                }
            }
            [r] => {
                if r["content"].as_str().and_then(|s| s.parse().ok()) == Some(ip) {
                    return Ok(false);
                }
                if !cfg.dry {
                    self.call(
                        cfg,
                        "PATCH",
                        &format!("{path}/{}", id(r).unwrap()),
                        json!({"content":ip}),
                    )?;
                }
            }
            _ => {
                return Err(format!(
                    "{} {kind} records exist; delete all but one in Cloudflare",
                    records.len()
                ));
            }
        }
        Ok(true)
    }
}

pub fn notify(url: &Uri, text: &str) {
    let (kind, body) = if matches!(url.host(), Some("discord.com" | "discordapp.com")) {
        (
            "application/json",
            json!({"content":text,"allowed_mentions":{"parse":[]}}).to_string(),
        )
    } else {
        ("text/plain; charset=utf-8", text.to_owned())
    };
    match client(10, IpFamily::Any)
        .post(url.clone())
        .header("Content-Type", kind)
        .send(body)
    {
        Ok(r) if r.status().as_u16() >= 300 => {
            log(format!("notification failed http={}", r.status().as_u16()))
        }
        Err(e) => log(format!("notification failed: {}", reason(&e))),
        _ => {}
    }
}
