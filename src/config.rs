use std::{
    collections::HashSet,
    fs,
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};
use ureq::http::Uri;

pub struct Target {
    pub name: String,
    pub suffix: Option<u64>,
}

// Deliberately no Debug implementation: both credentials may contain secrets.
pub struct Config {
    pub token: String,
    pub notify: Option<Uri>,
    pub targets: Vec<Target>,
    pub ipv6: String,
    pub ipv4: String,
    pub interface: String,
    pub interval: Duration,
    pub ttl: u32,
    pub proxied: bool,
    pub dry: bool,
    pub listen: Option<SocketAddr>,
}

pub fn targets(input: &str) -> Result<Vec<Target>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in input.split([',', ' ', '\n']).filter(|s| !s.is_empty()) {
        let (name, suffix) = item
            .split_once('=')
            .map_or((item, None), |(n, s)| (n, Some(s)));
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let domain = name.strip_prefix("*.").unwrap_or(&name);
        if name.len() > 253
            || !domain.contains('.')
            || !domain.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
        {
            return Err(format!(
                "DOMAINS: {name:?} is not a full domain name (write umlauts as punycode)"
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(format!("DOMAINS: {name} is listed twice"));
        }
        let suffix = match suffix {
            None => None,
            Some(s) => Some(
                s.parse::<Ipv6Addr>()
                    .ok()
                    .filter(|a| !a.is_unspecified() && a.to_ipv4_mapped().is_none())
                    .and_then(|a| u64::try_from(a.to_bits()).ok())
                    .ok_or_else(|| {
                        format!("DOMAINS: suffix of {name} must look like ::1234:56ff:fe78:9abc")
                    })?,
            ),
        };
        out.push(Target { name, suffix });
    }
    if out.is_empty() {
        return Err("set DOMAINS, for example nas.example.com".into());
    }
    Ok(out)
}

fn duration(s: &str) -> Option<Duration> {
    let (number, unit) = s.split_at_checked(s.len().checked_sub(1)?)?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };
    let seconds = number.parse::<u64>().ok()?.checked_mul(scale)?;
    (60..=86400)
        .contains(&seconds)
        .then(|| Duration::from_secs(seconds))
}

pub fn load(env: impl Fn(&str) -> String) -> Result<Config, String> {
    let get = |key: &str, default: &str| {
        let v = env(key);
        if v.trim().is_empty() {
            default.to_owned()
        } else {
            v.trim().to_owned()
        }
    };
    let mut errors = vec![];
    let mut secret = |key: &str| {
        let v = get(key, "");
        let path = get(&format!("{key}_FILE"), "");
        if path.is_empty() {
            return v;
        }
        if !v.is_empty() {
            errors.push(format!("set only one of {key} and {key}_FILE"))
        }
        match fs::read_to_string(path) {
            Ok(s) => s.trim().to_owned(),
            Err(e) => {
                errors.push(format!("cannot read {key}_FILE: {e}"));
                String::new()
            }
        }
    };
    let token = secret("CLOUDFLARE_API_TOKEN");
    let url = secret("NOTIFY_URL");
    if token.is_empty() {
        errors.push("set CLOUDFLARE_API_TOKEN or CLOUDFLARE_API_TOKEN_FILE".into())
    } else if !token.bytes().all(|b| b.is_ascii_graphic()) {
        errors.push("the Cloudflare token contains spaces or invalid characters".into())
    }
    let mut boolean = |key| match get(key, "false").to_ascii_lowercase().as_str() {
        "true" | "1" => true,
        "false" | "0" => false,
        _ => {
            errors.push(format!("{key} must be true or false"));
            false
        }
    };
    let proxied = boolean("PROXIED");
    let dry = boolean("DRY_RUN");
    let ipv6 = get("IPV6", "local").to_ascii_lowercase();
    let ipv4 = get("IPV4", "off").to_ascii_lowercase();
    if !matches!(ipv6.as_str(), "local" | "trace" | "off") {
        errors.push("IPV6 must be one of: local, trace, off".into())
    }
    if !matches!(ipv4.as_str(), "trace" | "off") {
        errors.push("IPV4 must be one of: trace, off".into())
    }
    if ipv6 == "off" && ipv4 == "off" {
        errors.push("IPV6 and IPV4 are both off, nothing to do".into())
    }
    let targets = targets(&get("DOMAINS", "")).unwrap_or_else(|e| {
        errors.push(e);
        vec![]
    });
    let interval = duration(&get("INTERVAL", "5m")).unwrap_or_else(|| {
        errors.push("INTERVAL must be a duration from 1m to 24h, for example 5m".into());
        Duration::ZERO
    });
    let ttl = get("TTL", "1").parse().unwrap_or(0);
    if ttl != 1 && !(60..=86400).contains(&ttl) {
        errors.push("TTL must be 1 (automatic) or 60 to 86400".into())
    }
    let addr = get("LISTEN", "");
    let listen = addr
        .parse::<SocketAddr>()
        .ok()
        .filter(|a| a.port() != 0 && crate::ip::private(a.ip().to_canonical()));
    if !addr.is_empty() && listen.is_none() {
        errors.push(
            "LISTEN must be a private or loopback IP with a port, for example 192.168.1.10:8053"
                .into(),
        )
    }
    let notify = url.parse::<Uri>().ok().filter(|u| {
        matches!(u.scheme_str(), Some("http" | "https")) && u.host().is_some_and(|h| !h.is_empty())
    });
    if !url.is_empty() && notify.is_none() {
        errors.push("NOTIFY_URL must be an http(s) URL".into())
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(Config {
        token,
        notify,
        targets,
        ipv6,
        ipv4,
        interface: get("INTERFACE", ""),
        interval,
        ttl,
        proxied,
        dry,
        listen,
    })
}
