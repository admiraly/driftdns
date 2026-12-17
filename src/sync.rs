use crate::{STOP, api::Cloudflare, config::Config, ip, log};
use jiff::{Timestamp, tz::TimeZone};
use serde::Serialize;
use std::{
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering},
};
use ureq::http::Uri;

pub const ALERT: u32 = 3;

fn timestamp<S: serde::Serializer>(time: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&time.to_zoned(TimeZone::system()).strftime("%FT%T%:z"))
}

fn optional<S: serde::Serializer>(
    time: &Option<Timestamp>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match time {
        Some(t) => timestamp(t, serializer),
        None => serializer.serialize_none(),
    }
}

#[derive(Clone, Serialize, Default)]
pub struct Row {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(serialize_with = "optional")]
    pub changed: Option<Timestamp>,
}

#[derive(Clone, Serialize)]
pub struct Event {
    #[serde(serialize_with = "timestamp")]
    pub time: Timestamp,
    pub text: String,
}

#[derive(Clone, Serialize, Default)]
pub struct Status {
    pub healthy: bool,
    pub dry_run: bool,
    #[serde(serialize_with = "optional")]
    pub checked: Option<Timestamp>,
    #[serde(rename = "records")]
    pub rows: Vec<Row>,
    pub events: Vec<Event>,
}
pub type Shared = Arc<Mutex<Status>>;
pub struct Syncer {
    pub cfg: Config,
    pub cf: Cloudflare,
    pub fails: u32,
    pub status: Shared,
}

impl Syncer {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            cf: Cloudflare::new(),
            fails: 0,
            status: Shared::default(),
        }
    }

    pub fn sync(
        &mut self,
        local: impl Fn(&str) -> Result<IpAddr, String>,
        mut notify: impl FnMut(&Uri, &str),
    ) -> bool {
        let cfg = &self.cfg;
        let mut event = |text: String| {
            log(&text);
            let mut st = self.status.lock().unwrap();
            st.events.insert(
                0,
                Event {
                    time: Timestamp::now(),
                    text: text.clone(),
                },
            );
            st.events.truncate(20);
            drop(st);
            if let Some(url) = &cfg.notify {
                notify(url, &text)
            }
        };
        // Families and targets have a fixed order for the lifetime of the process.
        let mut rows = self.status.lock().unwrap().rows.clone();
        let mut index = 0;
        let mut ok = true;
        for (kind, mode) in [("AAAA", &cfg.ipv6), ("A", &cfg.ipv4)] {
            let host = match mode.as_str() {
                "off" => continue,
                "local" => local(&cfg.interface),
                _ => ip::trace(kind == "AAAA"),
            };
            for target in &cfg.targets {
                if STOP.load(Ordering::Relaxed) {
                    return false;
                }
                let name = &target.name;
                if index == rows.len() {
                    rows.push(Row {
                        name: name.clone(),
                        kind,
                        ..Default::default()
                    })
                }
                let row = &mut rows[index];
                index += 1;
                row.error.clear();
                let result = host.clone().and_then(|addr| {
                    let ip = ip::with_suffix(addr, target.suffix);
                    let changed = self.cf.ensure(cfg, name, ip)?;
                    row.ip = ip.to_string();
                    Ok(changed)
                });
                if STOP.load(Ordering::Relaxed) {
                    return false;
                }
                match result {
                    Err(e) => {
                        ok = false;
                        log(format!("check failed name={name} type={kind} error={e}"));
                        row.error = e
                    }
                    Ok(true) if cfg.dry => log(format!(
                        "dry run, would update name={name} type={kind} ip={}",
                        row.ip
                    )),
                    Ok(true) => {
                        row.changed = Some(Timestamp::now());
                        event(format!("{name} {kind} is now {}", row.ip))
                    }
                    Ok(false) => {}
                }
            }
        }
        let before = self.fails;
        self.fails = if ok { 0 } else { before.saturating_add(1) };
        let mut st = self.status.lock().unwrap();
        st.healthy = ok;
        st.dry_run = cfg.dry;
        st.checked = Some(Timestamp::now());
        st.rows = rows;
        drop(st);
        if self.fails == ALERT {
            event("DNS updates keep failing, see the log".into())
        } else if ok && before >= ALERT {
            event("DNS updates work again".into())
        }
        ok
    }
}
