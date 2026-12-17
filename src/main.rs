#![deny(unsafe_code)]
mod api;
mod config;
mod ip;
mod sync;
#[cfg(test)]
mod tests;
mod web;

use jiff::{Timestamp, tz::TimeZone};
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use sync::Syncer;

const HEALTH: &str = "/dev/shm/driftdns.health";
const VERSION: &str = match option_env!("VERSION") {
    Some(v) => v,
    None => "dev",
};
static STOP: AtomicBool = AtomicBool::new(false);

fn log(message: impl std::fmt::Display) {
    eprintln!(
        "{} {message}",
        Timestamp::now()
            .to_zoned(TimeZone::system())
            .strftime("%FT%T%:z")
    );
}

fn write_health(path: &str, ok: bool, now: i64) -> io::Result<()> {
    let tmp = format!("{path}.tmp");
    let deadline = if ok { now + 300 } else { 0 };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    write!(file, "{deadline}")?;
    fs::rename(tmp, path)
}

fn read_health(path: &str, now: i64) -> Result<(), String> {
    let value = fs::read_to_string(path).map_err(|_| "not running")?;
    if value.parse::<i64>().is_ok_and(|t| t >= now) {
        Ok(())
    } else {
        Err("unhealthy, see the log".into())
    }
}

fn health(ok: bool) {
    if let Err(e) = write_health(HEALTH, ok, Timestamp::now().as_second()) {
        log(format!("cannot write health file: {e}"))
    }
}

fn retry(fails: u32, interval: Duration) -> Duration {
    Duration::from_secs(30 << fails.saturating_sub(1).min(12)).min(interval)
}

fn run(mut s: Syncer) {
    let mut last = None;
    let mut next = Instant::now();
    let mut tick = next;
    health(true);
    while !STOP.load(Ordering::Relaxed) {
        let mut due = Instant::now() >= next;
        if s.cfg.ipv6 == "local"
            && let Ok(ip) = ip::local(&s.cfg.interface)
            && Some(ip) != last
        {
            last = Some(ip);
            due = true;
        }
        if due {
            let ok = s.sync(ip::local, api::notify);
            next = Instant::now()
                + if ok {
                    s.cfg.interval
                } else {
                    retry(s.fails, s.cfg.interval)
                };
        }
        health(s.fails < sync::ALERT);
        tick += Duration::from_secs(10);
        if tick < Instant::now() {
            tick = Instant::now()
        }
        if !STOP.load(Ordering::Relaxed) {
            thread::park_timeout(tick.saturating_duration_since(Instant::now()))
        }
    }
    log("stopped, DNS records stay as they are");
}

fn start() -> Result<(), String> {
    let cmd = env::args().nth(1).unwrap_or_default();
    let get = |k: &str| env::var(k).unwrap_or_default();
    match cmd.as_str() {
        "" | "check" => {}
        "detect" => {
            println!("{}", ip::local(&get("INTERFACE"))?);
            return Ok(());
        }
        "health" => return read_health(HEALTH, Timestamp::now().as_second()),
        "version" => {
            println!("{VERSION}");
            return Ok(());
        }
        _ => {
            eprintln!(
                "usage: driftdns [command]

  (none)    run and keep records current
  detect    print the local public IPv6 address; needs no configuration
  check     compare once with Cloudflare without changing anything
  health    exit 0 if the running instance is healthy
  version   print the version"
            );
            return Err(format!("unknown command {cmd:?}"));
        }
    }
    let main = thread::current();
    ctrlc::set_handler(move || {
        STOP.store(true, Ordering::Relaxed);
        main.unpark()
    })
    .map_err(|e| e.to_string())?;
    let mut s = Syncer::new(config::load(get)?);
    if cmd == "check" {
        s.cfg.dry = true;
        if !s.sync(ip::local, |_, _| {}) {
            return Err("check failed".into());
        }
        for r in &s.status.lock().unwrap().rows {
            println!("{} {} should be {}", r.name, r.kind, r.ip)
        }
        return Ok(());
    }
    if let Some(addr) = s.cfg.listen {
        web::serve(addr, s.status.clone()).map_err(|e| format!("status page: {e}"))?;
        log(format!("status page ready url=http://{addr}"))
    }
    log(format!(
        "driftdns started version={VERSION} domains={} dry_run={}",
        s.cfg.targets.len(),
        s.cfg.dry
    ));
    run(s);
    Ok(())
}

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
