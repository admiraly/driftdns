use super::*;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read},
    net::{IpAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

const IP1: &str = "2001:4860:1:2::1";
const IP2: &str = "2001:4860:9:9::1";
const NAS: &str = "nas.example.com";

fn settings(key: &str, value: &str) -> Result<config::Config, String> {
    config::load(|k| {
        match k {
            _ if k == key => value,
            "CLOUDFLARE_API_TOKEN" => "tok",
            "DOMAINS" => "NAS.example.com., *.example.com, pi.example.com=::1234:56ff:fe78:9abc",
            _ => "",
        }
        .into()
    })
}

#[test]
fn config() {
    let c = settings("", "").unwrap();
    assert_eq!(c.targets.len(), 3);
    assert_eq!(c.targets[0].name, NAS);
    assert_eq!(c.ipv6, "local");
    assert_eq!(c.ipv4, "off");
    assert_eq!(c.interval, Duration::from_secs(300));
    for (key, value) in [
        ("CLOUDFLARE_API_TOKEN", "se cret"),
        ("DOMAINS", "nas"),
        ("INTERVAL", "5s"),
        ("INTERVAL", "5µ"),
        ("INTERVAL", "25h"),
        ("TTL", "5"),
        ("DRY_RUN", "maybe"),
        ("IPV6", "off"),
        ("NOTIFY_URL", "ftp://secret"),
    ] {
        let e = settings(key, value).err().expect(key);
        assert!(!e.contains("se cret") && !e.contains("ftp://secret"));
    }
    for addr in [
        "0.0.0.0:80",
        "[::]:80",
        "[2001:4860::1]:80",
        "8.8.8.8:80",
        ":80",
        "192.168.1.1",
    ] {
        assert!(settings("LISTEN", addr).is_err())
    }
    for d in [
        "",
        "a.example.com,a.example.com",
        "a.example.com=2001:db8::1",
        "a.example.com=x",
        "a/b.example.com",
        "*.*.com",
        "bücher.de",
    ] {
        assert!(config::targets(d).is_err())
    }
}

#[test]
fn addresses() {
    assert_eq!(
        ip::with_suffix(IP1.parse().unwrap(), Some(0xa000b)).to_string(),
        "2001:4860:1:2::a:b"
    );
    assert_eq!(
        ip::parse_trace("fl=1\nip=8.8.8.8\nts=2", false)
            .unwrap()
            .to_string(),
        "8.8.8.8"
    );
    for s in ["", "ip=10.0.0.1", "ip=2001:4860::1", "ip=nope"] {
        assert!(ip::parse_trace(s, false).is_err())
    }
}

#[derive(Default)]
struct Fake {
    records: Vec<Value>,
    writes: usize,
    down: bool,
}

impl Fake {
    fn reply(&mut self, mut stream: TcpStream) {
        let mut reader = BufReader::new(&stream);
        let mut lines = reader.by_ref().lines().map(Result::unwrap);
        let request = lines.next().unwrap();
        let mut words = request.split_whitespace();
        let method = words.next().unwrap();
        let path = words.next().unwrap();
        let mut auth = false;
        let mut size = 0;
        for line in lines.take_while(|s| !s.is_empty()) {
            let (k, v) = line.split_once(':').unwrap();
            match k.to_ascii_lowercase().as_str() {
                "authorization" => auth = v.trim() == "Bearer tok",
                "content-length" => size = v.trim().parse().unwrap(),
                _ => {}
            }
        }
        let mut bytes = vec![0; size];
        reader.read_exact(&mut bytes).unwrap();
        let mut body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        if method != "GET" {
            self.writes += 1
        }
        let (code, result) = if self.down || !auth {
            (403, Value::Null)
        } else {
            match (method, path) {
                ("GET", "/zones?name=example.com") => {
                    (200, json!([{"id":"z1","name":"example.com"}]))
                }
                ("GET", p) if p.starts_with("/zones?") => (200, json!([])),
                ("GET", p) if p.starts_with("/zones/z1/dns_records?name=") => {
                    let (name, kind) = p.split_once('=').unwrap().1.split_once("&type=").unwrap();
                    (
                        200,
                        Value::Array(
                            self.records
                                .iter()
                                .filter(|r| r["type"] == kind && r["name"] == name)
                                .cloned()
                                .collect(),
                        ),
                    )
                }
                ("POST", "/zones/z1/dns_records") => {
                    body["id"] = json!(format!("r{}", self.records.len()));
                    self.records.push(body.clone());
                    (200, body)
                }
                ("PATCH", p) => {
                    assert_eq!(body.as_object().unwrap().len(), 1);
                    let r = self
                        .records
                        .iter_mut()
                        .find(|r| r["id"] == p.rsplit('/').next().unwrap())
                        .unwrap();
                    r["content"] = body["content"].take();
                    (200, r.clone())
                }
                _ => panic!("unexpected request {request}"),
            }
        };
        let data = json!({"success":code==200,"result":result,"errors":[{"code":9,"message":"nope tok https://notify.example.com/secret"}]});
        write!(
            stream,
            "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
            data.to_string().len()
        )
        .unwrap();
    }
}

fn setup(domains: &str) -> (Syncer, Arc<Mutex<Fake>>) {
    let mut cfg = settings("DOMAINS", domains).unwrap();
    cfg.notify = Some("https://notify.example.com/secret".parse().unwrap());
    let mut s = Syncer::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    s.cf.base = format!("http://{}", listener.local_addr().unwrap());
    let fake = Arc::new(Mutex::new(Fake::default()));
    let server = Arc::downgrade(&fake);
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        while let Some(state) = server.upgrade() {
            if let Ok((stream, _)) = listener.accept() {
                state.lock().unwrap().reply(stream)
            }
            drop(state);
            thread::sleep(Duration::from_millis(2))
        }
    });
    (s, fake)
}

fn sync(s: &mut Syncer, addr: &str, sent: &mut Vec<String>) -> bool {
    s.sync(
        |_| addr.parse::<IpAddr>().map_err(|_| "offline".into()),
        |_, text| sent.push(text.into()),
    )
}

#[test]
fn lifecycle() {
    let (mut s, f) = setup("nas.example.com,pi.example.com=::5");
    let mut sent = vec![];
    assert!(sync(&mut s, IP1, &mut sent));
    {
        let state = f.lock().unwrap();
        assert_eq!(state.writes, 2);
        assert_eq!(state.records[0]["content"], IP1);
        assert_eq!(state.records[1]["content"], "2001:4860:1:2::5");
    }
    assert!(sync(&mut s, IP1, &mut sent));
    {
        let mut state = f.lock().unwrap();
        assert_eq!(state.writes, 2);
        state.records[0]["proxied"] = json!(true);
        state.records[0]["ttl"] = json!(120);
    }
    assert!(sync(&mut s, IP2, &mut sent));
    let state = f.lock().unwrap();
    assert_eq!(state.writes, 4);
    assert_eq!(state.records[0]["content"], IP2);
    assert_eq!(state.records[0]["proxied"], true);
    assert_eq!(state.records[0]["ttl"], 120);
    assert_eq!(sent.len(), 4);
}

#[test]
fn dry_run_and_ambiguity() {
    let (mut s, f) = setup(NAS);
    s.cfg.dry = true;
    assert!(sync(&mut s, IP1, &mut vec![]));
    assert_eq!(f.lock().unwrap().writes, 0);
    s.cfg.dry = false;
    for id in ["a", "b"] {
        f.lock()
            .unwrap()
            .records
            .push(json!({"id":id,"name":NAS,"type":"AAAA","content":"::1"}))
    }
    assert!(!sync(&mut s, IP1, &mut vec![]));
    assert_eq!(f.lock().unwrap().writes, 0);
}

#[test]
fn failures_alert_once() {
    let (mut s, f) = setup(NAS);
    f.lock().unwrap().down = true;
    let mut sent = vec![];
    for _ in 0..5 {
        assert!(!sync(&mut s, IP1, &mut sent))
    }
    assert_eq!(sent.len(), 1);
    let st = s.status.lock().unwrap().clone();
    assert!(!st.healthy);
    assert!(!st.rows[0].error.contains("tok"));
    assert!(!st.rows[0].error.contains("secret"));
    f.lock().unwrap().down = false;
    assert!(sync(&mut s, IP1, &mut sent));
    assert_eq!(sent.len(), 3);
    let writes = f.lock().unwrap().writes;
    assert!(!sync(&mut s, "", &mut sent));
    assert_eq!(f.lock().unwrap().writes, writes);
}

#[test]
fn unknown_zone() {
    let (mut s, f) = setup("nas.other.org");
    assert!(!sync(&mut s, IP1, &mut vec![]));
    assert_eq!(f.lock().unwrap().writes, 0);
}

#[test]
fn retry_delay() {
    for (n, want) in [(1, 30), (2, 60), (3, 120), (100, 300)] {
        assert_eq!(retry(n, Duration::from_secs(300)).as_secs(), want)
    }
}

#[test]
fn health() {
    let p = format!(
        "{}/driftdns-{}",
        env::temp_dir().display(),
        std::process::id()
    );
    let now = Timestamp::now().as_second();
    assert!(read_health(&p, now).is_err());
    write_health(&p, true, now).unwrap();
    assert!(read_health(&p, now).is_ok());
    assert!(read_health(&p, now + 3600).is_err());
    write_health(&p, false, now).unwrap();
    assert!(read_health(&p, now).is_err());
    fs::remove_file(p).unwrap()
}

#[test]
fn web() {
    let st = sync::Shared::default();
    st.lock().unwrap().rows.push(sync::Row {
        name: NAS.into(),
        error: "<script>x".into(),
        ..Default::default()
    });
    let addr = web::serve("127.0.0.1:0".parse().unwrap(), st).unwrap();
    let get = |method: &str, host: &str, path: &str| {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(socket, "{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let html = get("GET", "192.168.1.2:80", "/");
    assert!(
        html.starts_with("HTTP/1.1 200")
            && !html.contains("<script>")
            && html.contains("Content-Security-Policy")
    );
    assert!(get("GET", "evil.example", "/status.json").starts_with("HTTP/1.1 403"));
    assert!(get("POST", "localhost", "/").starts_with("HTTP/1.1 405"));
}
