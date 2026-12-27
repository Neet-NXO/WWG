//! 开发网页用的控制台：真正的管理接口和控制器，加上一批模拟的设备。不会碰到真实的网络。
//!
//! ```text
//! cargo run -p wwg-api --example dev -- [监听地址] [状态目录]
//! ```
//! 默认监听 127.0.0.1:8080，状态放在临时目录里，退出后作废。所有者是 admin@example.com，密码 `Wwg-demo-2026`。
//! 环境变量 `EMPTY=1` 时不建立所有者，也没有设备，用来试第一次打开的流程。

mod sim;

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use wwg_api::{Api, Event, GEO_UPLOAD, Info, Options};
use wwg_control::flow::Flow;
use wwg_crypto::NodeId;

const MAIL: &str = "admin@example.com";
const PASS: &str = "Wwg-demo-2026";

struct Admin {
    at: SocketAddr,
    cookie: String,
}
impl Admin {
    fn call(&mut self, method: &str, path: &str, body: Value) -> Value {
        let mut s = TcpStream::connect(self.at).expect("连得上自己");
        let body = if body.is_null() { String::new() } else { body.to_string() };
        write!(
            s,
            "{method} /api/{path} HTTP/1.1\r\nHost: localhost\r\nX-WWG: 1\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.cookie,
            body.len()
        )
        .unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        let (head, body) = all.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 2"), "{method} {path}：{all}");
        if let Some(c) = head.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")) {
            self.cookie = c.split(';').next().unwrap().into();
        }
        serde_json::from_str(body).unwrap_or(Value::Null)
    }
    fn add(&mut self, path: &str, body: Value) -> String {
        self.call("POST", path, body)["id"].as_str().unwrap_or_default().into()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let at = args.first().map_or("127.0.0.1:8080", |s| s);
    let temp = std::env::temp_dir().join(format!("wwg-dev-{}", std::process::id()));
    let dir = args.get(1).map_or(temp, PathBuf::from);
    let sim = sim::Sim::new();
    std::fs::create_dir_all(&dir).expect("建不了状态目录");
    std::fs::write(dir.join(GEO_UPLOAD), sim::geo::build("Sample-City", 28, &sim::geo::SAMPLE)).expect("写不进状态目录");
    let api = Api::open(&dir, sim.clone(), Options::default()).expect("打不开状态目录");
    api.update_geo(None).expect("地区数据能用");
    sim.attach(&api);
    sim.metrics();
    let l = TcpListener::bind(at).expect("监听不了这个地址");
    let addr = l.local_addr().unwrap();
    api.set_url(Some(&format!("http://{addr}")));
    let a = api.clone();
    let server = std::thread::spawn(move || a.serve(l));
    if std::env::var_os("EMPTY").is_none() && api.setup_code().is_some() {
        // 监听 0.0.0.0 时也从本机连。
        seed(&sim, &api, &mut Admin { at: SocketAddr::from(([127, 0, 0, 1], addr.port())), cookie: String::new() });
        println!("登录：{MAIL}  密码：{PASS}");
    }
    println!("http://{addr}/");
    if let Some(c) = api.setup_code() {
        println!("建立码是 {c}");
    }
    let _ = server.join();
}

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}
/// 过去两小时里员工设备与服务器、办公室内网之间的连接，两端各报各的。
fn traffic(sim: &sim::Sim, d: &[NodeId]) {
    let ip = |i: usize| sim.addrs(&d[i])[0];
    let lan = |x: u8| std::net::IpAddr::from([192, 168, 1, x]);
    // 从谁、经谁、到哪里、协议、端口、域名、是否被拦下。
    let kinds = [
        (8, 4, ip(4), 6, 443, "", false),
        (9, 0, ip(0), 6, 22, "", false),
        (10, 3, lan(20), 6, 443, "", false),
        (8, 1, ip(1), 6, 3389, "", true),
        (9, 3, lan(21), 6, 80, "wiki.corp.example", false),
        (10, 4, ip(4), 17, 53, "", false),
        (8, 0, ip(0), 1, 0, "", false),
    ];
    let mut all: HashMap<usize, Vec<Flow>> = HashMap::new();
    for i in 0..60u64 {
        let (from, via, to, proto, port, name, denied) = kinds[i as usize % kinds.len()];
        let since = (now() - 7200 + i * 118) * 1000;
        let (up, down) = ((4 + i % 9, 600 + i * 531), (6 + i % 13, 4000 + i * i * 977));
        let flow = Flow {
            id: 1000 + i,
            peer: d[via],
            from: (ip(from), if port == 0 { 0 } else { 40_000 + i as u16 }),
            to: (to, port),
            proto,
            ours: true,
            since,
            until: since + 300 + i * 1700,
            start: true,
            end: i < 55,
            drops: 0,
            rx: if denied { (0, 0) } else { down },
            tx: up,
            name: name.into(),
        };
        let other = Flow { id: 2000 + i, peer: d[from], ours: false, drops: if denied { up.0 as u32 } else { 0 }, rx: up, tx: flow.rx, ..flow.clone() };
        all.entry(via).or_default().push(other);
        all.entry(from).or_default().push(flow);
    }
    all.iter().for_each(|(i, flows)| sim.flows(&d[*i], flows));
}

fn seed(sim: &Arc<sim::Sim>, api: &Api, w: &mut Admin) {
    w.call("POST", "setup", json!({"email": MAIL, "password": PASS, "name": "站长", "setup_code": api.setup_code()}));
    w.call("POST", "wwg/login", json!({"email": MAIL, "password": PASS}));
    let all = w.call("GET", "groups?name=All", Value::Null)[0]["id"].clone();
    let [servers, staff, lab] = ["服务器", "员工设备", "实验室"].map(|n| w.add("groups", json!({"name": n})));

    let mut devices: Vec<NodeId> = vec![];
    let names = [
        ("tokyo-1", "Ubuntu 24.04", &servers),
        ("osaka-1", "Debian 13", &servers),
        ("frankfurt-1", "Alpine 3.22", &servers),
        ("office-gw", "OpenWrt 24.10", &servers),
        ("nas", "Debian 12", &servers),
        ("build-box", "Fedora 43", &lab),
        ("gpu-1", "Ubuntu 22.04", &lab),
        ("raspi", "Raspberry Pi OS 13", &lab),
        ("laptop-chen", "Arch Linux", &staff),
        ("laptop-lin", "Ubuntu 25.10", &staff),
        ("desktop-wu", "Linux Mint 22", &staff),
        ("thinkpad", "Fedora 43", &staff),
    ];
    for (i, (name, os, group)) in names.iter().enumerate() {
        let k = w.call(
            "POST",
            "setup-keys",
            json!({"name": format!("{name} 的密钥"), "type": "one-off", "expires_in": 86400 * 7, "auto_groups": [group], "usage_limit": 1, "allow_extra_dns_labels": i < 2}),
        );
        let id = sim.join(k["key"].as_str().unwrap(), name, "linux").expect("能加入");
        let nic = (format!("192.168.{}.{}/24", 10 + i, 20 + i), format!("02:00:5e:10:00:{i:02x}"));
        let info = Info {
            hostname: name.to_string(),
            os: os.to_string(),
            kernel: "6.12.8".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            serial: String::new(),
            nics: vec![nic],
            labels: if i < 2 { vec!["api".into(), "*.app".into()] } else { vec![] },
            jobs: i < 6,
            running: vec![],
        };
        api.event(Event::Info { id, info });
        if i < 6 {
            sim.jobs(id);
        }
        devices.push(id);
    }
    w.call("POST", "setup-keys", json!({"name": "新服务器", "type": "reusable", "expires_in": 86400 * 30, "auto_groups": [servers], "usage_limit": 0}));
    // 事件在另一个线程里处理，等设备都记下来。
    while w.call("GET", &format!("groups/{staff}"), Value::Null)["peers_count"] != 4 {
        std::thread::sleep(Duration::from_millis(20));
    }
    [7usize, 11].iter().for_each(|i| sim.set_online(&devices[*i], false));

    let user = |name: &str, mail: &str, role: &str| json!({"email": mail, "name": name, "role": role, "auto_groups": [staff], "is_service_user": false});
    w.add("users", user("陈一", "chen@example.com", "admin"));
    w.add("users", user("林二", "lin@example.com", "user"));
    w.add("users", user("吴三", "wu@example.com", "auditor"));
    w.add("users", json!({"name": "备份脚本", "role": "auditor", "auto_groups": [], "is_service_user": true}));
    w.add("users/invites", json!({"email": "zhao@example.com", "name": "赵四", "role": "user", "auto_groups": [staff]}));

    let rule = |more: Value| {
        let mut r = json!({"name": "规则", "enabled": true, "action": "accept", "bidirectional": false, "protocol": "all"});
        r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        r
    };
    w.add(
        "policies",
        json!({"name": "员工访问服务器", "description": "网页和 SSH", "enabled": true,
        "rules": [rule(json!({"protocol": "tcp", "ports": ["22", "443"], "sources": [staff], "destinations": [servers]}))]}),
    );
    let net = w.add("networks", json!({"name": "办公室内网", "description": "经 office-gw 访问"}));
    let res = |name: &str, address: &str| json!({"name": name, "address": address, "enabled": true, "groups": []});
    let lan = w.add(&format!("networks/{net}/resources"), res("办公网段", "192.168.1.0/24"));
    w.add(&format!("networks/{net}/resources"), res("内部网站", "*.corp.example"));
    w.add(&format!("networks/{net}/routers"), json!({"peer": devices[3], "metric": 100, "masquerade": true, "enabled": true}));
    w.add(
        "policies",
        json!({"name": "员工进办公室内网", "enabled": true,
        "rules": [rule(json!({"sources": [staff], "destinationResource": {"id": lan, "type": "subnet"}}))]}),
    );

    let exit = |name: &str, i: usize, auto: bool| json!({"name": name, "description": "", "enabled": true, "auto_apply": auto, "peers": [{"peer_id": devices[i], "metric": 100, "enabled": true}]});
    let tokyo = w.add("exit-nodes", exit("东京", 0, false));
    let osaka = w.add("exit-nodes", exit("大阪", 1, false));
    w.add("policies", json!({"name": "员工用东京出口", "enabled": true, "rules": [rule(json!({"sources": [staff], "destinationResource": {"id": tokyo, "type": "exit_node"}}))]}));
    w.add(
        "wwg/exit-routes",
        json!({"name": "文档站走大阪", "enabled": true, "networks": ["203.0.113.0/24", "198.51.100.0/24"], "via": osaka, "groups": [all]}),
    );
    w.add("wwg/exit-routes", json!({"name": "本地直连", "enabled": true, "networks": ["192.0.2.0/24"], "via": "direct", "groups": [all]}));

    w.add("dns/nameservers", json!({"name": "公共解析", "description": "", "nameservers": [{"ip": "1.1.1.1", "ns_type": "udp", "port": 53}], "enabled": true, "groups": [all], "primary": true, "domains": [], "search_domains_enabled": false}));
    let zone =
        w.add("dns/zones", json!({"name": "内部域名", "domain": "int.example", "enabled": true, "enable_search_domain": true, "distribution_groups": [all]}));
    w.add(&format!("dns/zones/{zone}/records"), json!({"name": "git.int.example", "type": "A", "content": "192.168.1.20", "ttl": 300}));
    w.add("posture-checks", json!({"name": "正在运行杀毒软件", "description": "", "checks": {"process_check": {"processes": [{"linux_path": "/usr/sbin/clamd", "windows_path": "C:\\Program Files\\ClamAV\\clamd.exe"}]}}}));
    w.add("posture-checks", json!({"name": "内核不低于 6.1", "description": "", "checks": {"os_version_check": {"linux": {"min_kernel_version": "6.1"}}}}));

    let account = w.call("GET", "accounts", Value::Null)[0]["id"].clone();
    let extra = json!({"network_traffic_logs_enabled": true, "network_traffic_logs_groups": [], "network_traffic_packet_counter_enabled": true});
    w.call("PUT", &format!("accounts/{}", account.as_str().unwrap()), json!({"settings": {"extra": extra}}));
    traffic(sim, &devices);
}
