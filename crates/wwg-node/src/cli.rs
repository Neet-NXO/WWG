//! 命令行。成员、控制器（`wwg ctl`）和独立中继（`wwg relay`）是同一个程序的三种角色。
//! 除了运行服务和初始化，都只是向后台服务发请求再排版。
use crate::api::call;
use crate::files::{DIRECT, Prefs};
use crate::test::{Delay, Report, Way};
use crate::{client, ctl, service};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use wwg_base::Prefix;
use wwg_control::bundle::{Hide, MINUTES, Piece};
use wwg_control::{Command, Grant, Reply, Settings};

type Outcome = Result<(), String>;

/// 逐个取出参数。
struct Args {
    list: Vec<String>,
}
impl Args {
    fn new() -> Args {
        Args { list: std::env::args().skip(1).collect() }
    }
    /// 取走一个开关。
    fn flag(&mut self, name: &str) -> bool {
        let i = self.list.iter().position(|x| x == name);
        i.map(|i| self.list.remove(i)).is_some()
    }
    /// 取走一个带值的选项。
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        let Some(i) = self.list.iter().position(|x| x == name || x.starts_with(&format!("{name}="))) else { return Ok(None) };
        let x = self.list.remove(i);
        if let Some((_, v)) = x.split_once('=') {
            return Ok(Some(v.into()));
        }
        if i < self.list.len() { Ok(Some(self.list.remove(i))) } else { Err(format!("{name} 后面缺少值")) }
    }
    fn values(&mut self, name: &str) -> Result<Vec<String>, String> {
        let mut out = vec![];
        while let Some(v) = self.value(name)? {
            out.push(v);
        }
        Ok(out)
    }
    /// 全部 --ip，一个选项后面可以跟着几个地址，用逗号隔开。
    fn ips(&mut self) -> Result<Vec<IpAddr>, String> {
        let list = self.values("--ip")?;
        list.iter().flat_map(|x| x.split(',')).map(|x| x.trim_end_matches("/32").parse().map_err(|_| format!("地址不对：{x}"))).collect()
    }
    fn number<T: std::str::FromStr>(&mut self, name: &str, default: T) -> Result<T, String> {
        self.value(name)?.map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name} 应为数字：{v}")))
    }
    fn next(&mut self, what: &str) -> Result<String, String> {
        if self.list.is_empty() { Err(format!("缺少{what}")) } else { Ok(self.list.remove(0)) }
    }
    fn word(&mut self) -> String {
        if self.list.is_empty() { String::new() } else { self.list.remove(0) }
    }
    /// 剩下的都是普通参数。
    fn rest(&mut self) -> Result<Vec<String>, String> {
        match self.list.iter().find(|x| x.starts_with("--")) {
            Some(x) => Err(format!("不认识的选项：{x}")),
            None => Ok(std::mem::take(&mut self.list)),
        }
    }
    fn done(&mut self) -> Outcome {
        match self.rest()?.first() {
            Some(x) => Err(format!("多余的参数：{x}")),
            None => Ok(()),
        }
    }
}

/// 一行版本号。提交号由编译时的环境变量给出。
fn version() -> Outcome {
    let commit = option_env!("WWG_COMMIT").filter(|x| !x.is_empty()).map_or(String::new(), |x| format!(" ({x})"));
    println!("wwg {}{commit}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

/// 本机可以同时运行几种角色，各有自己的服务、状态目录和套接字。
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Member,
    Ctl,
    /// 加入网络后只转发，没有虚拟网卡。
    Relay,
}
impl Role {
    /// 服务、默认的状态目录和套接字都叫这个名称。
    fn name(self) -> &'static str {
        ["wwg", "wwg-ctl", "wwg-relay"][self as usize]
    }
    /// 命令行上的写法。
    fn call(self) -> &'static str {
        ["wwg", "wwg ctl", "wwg relay"][self as usize]
    }
    /// 取走命令开头的角色。双端直连的监听端用 `wwg relay approve <成员>` 批准别的设备当中继，那仍是成员的命令。
    fn take(a: &mut Args) -> Role {
        let role = match a.list.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["ctl", ..] => Role::Ctl,
            ["relay", "approve" | "revoke", ..] => Role::Member,
            ["relay", ..] => Role::Relay,
            _ => Role::Member,
        };
        if role != Role::Member {
            a.word();
        }
        role
    }
}

pub fn main() {
    let mut a = Args::new();
    let r = if a.list.first().is_some_and(|x| x == "bench-node") { crate::bench(&a.list[1..]) } else { run(&mut a) };
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
fn run(a: &mut Args) -> Outcome {
    // 这两个选项写在哪里都可以，所以要先取走，才知道头一个词是什么。
    let (state, socket) = (a.value("--state")?, a.value("--socket")?);
    let role = Role::take(a);
    let state = state.map_or_else(|| crate::files::default_dir(role.name()).map_err(|e| e.to_string()), |x| Ok(x.into()))?;
    let p = Paths { state, socket: socket.map_or_else(|| crate::api::default_path(role.name()), PathBuf::from) };
    if role == Role::Ctl { controller(a, p) } else { member(a, p, role) }
}

struct Paths {
    state: PathBuf,
    socket: PathBuf,
}

// ---------------------------------------------------------------- 成员和独立中继

const HELP: &str = "\
用法：wwg <命令>

  up                                在前台运行后台服务（通常由系统服务管理器启动）

双端直连，不需要控制器：一台监听，另一台发起
  listen [--host 域名或地址]… [--port 端口] [--tcp 端口] [--tls 端口] [--pool 网段] [--name 设备名]
         [--hours N] [--max N]      监听端。密钥、地址、端口都自动生成，给出一张加入码：默认只能用一次，
                                    24 小时内有效。再接一台设备，就再运行一次。
                                    --host 是对方找到本机用的地址，不写时自动查找
  connect [加入码] [--host 域名或地址]… [--name 设备名]
                                    发起端。--host 用来补充加入码里没有的监听端地址
                                    后台服务没有运行时，以上两条命令就在前台运行它
  members | code | codes | drop-code <编号> | kick <设备>… | rename <设备> <名称> | ip <设备> <地址>
  settings [键=值]… | rotate        在监听端管理接进来的设备，用法与 wwg ctl 的同名命令相同

  join [加入码] [--name 设备名] [--label 标签]…
                                    加入控制器管理的网络。不写加入码或写 - 时从标准输入读：
                                    写在命令行里，本机的其他用户能从进程列表看到
  label [<标签>… | off]             附加的域名：标签 db 就是 db.<网络的域名后缀>，*.web 包括全部下级。
                                    几台设备可以共用一个。要用准许附加域名的安装密钥加入
  leave                             离开网络，删除本机的网络资料；监听端离开，整个网络随之解散
  status [--json]                   成员、当前承载、直连或中继
                                    控制台要求出示证书时，把证书、中间证书和私钥（PEM 文件）放进 /etc/wwg/certs，
                                    私钥不离开本机；换个目录用 wwg set certs=/完整/路径
  test <成员> [--bulk 10s] [--rate Mbps] [--up | --down] [--json]
                                    延迟、丢包、纠错后丢包、冗余、路径 MTU、速率
  debug [文件] [--minutes N] [--hide | --hide-all]
                                    把状态、设置、日志、路由和防火墙规则打成一个 zip，供排查问题；里面没有密钥。
                                    --minutes 先记录几分钟详细过程（最多 5）；--hide 隐去公网地址和外部域名，
                                    --hide-all 连同内网地址和设备名称。
                                    允许管理员从控制台收集：wwg set remote_jobs=true
  lan [use <成员或网段>… | drop <成员或网段>…]
                                    查看或选择要接入的内网；* 为全部。用了控制台时，策略允许的都自动接入，
                                    写控制台里的名称，drop 为不要
  exit [use <成员|auto> | off]      查看出口，选择全局出口；全部域名也改由它解析。
                                    用了控制台时也可以写出口的名称；exit default 恢复成控制台的安排
  exit use <成员> --ip 地址…        同时借用它多出来的公网 IP：配在本机的隧道网卡上，出去时来源就是它，
                                    外面连它的任何端口都直接到本机。off 会一并归还
  exit add --ip 地址… --via <成员>  只借用地址，其余流量照旧；归还用 exit rm --ip 地址
  exit add <网段>… --via <成员|direct>
  exit rm <网段>…                   自定义路由表：指定的公网网段走指定的出口，direct 为直连。
                                    网段写 - 时从标准输入读，每行一个
  offer [--route 网段]… [--exit] [--exit4] [--relay] [--ip 地址]… | off
                                    宣告本机能提供的内网、出口、中继，以及可以整个借给别的成员用的额外公网 IP，
                                    由管理员批准。每次都要写全，没有写的就不再提供
  carrier allow <udp,tcp,tls>       允许使用的承载；去掉 udp 就完全不用 UDP
  set [键=值]…                      查看或修改设置
  clean                             服务被强行终止后，清除留在本机的路由、防火墙规则和 DNS 设置
  version                           版本号
  upgrade [--check] [--version 版本] [--from 目录或网址]
                                    换成新版本，再重启本机正在运行的 WWG 服务；新版本启动不了时自动换回。
                                    --check 只看有没有新版本
  uninstall [--purge] [member | ctl | relay]…
                                    卸载，不写角色就全部卸载。默认保留身份和设置，--purge 一起删除

同一个程序的另外两种角色，各有自己的服务和状态目录，可以与成员同时运行：
  ctl <命令>                        控制器：建立和管理网络，带网页控制台，兼默认中继；见 wwg ctl help
  relay <命令>                      独立中继；见 wwg relay help

通用选项：--state 目录   --socket 路径
";
const RELAY: &str = "\
用法：wwg relay <命令>              独立中继：加入网络后只为别的设备转发，没有虚拟网卡

  up                                在前台运行后台服务（通常由系统服务管理器启动）
  join [加入码] [--name 设备名]     加入网络。不写加入码或写 - 时从标准输入读。
                                    加入以后，在控制器上批准它当中继：wwg ctl relay approve <设备名>
  leave                             离开网络，删除本机的网络资料
  status [--json]                   所在的网络和各成员的线路
  test <成员> [--bulk 10s] [--json] 延迟、丢包和速率，用法与 wwg test 相同
  debug [文件]                      打包诊断资料，用法与 wwg debug 相同
  carrier allow <udp,tcp,tls>       允许使用的承载
  set [键=值]…                      查看或修改设置

通用选项：--state 目录   --socket 路径
";
#[cfg(windows)]
const SERVICE: &str = "\
Windows：service install | remove   安装或删除系统服务
";
#[cfg(target_os = "macos")]
const SERVICE: &str = "\
macOS：  service install | remove   安装或删除后台服务，开机自动启动
         service off | on           暂时关闭、再打开；关闭之后重新开机也不启动
";
fn help(text: &str) -> Outcome {
    print!("{text}");
    #[cfg(any(windows, target_os = "macos"))]
    print!("{SERVICE}");
    Ok(())
}
fn unknown(word: &str, role: Role) -> Outcome {
    Err(format!("没有这个命令：{word}。运行 {} help 查看用法", role.call()))
}

fn member(a: &mut Args, p: Paths, role: Role) -> Outcome {
    let s = &p.socket;
    let json = a.flag("--json");
    let ask = |v: Value| call(s, &v, |_| {});
    let set = |v: Value| -> Outcome {
        let r = ask(json!({ "cmd": "set", "prefs": v }))?;
        println!("{}", if r["restart"] == true { "已保存，重新启动服务后生效" } else { "已生效" });
        r["notes"].as_array().into_iter().flatten().for_each(|x| println!("注意：{}", text(x)));
        Ok(())
    };
    let prefs = || -> Result<Prefs, String> {
        let v = ask(json!({ "cmd": "prefs" }))?;
        serde_json::from_value(v["prefs"].clone()).map_err(|e| e.to_string())
    };
    match a.word().as_str() {
        "up" | "run" => {
            a.done()?;
            serve(&p, role)
        }
        "listen" => {
            let hosts = a.values("--host")?;
            let mut req = json!({ "cmd": "listen", "hosts": hosts, "pool": a.value("--pool")?, "name": a.value("--name")? });
            for k in ["port", "tcp", "tls"] {
                req[k] = a.number(&format!("--{k}"), 0u16)?.into();
            }
            req["minutes"] = a.number("--hours", 24u32)?.saturating_mul(60).into();
            if let Some(n) = a.value("--max")? {
                req["max"] = n.parse::<u32>().map_err(|_| format!("--max 应为数字：{n}"))?.into();
            }
            a.done()?;
            front(&p, role, move |s| {
                let v = call(s, &req, |_| {})?;
                if json {
                    println!("{v:#}");
                    return Ok(());
                }
                listening(&mut io::stdout(), &v).map_err(|e| e.to_string())
            })
        }
        "connect" => {
            let (hosts, name) = (a.values("--host")?, a.value("--name")?.unwrap_or_default());
            let code = a.word();
            a.done()?;
            let code = if code.is_empty() || code == "-" { ask_code()? } else { code };
            front(&p, role, move |s| {
                call(s, &json!({ "cmd": "join", "code": code, "name": name, "hosts": hosts }), |_| {})?;
                wait_join(s, "监听端")
            })
        }
        #[cfg(target_os = "macos")]
        "service" if a.list.first().is_some_and(|x| x == "on" || x == "off") => {
            let (cmd, done) = if a.word() == "on" { ("start", "已打开") } else { ("stop", "已关闭") };
            a.done()?;
            ask(json!({ "cmd": cmd })).map(|_| println!("{done}"))
        }
        #[cfg(any(windows, target_os = "macos"))]
        "service" => {
            let removed = a.list.first().is_some_and(|x| x == "remove");
            let state = p.state.clone();
            #[cfg(target_os = "macos")]
            let serve = switched;
            system_service(a, role, p, move |p| serve(p, role))?;
            if removed && role == Role::Member { client::clean(&state).map_err(|e| e.to_string()) } else { Ok(()) }
        }
        "clean" => {
            a.done()?;
            if ask(json!({ "cmd": "status" })).is_ok() {
                return Err("服务还在运行，不需要清理".into());
            }
            client::clean(&p.state).map_err(|e| e.to_string())
        }
        "join" => {
            let (name, labels) = (a.value("--name")?.unwrap_or_default(), a.values("--label")?);
            let mut code = a.word();
            a.done()?;
            if code.is_empty() || code == "-" {
                code = ask_code()?;
            }
            let mut r = json!({ "cmd": "join", "code": code, "name": name });
            if !labels.is_empty() {
                r["labels"] = labels.into();
            }
            ask(r)?;
            wait_join(s, "控制器")
        }
        "label" => match &a.rest()?[..] {
            [] => {
                let now = prefs()?.labels;
                println!("{}", if now.is_empty() { "没有附加域名".into() } else { now.join("\n") });
                Ok(())
            }
            [off] if off == "off" => set(json!({ "labels": [] })),
            all => set(json!({ "labels": all })),
        },
        "leave" => ask(json!({ "cmd": "leave" })).map(|_| println!("已离开网络")),
        "stop" => ask(json!({ "cmd": "stop" })).map(|_| println!("服务已停止")),
        "status" => {
            a.done()?;
            let v = ask(json!({ "cmd": "status" }))?;
            if json {
                println!("{v:#}");
                return Ok(());
            }
            status(&mut io::stdout(), &v).map_err(|e| e.to_string())
        }
        "test" => {
            let bulk = a.value("--bulk")?.unwrap_or_default();
            let secs = match bulk.trim_end_matches('s') {
                "" => 0,
                x => x.parse::<u16>().map_err(|_| "--bulk 应写成 10s 这样的时长".to_string())?,
            };
            let (up, down) = (a.flag("--up"), a.flag("--down"));
            let rate: u32 = a.number("--rate", 0)?;
            let node = a.next("要测试的成员")?;
            a.done()?;
            test(s, json, json!({ "cmd": "test", "node": node, "secs": secs, "kbps": rate.saturating_mul(1000), "up": up || !down, "down": down || !up }))
        }
        "debug" => {
            let minutes: u32 = a.number("--minutes", 0)?;
            let hide = match (a.flag("--hide-all"), a.flag("--hide")) {
                (true, _) => Hide::All,
                (_, true) => Hide::Public,
                _ => Hide::Nothing,
            };
            let file = a.word();
            a.done()?;
            debug(s, &file, minutes, hide)
        }
        "lan" => {
            let mut lans = prefs()?.lans;
            let op = a.word();
            let names = a.rest()?;
            let v = ask(json!({ "cmd": "status" }))?;
            if v["managed"] == true {
                return match op.as_str() {
                    "" | "list" => reaches(&mut io::stdout(), &v).map_err(|e| e.to_string()),
                    "use" | "drop" => set(json!({ "skip": skip(&v, prefs()?.skip, &names, op == "drop")? })),
                    _ => Err("用法：wwg lan [use <名称>… | drop <名称>…]，* 为全部".into()),
                };
            }
            match op.as_str() {
                "" | "list" => {
                    for m in v["members"].as_array().into_iter().flatten().filter(|m| m["routes"].as_array().is_some_and(|r| !r.is_empty())) {
                        println!("{:<20} {}  {}", text(&m["name"]), list(&m["routes"]), if list(&m["using"]).is_empty() { "未接入" } else { "已接入" });
                    }
                    return Ok(());
                }
                "use" => names.iter().for_each(|n| {
                    if !lans.contains(n) {
                        lans.push(n.clone());
                    }
                }),
                "drop" => {
                    for n in &names {
                        // 存下的是完整的编号；成员可能已经不在网络里了。
                        let id = ask(json!({ "cmd": "find", "node": n })).map_or(n.clone(), |v| text(&v["id"]));
                        let had = lans.len();
                        lans.retain(|x| x != n && *x != id && !(n.len() >= 8 && x.starts_with(n)));
                        if lans.len() == had {
                            return Err(format!("本来就没有接入：{n}"));
                        }
                    }
                }
                _ => return Err("用法：wwg lan [use <成员或网段>… | drop <成员或网段>…]".into()),
            }
            set(json!({ "lans": lans }))
        }
        "exit" => match a.word().as_str() {
            "" | "list" => {
                a.done()?;
                let v = ask(json!({ "cmd": "status" }))?;
                if json {
                    println!("{:#}", v["egress"]);
                    return Ok(());
                }
                exits(&mut io::stdout(), &v).map_err(|e| e.to_string())
            }
            "use" => {
                let ips = a.ips()?;
                let node = a.next("出口的成员名，或 auto")?;
                a.done()?;
                if ips.is_empty() {
                    return set(json!({ "exit": node }));
                }
                if node == "auto" {
                    return Err("借用地址时要写明向哪个成员借".into());
                }
                let id = text(&ask(json!({ "cmd": "find", "node": node }))?["id"]);
                // 写了 --ip，就以这次写的为准，之前从它那里借的其余地址一并归还。
                let mut borrow = prefs()?.borrow;
                borrow.retain(|_, via| *via != id);
                borrow.extend(ips.iter().map(|ip| (*ip, id.clone())));
                set(json!({ "exit": id, "borrow": borrow }))?;
                wait_loan(s, &ips)
            }
            "off" => {
                a.done()?;
                let mut p = prefs()?;
                p.borrow.retain(|_, via| *via != p.exit);
                let off = if ask(json!({ "cmd": "status" }))?["managed"] == true { "off" } else { "" };
                set(json!({ "exit": off, "borrow": p.borrow }))
            }
            "default" => {
                a.done()?;
                set(json!({ "exit": "" }))
            }
            op @ ("add" | "rm") => {
                let via = if op == "add" { a.value("--via")?.ok_or("缺少 --via <成员|direct>")? } else { String::new() };
                let ips = a.ips()?;
                let nets = a.rest()?;
                if !ips.is_empty() {
                    if !nets.is_empty() {
                        return Err("网段和 --ip 请分两次写".into());
                    }
                    let mut borrow = prefs()?.borrow;
                    if op == "add" {
                        borrow.extend(ips.iter().map(|ip| (*ip, via.clone())));
                    } else if let Some(ip) = ips.iter().find(|ip| borrow.remove(ip).is_none()) {
                        return Err(format!("本来就没有借用 {ip}"));
                    }
                    set(json!({ "borrow": borrow }))?;
                    return if op == "add" { wait_loan(s, &ips) } else { Ok(()) };
                }
                let nets = networks(&nets, io::stdin().lock())?;
                let mut table = prefs()?.exit_table;
                let had: usize = table.values().map(Vec::len).sum();
                table.values_mut().for_each(|x| x.retain(|n| !nets.contains(n)));
                if op == "add" {
                    table.entry(via).or_default().extend(&nets);
                } else if table.values().map(Vec::len).sum::<usize>() == had {
                    return Err("路由表里没有这些网段，用 wwg exit 查看".into());
                }
                set(json!({ "exit_table": table }))
            }
            // 监听端批准或撤销别的设备当出口。
            op @ ("approve" | "revoke") => {
                a.list.insert(0, op.into());
                manage(a, s, "exit", json)
            }
            _ => Err("用法：wwg exit [use <成员|auto> [--ip 地址]… | off | default | add <网段>… --via <成员|direct> | rm <网段>…]".into()),
        },
        "offer" => {
            let mut routes: Vec<Prefix> = vec![];
            for r in a.values("--route")? {
                routes.push(r.parse().map_err(|_| format!("网段不对：{r}"))?);
            }
            let (all, v4, relay) = (a.flag("--exit"), a.flag("--exit4"), a.flag("--relay"));
            let mut lend: Vec<Prefix> = vec![];
            for x in a.values("--ip")?.iter().flat_map(|x| x.split(',')) {
                lend.push(x.parse().map_err(|_| format!("地址不对：{x}"))?);
            }
            if a.word() != "off" && routes.is_empty() && !all && !v4 && !relay && lend.is_empty() {
                return Err("用法：wwg offer [--route 网段]… [--exit] [--relay] [--ip 地址]… | off".into());
            }
            a.done()?;
            let had = !lend.is_empty();
            set(json!({ "offer": { "routes": routes, "exit": { "v4": all || v4, "v6": all }, "relay": relay, "lend": lend } }))?;
            if !had {
                return Ok(());
            }
            let ok = |v: &Value| v["lend"].as_array().is_some_and(|x| !x.is_empty() && x.iter().all(|x| x["approved"] == true));
            let v = wait_until(s, ok)?;
            let ips = nets(&json!(lend));
            println!(
                "{}",
                if ok(&v) {
                    format!("{ips} 可以借出了。在要用它的设备上运行：wwg exit use {} --ip 地址", text(&v["me"]["name"]))
                } else if v["joined"] == true {
                    format!("{ips} 还在等管理员批准：wwg ctl lend approve {}", text(&v["me"]["name"]))
                } else {
                    format!("{ips} 会在加入网络之后借出")
                }
            );
            Ok(())
        }
        "carrier" => {
            if a.word() != "allow" {
                return Err("用法：wwg carrier allow <udp,tcp,tls>".into());
            }
            let list: Vec<String> = a.next("承载列表")?.split(',').map(str::to_string).collect();
            set(json!({ "carriers": list }))
        }
        "set" => {
            let v = ask(json!({ "cmd": "prefs" }))?;
            let pairs = a.rest()?;
            if pairs.is_empty() {
                println!("{:#}", v["prefs"]);
                return Ok(());
            }
            let mut new = json!({});
            for x in pairs {
                let (k, y) = x.split_once('=').ok_or_else(|| format!("应写成 键=值：{x}"))?;
                if v["prefs"].get(k).is_none() {
                    return Err(format!("没有这项设置：{k}"));
                }
                // 数字、布尔值和列表按 JSON 解析，其余当作文字。
                new[k] = if v["prefs"][k].is_string() { y.into() } else { serde_json::from_str(y).map_err(|_| format!("{k} 的值不对：{y}"))? };
            }
            set(new)
        }
        "version" | "--version" | "-V" => version(),
        "upgrade" => crate::installer::upgrade(std::mem::take(&mut a.list)),
        "uninstall" => crate::installer::uninstall(std::mem::take(&mut a.list), (role == Role::Relay).then_some("relay")),
        "" | "help" | "--help" | "-h" => help(if role == Role::Relay { RELAY } else { HELP }),
        x => admin(a, s, x, json).unwrap_or_else(|| unknown(x, role)),
    }
}

/// 运行成员或中继，直到收到终止信号或 stop 命令。
fn serve(p: &Paths, role: Role) -> Outcome {
    let (fail, headless) = (|e: io::Error| format!("启动失败：{e}"), role == Role::Relay);
    if headless {
        // 专门的中继：启动时就宣告这项能力。
        let d = crate::files::Dir::open(&p.state).map_err(fail)?;
        let mut prefs = d.prefs().map_err(fail)?;
        prefs.offer.relay = true;
        d.save_prefs(&prefs).map_err(fail)?;
    }
    let n = client::Node::new(client::Options { state: p.state.clone(), socket: p.socket.clone(), headless, app: None }).map_err(fail)?;
    service::catch(n.waker());
    service::notify("READY=1");
    n.run(service::stopping).map_err(|e| e.to_string())
}

/// 由 launchd 看护的成员或中继，可以关闭和再打开，不用管理员密码。关闭时只留一个等着被叫醒的线程，不碰本机的网络。
#[cfg(target_os = "macos")]
fn switched(p: &Paths, role: Role) -> Outcome {
    use std::os::unix::process::CommandExt;
    let off = crate::files::Dir::open(&p.state).map_err(|e| format!("启动失败：{e}"))?;
    const FILE: &str = "off";
    if off.read(FILE).is_ok_and(|x| x.is_some()) {
        crate::api::rest(&p.socket).map_err(|e| format!("启动失败：{e}"))?;
        off.remove(FILE);
    }
    serve(p, role)?;
    if service::stopping() {
        return Ok(());
    }
    off.write(FILE, b"").map_err(|e| e.to_string())?;
    // 重新运行自己，就和刚开机一样，什么都不留在内存里。
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    Err(std::process::Command::new(me).args(std::env::args_os().skip(1)).exec().to_string())
}

/// 后台服务在运行就交给它；没有运行就在前台运行它，同时执行 work。work 失败时服务也停下。
fn front(p: &Paths, role: Role, work: impl FnOnce(&Path) -> Outcome + Send + 'static) -> Outcome {
    let status = json!({ "cmd": "status" });
    match call(&p.socket, &status, |_| {}) {
        Ok(_) => return work(&p.socket),
        Err(e) if e.contains("没有权限") => return Err(e),
        Err(_) => {}
    }
    let (socket, up) = (p.socket.clone(), std::time::Instant::now());
    let w = std::thread::spawn(move || {
        while call(&socket, &status, |_| {}).is_err() && up.elapsed().as_secs() < 30 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        match work(&socket) {
            Err(e) if !e.contains(RETRYING) => {
                let _ = call(&socket, &json!({ "cmd": "stop" }), |_| {});
                return Err(e);
            }
            Err(e) => eprintln!("{e}"),
            Ok(()) => {}
        }
        println!("正在前台运行，按 Ctrl-C 停止。以后用 {} up 或系统服务启动，会自动恢复连接", role.call());
        Ok(())
    });
    serve(p, role)?;
    // 被 Ctrl-C 打断时 work 可能还没有做完，不必等它。
    if w.is_finished() { w.join().unwrap_or(Ok(())) } else { Ok(()) }
}
/// 监听端准备好了：加入码，以及要放行的端口。
fn listening(o: &mut impl Write, v: &Value) -> io::Result<()> {
    let ports = [("UDP", "port"), ("TCP", "tcp"), ("TCP（TLS）", "tls")].map(|(name, k)| (name, v[k].as_u64().unwrap_or(0)));
    let ports: Vec<String> = ports.iter().filter(|x| x.1 != 0).map(|x| format!("{} {}", x.0, x.1)).collect();
    writeln!(o, "监听端已就绪，本机地址 {}\n请在防火墙放行 {}\n", list(&v["addrs"]), ports.join("、"))?;
    if v["public"] != true {
        writeln!(o, "注意：没有找到能从外网连过来的地址，加入码里只有 {}。", list(&v["at"]))?;
        writeln!(o, "对方不在同一个局域网时，请用 --host 写明本机的公网地址或域名，再运行一次\n")?;
    }
    let c = &v["code"];
    writeln!(o, "在对方设备上运行：\n\n  wwg connect {}\n", text(&c["code"]))?;
    let times =
        if c["once"] == true { "只能用一次。再接一台设备，请再运行一次 wwg listen".into() } else { format!("最多用 {} 次", c["max"]) };
    let hours = (c["expires"].as_u64().unwrap_or(0) * 1000).saturating_sub(wwg_base::unix_ms() + 60_000).div_ceil(3_600_000);
    writeln!(o, "加入码 {hours} 小时内有效，{times}")
}

#[cfg(any(windows, target_os = "macos"))]
fn system_service(a: &mut Args, role: Role, p: Paths, work: impl Fn(&Paths) -> Outcome + Send + Sync + 'static) -> Outcome {
    #[cfg(target_os = "macos")]
    use service::mac as sys;
    #[cfg(windows)]
    use service::windows as sys;
    let op = a.word();
    a.done()?;
    match op.as_str() {
        "install" => {
            let own = [format!("--state={}", p.state.display()), format!("--socket={}", p.socket.display())];
            let args: Vec<String> = role.call().split(' ').skip(1).chain(["service", "run"]).map(String::from).chain(own).collect();
            let exe = sys::install(role.name(), &args)?;
            #[cfg(target_os = "macos")]
            let log = sys::log(role.name());
            #[cfg(windows)]
            let log = p.state.join("log.txt");
            println!("服务已安装并启动，开机自动运行。程序在 {}，日志在 {}", exe.display(), log.display());
            Ok(())
        }
        "remove" => {
            sys::remove(role.name())?;
            println!("服务已删除。本机的身份和设置还在 {}", p.state.display());
            Ok(())
        }
        "run" => sys::run(role.name(), &p.state.clone(), move || work(&p)),
        _ => Err(format!("用法：{} service install | remove", role.call())),
    }
}

/// 命令行上的网段；写 - 时从 input 读，每行一个，# 之后是注释。
fn networks(list: &[String], input: impl BufRead) -> Result<BTreeSet<Prefix>, String> {
    let mut out = BTreeSet::new();
    let mut add = |s: &str| s.parse().map(|p: Prefix| out.insert(p)).map_err(|e| e.to_string());
    if list.iter().any(|x| x == "-") {
        for line in input.lines() {
            let line = line.map_err(|e| format!("读不到网段：{e}"))?;
            let s = line.split('#').next().unwrap_or("").trim();
            if !s.is_empty() {
                add(s)?;
            }
        }
    }
    list.iter().filter(|x| *x != "-").try_for_each(|x| add(x).map(drop))?;
    if out.is_empty() { Err("缺少网段".into()) } else { Ok(out) }
}
fn ask_code() -> Result<String, String> {
    let input = io::stdin();
    let ask = input.is_terminal();
    read_code(input.lock(), ask)
}
/// 从标准输入读加入码。在终端上只读一行，否则读到结尾。
fn read_code(input: impl BufRead, ask: bool) -> Result<String, String> {
    let (mut input, mut s) = (input.take(1 << 18), String::new());
    if ask {
        eprint!("请粘贴加入码，然后按回车：");
        input.read_line(&mut s)
    } else {
        input.read_to_string(&mut s)
    }
    .map_err(|e| format!("读不到加入码：{e}"))?;
    if s.trim().is_empty() { Err("缺少加入码".into()) } else { Ok(s.trim().into()) }
}
/// 本机编号的前几位，与 `wwg ctl pending` 列出的一样长，供管理员核对：设备名是自己报的，谁都可以冒用。
fn own_id(v: &Value) -> String {
    text(&v["id"]).chars().take(ctl::SHORT).collect()
}
/// 加入的结果，还没有结果时为空。
fn joined(v: &Value) -> Option<Result<String, String>> {
    let state = text(&v["state"]);
    if v["joined"] == true && !v["me"].is_null() {
        let (net, me) = (text(&v["network"]), &v["me"]);
        return Some(Ok(format!("已加入网络 {net}，本机名称 {}，编号 {}，地址 {}", text(&me["name"]), own_id(v), list(&me["addrs"]))));
    }
    if state.starts_with("加入被拒绝") || state.starts_with("未加入") {
        return Some(Err(format!("{state}\n没有加入")));
    }
    let hint = "请把编号告诉管理员核对。批准之后自动生效，可以用 wwg status 查看";
    state.starts_with("等待管理员").then(|| Ok(format!("{state}\n本机编号 {}\n{hint}", own_id(v))))
}
const RETRYING: &str = "服务会继续重试，可以用 wwg status 查看";
/// 等到有结果。who 是对方在用户眼里的称呼。
fn wait_join(s: &Path, who: &str) -> Outcome {
    let mut last = String::new();
    for _ in 0..600 {
        let v = call(s, &json!({ "cmd": "status" }), |_| {})?;
        if let Some(r) = joined(&v) {
            return r.map(|what| println!("{what}"));
        }
        let state = text(&v["state"]);
        if state != last {
            println!("{}", state.replace("控制器", who));
            last = state;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(format!("{who}一直没有回应。请检查对方是否在运行、防火墙有没有放行它的端口。{RETRYING}"))
}

/// 设置刚改过，等它在网络里生效，最多三秒。
fn wait_until(s: &Path, ok: impl Fn(&Value) -> bool) -> Result<Value, String> {
    let up = std::time::Instant::now();
    loop {
        let v = call(s, &json!({ "cmd": "status" }), |_| {})?;
        if ok(&v) || v["joined"] != true || up.elapsed().as_secs() >= 3 {
            return Ok(v);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
/// 等借用的地址能用，再说明结果。
fn wait_loan(s: &Path, ips: &[IpAddr]) -> Outcome {
    let find = |v: &Value, ip: &IpAddr| v["borrow"].as_array().and_then(|x| x.iter().find(|x| x["ip"] == ip.to_string()).cloned()).unwrap_or_default();
    let v = wait_until(s, |v| ips.iter().all(|ip| find(v, ip)["active"] == true))?;
    for ip in ips {
        let x = find(&v, ip);
        if x["active"] == true {
            println!("{ip} 已经配在本机上，经 {} 收发", text(&x["via"]));
        } else {
            println!("{ip} 还不能用：{}。可用之后自动生效", text(&x["why"]));
        }
    }
    Ok(())
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => wwg_control::plain(s),
        Value::Null => String::new(),
        v => v.to_string(),
    }
}
fn list(v: &Value) -> String {
    v.as_array().map(|a| a.iter().map(text).collect::<Vec<_>>().join("、")).unwrap_or_default()
}
/// 单个地址不带前缀长度。
fn bare(p: &str) -> &str {
    p.strip_suffix("/32").or(p.strip_suffix("/128")).unwrap_or(p)
}
fn nets(v: &Value) -> String {
    v.as_array().map(|a| a.iter().map(|x| bare(&text(x)).to_string()).collect::<Vec<_>>().join("、")).unwrap_or_default()
}
/// 出口能转发哪些地址族。
fn families(e: &Value) -> &'static str {
    match (e["v4"] == true, e["v6"] == true) {
        (true, true) => "IPv4、IPv6",
        (true, false) => "仅 IPv4",
        (false, true) => "仅 IPv6",
        _ => "",
    }
}
/// 正在用的出口、自定义路由表、可以选用的出口。
fn exits(o: &mut impl Write, v: &Value) -> io::Result<()> {
    let e = &v["egress"];
    let (g, lost) = (&e["global"], if e["fallback"] == true { "改走本地网络" } else { "已阻断" });
    if g.is_null() {
        writeln!(o, "全局出口  没有使用")?;
    } else {
        let name = text(&g["name"]);
        let how = if name.is_empty() {
            format!("找不到指定的出口，流量{lost}")
        } else if g["online"] != true {
            format!("{name}，离线，流量{lost}")
        } else {
            let other = [("v4", "IPv4"), ("v6", "IPv6")].into_iter().filter(|x| g[x.0] != true).map(|x| format!("，不支持 {}，{lost}", x.1));
            format!("{name}，在线{}", other.collect::<String>())
        };
        writeln!(o, "全局出口  {how}")?;
        if !list(&g["from"]).is_empty() {
            writeln!(o, "来源地址  {}", list(&g["from"]))?;
        }
        let dns = if g["own_dns"] == true { format!("由 {name} 解析") } else { list(&e["dns"]) };
        writeln!(o, "域名解析  {}", if dns.is_empty() { "本机原来的服务器" } else { &dns })?;
    }
    let table = e["table"].as_array().cloned().unwrap_or_default();
    if !table.is_empty() {
        writeln!(o, "\n自定义路由表")?;
    }
    for x in table {
        let (nets, via, why) = (x["nets"].as_array().cloned().unwrap_or_default(), text(&x["via"]), text(&x["blocked"]));
        let via = if via == DIRECT { "直连".into() } else { format!("经 {via}") };
        let why = if why.is_empty() { why } else { format!("，{why}，{}", if e["fallback"] == true { "按没有这一项处理" } else { "已阻断" }) };
        // 成千上万个网段时只列个数，全部内容用 --json 看。
        if nets.len() > 20 {
            writeln!(o, "  {} 个网段  {via}{why}", nets.len())?;
        } else {
            nets.iter().try_for_each(|n| writeln!(o, "  {:<20} {via}{why}", text(n)))?;
        }
    }
    let items = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    if !items("borrow").is_empty() {
        writeln!(o, "\n借用的地址")?;
    }
    for x in items("borrow") {
        let why = text(&x["why"]);
        let how = if why.is_empty() { "正在使用".into() } else { why };
        writeln!(o, "  {:<20} 向 {} 借，{how}", text(&x["ip"]), text(&x["via"]))?;
    }
    if !items("lend").is_empty() {
        writeln!(o, "\n借出的地址")?;
    }
    for x in items("lend") {
        let to: Vec<String> = x["used"].as_array().into_iter().flatten().map(|u| format!("{} 正在用 {}", text(&u["to"]), text(&u["ip"]))).collect();
        let how = if x["approved"] != true {
            "还没有获准".into()
        } else if to.is_empty() {
            "没有人在用".into()
        } else {
            to.join("，")
        };
        writeln!(o, "  {:<20} {how}", bare(&text(&x["net"])))?;
    }
    if v["managed"] == true {
        writeln!(o, "\n可以使用的出口")?;
        for x in items("exits") {
            let auto = if x["auto"] == true { "，网络指定自动使用" } else { "" };
            let state = if x["online"] == true { "在线" } else { "离线" };
            writeln!(o, "  {:<20} {state}  由 {} 转发{auto}", text(&x["name"]), list(&x["routers"]))?;
        }
        return if items("exits").is_empty() { writeln!(o, "  没有，或者策略不允许本机使用") } else { Ok(()) };
    }
    let able: Vec<Value> = items("members").into_iter().filter(|m| !(families(&m["exit"]).is_empty() && list(&m["lend"]).is_empty())).collect();
    if able.is_empty() {
        return writeln!(o, "\n网络里还没有可以使用的出口");
    }
    writeln!(o, "\n可以使用的出口")?;
    for m in able {
        let lend = nets(&m["lend"]);
        let what = [families(&m["exit"]).to_string(), if lend.is_empty() { lend } else { format!("可以借用地址 {lend}") }];
        let what = what.iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join("，");
        writeln!(o, "  {:<20} {what}  {}", text(&m["name"]), if m["online"] == true { "在线" } else { "离线" })?;
    }
    Ok(())
}
/// 控制台安排的内网。
fn reaches(o: &mut impl Write, v: &Value) -> io::Result<()> {
    let all = v["reach"].as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        return writeln!(o, "没有可以接入的内网，或者策略不允许本机访问");
    }
    all.iter().try_for_each(|x| {
        let how = match (x["used"] == true, text(&x["via"])) {
            (false, _) => "没有接入".into(),
            (_, via) if via.is_empty() => format!("{} 都不在线", list(&x["routers"])),
            (_, via) => format!("已接入，经 {via}"),
        };
        writeln!(o, "{:<20} {:<24} {how}", text(&x["name"]), list(&x["to"]))
    })
}
/// 不要的内网。单独要回一个而原来是全部都不要时，把其余的逐个列出。
fn skip(v: &Value, old: Vec<String>, names: &[String], drop: bool) -> Result<Vec<String>, String> {
    let all: Vec<(String, String)> = v["reach"].as_array().into_iter().flatten().map(|x| (text(&x["id"]), text(&x["name"]))).collect();
    if names.is_empty() {
        return Err("缺少内网的名称，用 wwg lan 查看".into());
    }
    if names.iter().any(|n| n == "*") {
        return Ok(if drop { vec!["*".into()] } else { vec![] });
    }
    let mut out: BTreeSet<String> = if old.iter().any(|x| x == "*") { all.iter().map(|x| x.0.clone()).collect() } else { old.into_iter().collect() };
    for n in names {
        let hits: Vec<_> = all.iter().filter(|x| x.0 == *n || x.1 == *n).collect();
        if hits.is_empty() && !out.contains(n) {
            return Err(format!("没有这个内网：{n}"));
        }
        for (id, name) in hits {
            if drop {
                out.insert(id.clone());
            } else {
                out.remove(id);
                out.remove(name);
            }
        }
        if !drop {
            out.remove(n);
        }
    }
    Ok(out.into_iter().collect())
}
/// 一条链路的简短说明。
fn way(link: &Value) -> String {
    if link.is_null() {
        return "没有会话".into();
    }
    let paths = link["paths"].as_array().cloned().unwrap_or_default();
    let Some(p) = paths.iter().find(|p| p["active"] == true && p["dead"] == false).or(paths.first()) else { return "正在连接".into() };
    let how = if p["relay"] == true { "中继" } else { "直连" };
    let n = link["active"].as_u64().unwrap_or(1);
    let many = if n > 1 { format!(" ×{n}") } else { String::new() };
    let fec = if link["fec"] == true { format!("，纠错 {}%", link["rho"]) } else { String::new() };
    format!("{how}（{}{many}）{} ms{fec}  {}", text(&p["kind"]).to_uppercase(), link["srtt_ms"], text(&p["to"]))
}
fn status(o: &mut impl Write, v: &Value) -> io::Result<()> {
    let state = text(&v["state"]);
    writeln!(o, "状态      {}", if text(&v["control"]["name"]).is_empty() { state } else { state.replace("控制器", "监听端") })?;
    writeln!(o, "本机编号  {}", own_id(v))?;
    if v["joined"] == true {
        writeln!(o, "网络      {}", text(&v["network"]))?;
        writeln!(o, "本机      {}  {}", text(&v["me"]["name"]), list(&v["me"]["addrs"]))?;
        let nat = match text(&v["nat"]).as_str() {
            "open" => "没有 NAT",
            "cone" => "NAT1–3",
            "symmetric" => "NAT4",
            _ => "未知",
        };
        writeln!(o, "外部地址  {}  {nat}", text(&v["public"]))?;
        let (l, name) = (&v["listen"], text(&v["control"]["name"]));
        if !l.is_null() {
            writeln!(o, "监听端    本机，UDP 端口 {}", l["port"])?;
        } else if !name.is_empty() {
            writeln!(o, "监听端    {name}  {}", way(&v["control"]["link"]))?;
        } else {
            writeln!(o, "控制器    {}", way(&v["control"]["link"]))?;
        }
        if !v["exit"].is_null() {
            writeln!(o, "出口      {}", text(&v["exit"]))?;
        }
        for x in v["borrow"].as_array().into_iter().flatten() {
            let why = text(&x["why"]);
            writeln!(o, "借用地址  {}，向 {} 借{}", text(&x["ip"]), text(&x["via"]), if why.is_empty() { why } else { format!("，还不能用：{why}") })?;
        }
        for u in v["lend"].as_array().into_iter().flatten().flat_map(|x| x["used"].as_array().cloned().unwrap_or_default()) {
            writeln!(o, "借出地址  {}，{} 正在用", text(&u["ip"]), text(&u["to"]))?;
        }
        let many: usize = v["egress"]["table"].as_array().into_iter().flatten().filter_map(|x| Some(x["nets"].as_array()?.len())).sum();
        if many > 0 {
            writeln!(o, "路由表    {many} 个网段另有安排，用 wwg exit 查看")?;
        }
        writeln!(o)?;
        for m in v["members"].as_array().into_iter().flatten() {
            let mut tags = vec![];
            if m["exit"]["v4"] == true || m["exit"]["v6"] == true {
                tags.push("出口".to_string());
            }
            if m["relay"] == true {
                tags.push("中继".into());
            }
            if !list(&m["routes"]).is_empty() {
                tags.push(format!("内网 {}", list(&m["routes"])));
            }
            if !list(&m["lend"]).is_empty() {
                tags.push(format!("可借地址 {}", nets(&m["lend"])));
            }
            let online = if m["online"] == true { "在线" } else { "离线" };
            writeln!(o, "{:<18} {:<16} {online}  {}  {}", text(&m["name"]), text(&m["addrs"][0]), way(&m["link"]), tags.join("，"))?;
        }
    }
    if v["logged"] == true {
        writeln!(o, "流量记录  已由管理员打开：本机与其他成员之间有过哪些连接会报给控制台，经出口上网的不记")?;
    }
    for p in v["idle"].as_array().into_iter().flatten() {
        writeln!(o, "注意      网络的规定要求运行 {}，现在没有在运行，因此有的地方不能访问", text(p))?;
    }
    if v["uncertified"].is_string() {
        writeln!(o, "注意      控制台要求出示证书，{} 里没有合适的证书和私钥", text(&v["uncertified"]))?;
    }
    if v["refused"].as_array().is_some_and(|a| !a.is_empty()) {
        writeln!(o, "注意      附加的域名没有生效：{}。要用准许附加域名的安装密钥加入", list(&v["refused"]))?;
    }
    for w in v["warnings"].as_array().into_iter().flatten() {
        writeln!(o, "注意      {}", text(w))?;
    }
    Ok(())
}

fn debug(s: &Path, file: &str, minutes: u32, hide: Hide) -> Outcome {
    if minutes > MINUTES {
        return Err(format!("--minutes 最多 {MINUTES}"));
    }
    let stamp: String = crate::logs::stamp().chars().take(19).filter(|c| c.is_ascii_digit()).collect();
    let path = if file.is_empty() { format!("wwg-debug-{stamp}.zip") } else { file.into() };
    // 先建好文件，免得等了几分钟才发现写不了。
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&path).map_err(|e| format!("不能新建 {path}：{e}"))?;
    let (shown, mut all) = (io::stderr().is_terminal(), vec![]);
    let r = call(s, &json!({ "cmd": "debug", "minutes": minutes, "hide": hide }), |v| match serde_json::from_value::<Piece>(v.clone()) {
        Ok(p) if !p.data.is_empty() => all.extend(p.data),
        _ if shown => eprint!("\r正在记录，还剩 {} 秒   ", v["left"]),
        _ => {}
    });
    if shown && minutes > 0 {
        eprint!("\r                              \r");
    }
    if let Err(e) = r.map(drop).and_then(|()| f.write_all(&all).map_err(|e| format!("写 {path} 失败：{e}"))) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    println!("已写到 {path}，{} KB。发给别人之前请先看一遍里面的内容", all.len().div_ceil(1024));
    Ok(())
}

fn test(s: &Path, json: bool, req: Value) -> Outcome {
    let mut tries = 0;
    let r = loop {
        let r = call(s, &req, |v| {
            if !json && (v["phase"] == "up" || v["phase"] == "down") {
                eprint!("\r{}  {} Mbps        ", if v["phase"] == "up" { "上行" } else { "下行" }, v["mbps"]);
            }
        });
        match r {
            // 平时不保持会话，第一次要先连上。
            Err(e) if e.contains("正在连接") && tries < 40 => tries += 1,
            r => break r?,
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    if json {
        println!("{:#}", r["report"]);
        return Ok(());
    }
    eprint!("\r                              \r");
    let r: Report = serde_json::from_value(r["report"].clone()).map_err(|e| e.to_string())?;
    let l = &r.link;
    let delay = |name: &str, d: &Delay| {
        println!("{name}  最小 {}  平均 {}  P99 {} ms   抖动 {} ms   探测 {}，无回音 {}", d.min, d.mean, d.p99, d.jitter, d.sent, d.lost)
    };
    println!("路径      {}", way(l));
    let cipher = if l["cipher"] == "chacha" { "ChaCha20-Poly1305" } else { "AES-256-GCM" };
    println!("加密      ML-KEM-768 / ML-DSA-65 / {cipher}");
    let p = &l["paths"][0];
    println!("路径 MTU  {}   内层 {}", p["mtu"], p["inner"]);
    delay("空载延迟", &r.idle);
    for (name, w) in [("上行", &r.up), ("下行", &r.down)] {
        let Some(Way { rate, loss, after_fec, residual, repair, rtx, dropped, delay: d, paths }) = w else { continue };
        println!("{name}      {rate} Mbps   承载 {paths} 条");
        println!("          原始丢包 {loss}%   纠错后 {after_fec}%   重传后 {residual}%");
        println!("          冗余 {repair}%   重传 {rtx}%   本机排队丢弃 {dropped}%");
        delay("  满载延迟", d);
    }
    Ok(())
}

// ---------------------------------------------------------------- 控制器

const CTL: &str = "\
用法：wwg ctl <命令>

  init --host 域名或地址… [--name 网络名] [--pool 网段] [--udp 端口] [--tcp 端口] [--tls 端口]
       [--cert 证书 --key 私钥] [--no-relay] [--quota Mbps]
                                    建立网络。端口默认随机
  up                                在前台运行控制器（通常由系统服务管理器启动）
  code [--hours N] [--once | --max N] [--auto] [--tag 标签]… [--note 说明]
                                    新的加入码；--auto 免批准；--max 最多用几次，默认 50，0 为不限
  codes | drop-code <编号>
  members | pending
  approve <设备> [--name 名称] | reject <设备>
  route approve <成员> [网段…] | route revoke <成员> <网段>…
  exit approve|revoke <成员>   |   relay approve|revoke <成员>
  lend approve <成员> [地址…] | lend revoke <成员> <地址>…
                                    准许成员借出或借用公网 IP；借出的和借用的都要批准，不写地址就是它现在要的全部
  bridge approve|revoke <成员>      准许该成员登记它桥接的设备（IP 和 MAC）
  kick <成员>… | rename <成员> <名称> | ip <成员> <地址> | tags <成员> [标签…]
  settings [键=值]…                 查看或修改网络设置
  rotate                            立即更换网络密钥
  stats                             中继的转发情况
  web                               网页控制台的网址；第一次打开时连同建立码一起给出
  web on [地址:端口] [--domain 域名]… [--cert 证书 --key 私钥] [--proxied] | web off
                                    开启或关闭网页，默认只在 127.0.0.1:9180。对外监听时自动用 HTTPS；
                                    前面有自己的反向代理时加 --proxied
  web password <邮箱>               忘了网页的密码时重设，两步验证一并关闭
  web geo [update [--cities] | use <文件>]
                                    按国家和城市限制设备要用的数据库：查看、从 db-ip.com 下载、用自己的 .mmdb 文件

通用选项：--state 目录   --socket 路径
";

fn serve_ctl(p: &Paths) -> Outcome {
    let c = ctl::Ctl::new(p.state.clone(), p.socket.clone()).map_err(|e| format!("启动失败：{e}"))?;
    service::catch(c.waker());
    service::notify("READY=1");
    c.run(service::stopping).map_err(|e| e.to_string())
}
fn controller(a: &mut Args, p: Paths) -> Outcome {
    let json = a.flag("--json");
    let word = a.word();
    match word.as_str() {
        "init" => {
            let hosts = a.values("--host")?;
            if hosts.is_empty() {
                return Err("请用 --host 写明控制器的域名或公网地址，成员要靠它找到控制器".into());
            }
            let mut s = Settings::default();
            if let Some(n) = a.value("--name")? {
                s.name = n;
            }
            if let Some(n) = a.value("--pool")? {
                s.pool = Some(n.parse().map_err(|_| format!("网段不对：{n}"))?);
            }
            let mut ports = ctl::Ports::default();
            ports.udp = a.number("--udp", ports.udp)?;
            ports.tcp = a.number("--tcp", 0)?;
            ports.tls = a.number("--tls", 0)?;
            ports.relay = !a.flag("--no-relay");
            ports.quota = a.number("--quota", 0)?;
            ports.cert = match (a.value("--cert")?, a.value("--key")?) {
                (None, None) => None,
                (Some(c), Some(k)) => Some((c.into(), k.into())),
                _ => return Err("--cert 和 --key 要一起给出".into()),
            };
            a.done()?;
            let open = format!("UDP {}、{}、{}", ports.udp, ports.reflect[0], ports.reflect[1]);
            let open = [("TCP", ports.tcp), ("TCP（TLS）", ports.tls)].iter().filter(|x| x.1 != 0).fold(open, |s, x| format!("{s}，{} {}", x.0, x.1));
            ctl::init(&p.state, &hosts, s, ports)?;
            println!(
                "网络已建立，资料在 {}\n请在防火墙放行：{open}\n接下来运行 wwg ctl up，再用 wwg ctl code 取得加入码，或者用 wwg ctl web 查看网页控制台的网址",
                p.state.display()
            );
            Ok(())
        }
        "up" | "run" => {
            a.done()?;
            serve_ctl(&p)
        }
        #[cfg(any(windows, target_os = "macos"))]
        "service" => system_service(a, Role::Ctl, p, serve_ctl),
        "web" => web(a, &p),
        "uninstall" => crate::installer::uninstall(std::mem::take(&mut a.list), Some("ctl")),
        "version" | "--version" | "-V" => version(),
        "" | "help" | "--help" | "-h" => help(CTL),
        x => admin(a, &p.socket, x, json).unwrap_or_else(|| unknown(x, Role::Ctl)),
    }
}

/// 管理网络的命令，控制器和双端直连的监听端通用。不是这些命令时返回空。
fn admin(a: &mut Args, socket: &Path, word: &str, json: bool) -> Option<Outcome> {
    const WORDS: [&str; 20] = [
        "code",
        "codes",
        "drop-code",
        "members",
        "pending",
        "approve",
        "reject",
        "route",
        "exit",
        "relay",
        "lend",
        "bridge",
        "kick",
        "revoke",
        "rename",
        "ip",
        "tags",
        "rotate",
        "settings",
        "stats",
    ];
    WORDS.contains(&word).then(|| manage(a, socket, word, json))
}
fn manage(a: &mut Args, socket: &Path, word: &str, json: bool) -> Outcome {
    let ask = |c: Command| -> Result<Reply, String> {
        let v = call(socket, &serde_json::to_value(c).expect("命令总能写成 JSON"), |_| {})?;
        serde_json::from_value(v).map_err(|e| format!("应答不合格式：{e}"))
    };
    let run = |c: Command| -> Outcome {
        let r = ask(c)?;
        if json {
            println!("{:#}", serde_json::to_value(&r).expect("应答总能写成 JSON"));
            return Ok(());
        }
        show(r)
    };
    match word {
        "code" => {
            let minutes = a.number("--hours", 24u32)?.saturating_mul(60);
            let max = a.value("--max")?.map(|n| n.parse().map_err(|_| format!("--max 应为数字：{n}"))).transpose()?;
            let c = Command::NewCode {
                minutes,
                once: a.flag("--once"),
                max,
                approve: a.flag("--auto"),
                tags: a.values("--tag")?,
                note: a.value("--note")?.unwrap_or_default(),
            };
            a.done()?;
            run(c)
        }
        "codes" => run(Command::Codes),
        "drop-code" => {
            let id = a.next("加入码的编号")?;
            run(Command::DropCode { id: id.parse().map_err(|_| format!("编号应为数字：{id}"))? })
        }
        "members" => run(Command::Members),
        "pending" => run(Command::Pending),
        "approve" => {
            let name = a.value("--name")?;
            run(Command::Approve { node: a.next("设备")?, name })
        }
        "reject" => run(Command::Reject { node: a.next("设备")? }),
        "route" | "exit" | "relay" | "lend" | "bridge" => {
            let op = a.word();
            let node = a.next("成员")?;
            let mut grant = Grant { exit: word == "exit", relay: word == "relay", bridge: word == "bridge", ..Default::default() };
            let list = if word == "lend" { &mut grant.ips } else { &mut grant.routes };
            for r in if ["route", "lend"].contains(&word) { a.rest()? } else { vec![] } {
                list.push(r.parse().map_err(|_| format!("网段或地址不对：{r}"))?);
            }
            let none = list.is_empty();
            match op.as_str() {
                // 没写网段就是它宣告的全部。
                "approve" if word == "route" && none => run(Command::GrantRoutes { node }),
                "approve" if word == "lend" && none => run(Command::GrantIps { node }),
                "revoke" if ["route", "lend"].contains(&word) && none => Err("请写明要撤销的网段或地址".into()),
                "approve" => run(Command::Grant { node, grant }),
                "revoke" => run(Command::Revoke { node, grant }),
                _ => Err(format!("用法：{word} approve|revoke <成员>")),
            }
        }
        "kick" | "revoke" => run(Command::Kick { nodes: a.rest()? }),
        "rename" => run(Command::Rename { node: a.next("成员")?, name: a.next("新名称")? }),
        "ip" => {
            let (node, ip) = (a.next("成员")?, a.next("地址")?);
            run(Command::SetIp { node, ip4: ip.parse().map_err(|_| format!("地址不对：{ip}"))? })
        }
        "tags" => run(Command::SetTags { node: a.next("成员")?, tags: a.rest()? }),
        "rotate" => run(Command::Rotate),
        "settings" => {
            let Reply::Settings { settings } = ask(Command::Settings)? else { return Err("应答不对".into()) };
            let pairs = a.rest()?;
            if pairs.is_empty() {
                println!("{:#}", serde_json::to_value(settings).expect("设置总能写成 JSON"));
                return Ok(());
            }
            let mut v = serde_json::to_value(settings).expect("设置总能写成 JSON");
            for x in pairs {
                let (k, y) = x.split_once('=').ok_or_else(|| format!("应写成 键=值：{x}"))?;
                let old = v.get(k).ok_or_else(|| format!("没有这项设置：{k}"))?;
                v[k] = if old.is_string() { y.into() } else { serde_json::from_str(y).unwrap_or_else(|_| y.into()) };
            }
            run(Command::Configure { settings: serde_json::from_value(v).map_err(|e| format!("设置不对：{e}"))? })
        }
        "stats" => {
            let v = call(socket, &json!({ "cmd": "relay" }), |_| {})?;
            println!("电路 {} 条，已转发 {} 个包、{} 字节，丢弃 {} 个包", v["circuits"], v["packets"], v["bytes"], v["dropped"]);
            if let Some(why) = v["unsaved"].as_str() {
                println!("注意：状态写不进磁盘（{why}），暂时不接纳新成员，也不接受管理改动");
            }
            Ok(())
        }
        _ => Err(format!("没有这个命令：{word}")),
    }
}

fn web(a: &mut Args, p: &Paths) -> Outcome {
    match a.word().as_str() {
        "" => {
            let v = call(&p.socket, &json!({ "cmd": "web" }), |_| {})?;
            let Some(url) = v["url"].as_str() else { return Err(text(&v["why"])) };
            match v["setup_code"].as_str() {
                Some(c) => println!("第一次使用，请打开下面的网址建立管理员。建立码 {c} 已经在网址里。\n{url}setup#code={c}"),
                None => println!("{url}"),
            }
            if let Some(at) = url.strip_prefix("http://").map(|u| u.trim_end_matches('/')) {
                let port = at.rsplit(':').next().unwrap_or("");
                println!(
                    "它只在这台机器上能打开。要从别的电脑使用，可以先在那台电脑上运行 ssh -L {port}:{at} 用户@本机，再打开同一个网址；或者用 wwg ctl web on 0.0.0.0:{port} 对外提供 HTTPS。"
                );
            }
            Ok(())
        }
        "password" => {
            let mail = a.next("邮箱")?;
            a.done()?;
            let v = call(&p.socket, &json!({ "cmd": "web_password", "email": mail }), |_| {})?;
            println!("新密码：{}\n原来的登录和两步验证都已作废，登录后请马上修改密码。", text(&v["password"]));
            Ok(())
        }
        x @ ("on" | "off") => {
            let mut new = ctl::Console { domains: a.values("--domain")?, proxied: a.flag("--proxied"), ..Default::default() };
            new.cert = match (a.value("--cert")?, a.value("--key")?) {
                (None, None) => None,
                (Some(c), Some(k)) => Some((c.into(), k.into())),
                _ => return Err("--cert 和 --key 要一起给出".into()),
            };
            let at = a.word();
            a.done()?;
            if !at.is_empty() {
                new.listen = Some(at.parse().map_err(|_| format!("监听地址应写成 地址:端口，例如 0.0.0.0:9180：{at}"))?);
            }
            // 关掉时留着其余的设置。
            ctl::set_console(&p.state, |c| if x == "on" { *c = new } else { c.listen = None })?;
            println!("已记下，重新启动控制器后生效");
            Ok(())
        }
        "geo" => {
            let req = match a.word().as_str() {
                "" => json!({ "cmd": "web_geo" }),
                "update" => {
                    println!("正在从 db-ip.com 下载，带城市的约 60 MB，只有国家的约 4 MB");
                    json!({ "cmd": "web_geo", "update": a.flag("--cities") })
                }
                "use" => {
                    let file = a.next("文件")?;
                    let to = p.state.join("console").join(wwg_api::GEO_UPLOAD);
                    // 控制器作为服务运行时，未必能读到这个文件，所以先放进它的目录。
                    std::fs::copy(&file, to).map_err(|e| format!("读不了 {file}：{e}"))?;
                    json!({ "cmd": "web_geo", "use": true })
                }
                _ => return Err("用法：wwg ctl web geo [update [--cities] | use <文件>]".into()),
            };
            a.done()?;
            let v = &call(&p.socket, &req, |_| {})?["geo"];
            if v["installed"] != true {
                println!("还没有地区数据库。运行 wwg ctl web geo update 下载，或者用 wwg ctl web geo use 指定一个 .mmdb 文件");
                return Ok(());
            }
            let kind = if v["cities"] == true { "有国家和城市" } else { "只有国家" };
            println!("{}，{kind}，{} 的数据", text(&v["type"]), text(&v["built_at"]).get(..10).unwrap_or(""));
            Ok(())
        }
        _ => Err("用法：wwg ctl web [on [地址:端口] | off | password <邮箱> | geo]".into()),
    }
}

fn show(r: Reply) -> Outcome {
    match r {
        Reply::Done { message } => println!("{message}"),
        Reply::Error { message } => return Err(message),
        Reply::Members { members } => {
            for m in members {
                let x = &m.member;
                let addrs = x.addrs().map(|a| a.to_string()).collect::<Vec<_>>().join("  ");
                let mut more: Vec<String> = x.routes.iter().map(|r| r.to_string()).collect();
                more.extend(x.exit.any().then(|| "出口".into()));
                more.extend(x.relay.then(|| "中继".into()));
                more.extend(m.grant.bridge.then(|| "桥接".into()));
                more.extend(x.lend.iter().map(|p| format!("可借出 {}", bare(&p.to_string()))));
                more.extend(x.loans.iter().map(|l| format!("借用 {}", l.ip)));
                println!("{:<18} {}  {}  {addrs}  {}  {}", x.name, ctl::short(&x.id), if x.online { "在线" } else { "离线" }, m.platform, more.join("、"));
            }
        }
        Reply::Pending { devices, offers } => {
            for d in &devices {
                println!("等待批准  {:<18} {}  {}  加入码 {}", d.name, ctl::short(&d.id), d.platform, d.code);
            }
            if !devices.is_empty() {
                println!("名称是设备自己报的。请与设备上 wwg status 显示的编号核对，再用编号批准");
            }
            for o in &offers {
                let mut what: Vec<String> = o.offer.routes.iter().map(|r| r.to_string()).collect();
                what.extend(o.offer.exit.any().then(|| "出口".into()));
                what.extend(o.offer.relay.then(|| "中继".into()));
                what.extend(o.offer.lend.iter().map(|p| format!("借出 {}", bare(&p.to_string()))));
                what.extend(o.offer.borrow.iter().map(|l| format!("向 {} 借用 {}", ctl::short(&l.via), l.ip)));
                what.extend((o.bridge != 0).then(|| format!("桥接 {} 个地址", o.bridge)));
                println!("宣告未批准  {:<18} {}", o.name, what.join("、"));
            }
            if devices.is_empty() && offers.is_empty() {
                println!("没有等待处理的请求");
            }
        }
        Reply::Code { code } => println!("{}", code.code),
        Reply::Codes { codes } => {
            for c in codes {
                let kind = format!("{}{}", if c.once { "一次性 " } else { "" }, if c.approve { "免批准" } else { "需批准" });
                let max = if c.max == 0 { "不限".into() } else { c.max.to_string() };
                println!("{:<4} {}  {kind}  用过 {}/{max} 次  {}  {}", c.id, if c.usable { "有效" } else { "失效" }, c.uses, c.tags.join("、"), c.note);
            }
        }
        Reply::Settings { settings } => println!("{:#}", serde_json::to_value(settings).expect("设置总能写成 JSON")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles() {
        for (line, name, rest) in [
            ("", "wwg", ""),
            ("up", "wwg", "up"),
            ("ctl", "wwg-ctl", ""),
            ("ctl relay approve a", "wwg-ctl", "relay approve a"),
            ("relay up", "wwg-relay", "up"),
            ("relay status --json", "wwg-relay", "status --json"),
            ("relay approve a", "wwg", "relay approve a"),
            ("join ctl", "wwg", "join ctl"),
        ] {
            let mut a = Args { list: line.split_whitespace().map(String::from).collect() };
            assert_eq!((Role::take(&mut a).name(), a.list.join(" ")), (name, rest.into()), "{line}");
        }
    }

    #[test]
    fn code_from_stdin() {
        assert_eq!(read_code(&b"wwg1-abc\n\n"[..], false).unwrap(), "wwg1-abc");
        assert_eq!(read_code(&b" wwg1-abc\n-def \n"[..], false).unwrap(), "wwg1-abc\n-def");
        assert_eq!(read_code(&b"wwg1-abc\nls\n"[..], true).unwrap(), "wwg1-abc");
        assert!(read_code(&b" \n"[..], false).is_err() && read_code(&b""[..], true).is_err());
    }
    #[test]
    fn networks_from_arguments_and_stdin() {
        let get = |list: &[&str], input: &str| networks(&list.iter().map(|x| x.to_string()).collect::<Vec<_>>(), input.as_bytes()).map(|x| x.len());
        assert_eq!(get(&["1.1.1.0/24", "8.8.8.8"], ""), Ok(2));
        assert_eq!(get(&["1.1.1.0/24", "-"], "# 列表\n1.1.1.0/24\n\n2606:4700::/32 # 注释\n"), Ok(2));
        assert!(get(&["-"], "1.1.1.0/33").is_err() && get(&["-"], "# 空\n").is_err() && get(&[], "").is_err());
    }
    /// 出口用不了时要说清楚：是哪个网段、为什么、流量去了哪里。
    #[test]
    fn exits_are_explained() {
        let many: Vec<String> = (0..99).map(|i| format!("9.9.{i}.0/24")).collect();
        let mut v = json!({
            "egress": {
                "global": { "name": "x", "online": true, "v4": true, "v6": false, "own_dns": true }, "fallback": false, "dns": ["100.64.0.2"],
                "table": [{ "via": "y", "blocked": "出口离线", "nets": ["203.0.113.0/24"] }, { "via": "direct", "blocked": "", "nets": many }],
            },
            "members": [{ "name": "x", "online": true, "exit": { "v4": true, "v6": false } }, { "name": "z", "exit": { "v4": false, "v6": false } }],
        });
        let show = |v: &Value| {
            let mut out = vec![];
            exits(&mut out, v).unwrap();
            String::from_utf8(out).unwrap()
        };
        let s = show(&v);
        for part in ["x，在线，不支持 IPv6，已阻断", "由 x 解析", "203.0.113.0/24", "经 y，出口离线，已阻断", "99 个网段  直连", "仅 IPv4"]
        {
            assert!(s.contains(part), "{part}\n{s}");
        }
        assert!(!s.contains('z'));
        v["egress"]["global"] = json!({ "name": null });
        assert!(show(&v).contains("找不到指定的出口，流量已阻断") && show(&v).contains("100.64.0.2"));
        v["egress"] = json!({ "global": null, "table": [], "fallback": false, "dns": [] });
        assert!(show(&v).contains("没有使用") && !show(&v).contains("路由表"));
    }
    /// 等待批准和加入之后都要显示本机编号，长度与控制器列出的一样。
    #[test]
    fn own_id_is_shown() {
        let id = wwg_crypto::NodeId([0x5A; 32]);
        let shown = ctl::short(&id);
        assert_eq!(shown.len(), ctl::SHORT);
        let show = |v: &Value| {
            let mut out = vec![];
            status(&mut out, v).unwrap();
            String::from_utf8(out).unwrap()
        };
        let wait = json!({ "state": "等待管理员批准", "joined": false, "id": id.to_string(), "warnings": ["甲"] });
        let said = joined(&wait).unwrap().unwrap();
        assert!(said.contains("等待管理员") && said.contains(&shown) && !said.contains(&id.to_string()));
        assert!(show(&wait).contains(&shown) && show(&wait).contains("甲"));
        let me = json!({ "name": "a", "addrs": ["100.64.0.1"] });
        let done = json!({ "state": "已连接", "joined": true, "id": id.to_string(), "network": "n", "me": me, "members": [] });
        assert!(joined(&done).unwrap().unwrap().contains(&shown) && show(&done).contains(&shown));
        for state in ["正在联系控制器", "等待控制器答复"] {
            assert!(joined(&json!({ "state": state, "joined": false })).is_none());
        }
        assert!(joined(&json!({ "state": "加入被拒绝：已过期", "joined": false })).unwrap().unwrap_err().contains("已过期"));
    }
}
