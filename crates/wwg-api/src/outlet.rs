//! 把事件送到别的系统：内容的格式和请求。

use crate::audit::{Event, describe};
use crate::fetch::{self, Line};
use crate::model::Stream;
use crate::util::Time;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

type Config = BTreeMap<String, String>;
type Heads = Vec<(String, String)>;
type Result<T> = std::result::Result<T, String>;
/// 读回来时代替密钥的文字；原样交回来表示不改。
pub const STARS: &str = "****";
/// 模板最长这么多字节。
const TEMPLATE: usize = 16 << 10;

/// 要送出去的一件事。
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub id: String,
    pub at: Time,
    pub code: String,
    pub message: String,
    pub by: String,
    pub to: String,
    pub meta: Map<String, Value>,
    pub link: String,
}
impl Item {
    /// `name` 是对象的名称，记录里没有写时用。`people` 为假时去掉用户的名称和邮箱，只留编号。
    pub fn new(e: Event, name: Option<String>, people: bool, url: &str) -> Item {
        let mut meta = e.meta;
        if let Some(n) = name {
            meta.entry("name").or_insert(n.into());
        }
        if people {
            let who = [("initiator_name", e.initiator_name), ("initiator_email", e.initiator_email)];
            meta.extend(who.into_iter().filter(|x| !x.1.is_empty()).map(|(k, v)| (k.into(), v.into())));
        } else {
            meta.remove("email");
            if e.activity_code.starts_with("user.") {
                meta.remove("name");
            }
        }
        let what = describe(&e.activity_code);
        let message = match meta.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) {
            Some(n) => format!("{what}：{n}"),
            None => what.into(),
        };
        let link = if url.is_empty() { String::new() } else { format!("{url}/events") };
        Item { id: e.id, at: e.timestamp, code: e.activity_code, message, by: e.initiator_id, to: e.target_id, meta, link }
    }
    /// 流量记录里的一条，`v` 是 [`crate::traffic`] 给网页的写法。
    pub fn flow(mut v: Value, people: bool, url: &str) -> Item {
        let text = |v: &Value| v.as_str().unwrap_or("").to_string();
        if !people && let Some(u) = v["user"].as_object_mut() {
            u.retain(|k, _| k == "id");
        }
        let end = |e: &Value| {
            let (name, at) = (text(&e["name"]), text(&e["address"]));
            if name.is_empty() { at } else { format!("{name}（{at}）") }
        };
        let proto = match v["protocol"].as_u64() {
            Some(1 | 58) => "ICMP".into(),
            Some(6) => "TCP".into(),
            Some(17) => "UDP".into(),
            p => format!("协议 {}", p.unwrap_or(0)),
        };
        let what = if v["num_of_drops"].as_u64().unwrap_or(0) > 0 { "流量被拦下" } else { "流量" };
        let at = Time::parse(&text(&v["receive_timestamp"])).unwrap_or(Time::now());
        Item {
            // 一条连接很长时分几次报，编号不能相同，对方才分得清是不是重复收到。
            id: format!("{}-{}", text(&v["id"]), at.0),
            at,
            code: "wwg.traffic".into(),
            message: format!("{what}：{} 到 {}，{proto}", end(&v["source"]), end(&v["destination"])),
            by: text(&v["source"]["id"]),
            to: text(&v["destination"]["id"]),
            link: if url.is_empty() { String::new() } else { format!("{url}/events/traffic") },
            meta: v.as_object().cloned().unwrap_or_default(),
        }
    }
    pub fn test(url: &str) -> Item {
        let e = Event {
            id: format!("test-{}", Time::now().0),
            timestamp: Time::now(),
            activity: String::new(),
            activity_code: "wwg.test".into(),
            initiator_id: String::new(),
            initiator_name: String::new(),
            initiator_email: String::new(),
            target_id: String::new(),
            meta: Map::new(),
        };
        Item { message: "WWG 的测试事件，收到就说明设置正确。".into(), ..Item::new(e, None, true, url) }
    }
    pub fn json(&self) -> Value {
        json!({
            "id": self.id, "timestamp": self.at, "code": self.code, "message": self.message, "initiator_id": self.by, "target_id": self.to,
            "meta": self.meta, "reference": self.link,
        })
    }
    fn field(&self, name: &str) -> Option<String> {
        Some(match name {
            "ID" => self.id.clone(),
            "Timestamp" => self.at.to_string(),
            "Code" => self.code.clone(),
            "Message" => self.message.clone(),
            "InitiatorID" => self.by.clone(),
            "TargetID" => self.to.clone(),
            "Meta" => Value::from(self.meta.clone()).to_string(),
            "Reference" => self.link.clone(),
            _ => return None,
        })
    }
    /// 代入模板。值按 JSON 字符串转义，不带两边的引号。认不出的名字算错。
    fn fill(&self, t: &str) -> Result<String> {
        let (mut out, mut rest) = (String::new(), t);
        while let Some((a, b)) = rest.split_once("{{") {
            let (name, after) = b.split_once("}}").ok_or("模板里的 {{ 没有对应的 }}")?;
            let v = name.trim().strip_prefix('.').and_then(|n| self.field(n)).ok_or_else(|| format!("模板里认不出 {{{{{name}}}}}"))?;
            let v = Value::from(v).to_string();
            out += a;
            out += &v[1..v.len() - 1];
            rest = after;
        }
        Ok(out + rest)
    }
}

/// 每行一个 `名称: 值`。
pub fn heads(text: &str) -> Result<Heads> {
    let lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let all: Heads = lines
        .map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).ok_or_else(|| format!("请求头应写成 名称: 值，“{l}”不对")))
        .collect::<Result<_>>()?;
    check_heads(all.iter().map(|(k, v)| (k.as_str(), v.as_str())))?;
    Ok(all)
}
pub fn check_heads<'a>(all: impl Iterator<Item = (&'a str, &'a str)>) -> Result<()> {
    for (i, (k, v)) in all.enumerate() {
        let token = !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if i == 20 || !token || v.len() > 4096 || v.chars().any(char::is_control) {
            return Err(format!("请求头“{k}”不对，最多 20 个，名称只能用字母、数字和短横线"));
        }
        if ["host", "content-length", "transfer-encoding", "connection"].iter().any(|x| k.eq_ignore_ascii_case(x)) {
            return Err(format!("请求头 {k} 由控制台自己填，不能指定"));
        }
    }
    Ok(())
}

/// 必须填的一项。
pub const URL: &str = "url";
const MAY: [&str; 2] = ["headers", "body_template"];
pub fn check(c: &Config) -> Result<()> {
    if let Some(k) = c.keys().find(|k| *k != URL && !MAY.contains(&k.as_str())) {
        return Err(format!("没有 {k} 这一项"));
    }
    let get = |k: &str| c.get(k).map_or("", String::as_str);
    if get(URL).trim().is_empty() {
        return Err(format!("缺少 {URL}"));
    }
    if !fetch::valid(get(URL)) {
        return Err(format!("网址不对：{}", get(URL)));
    }
    heads(get("headers"))?;
    if get("body_template").len() > TEMPLATE {
        return Err(format!("模板不能超过 {} KB", TEMPLATE >> 10));
    }
    Item::test("").fill(get("body_template")).map(drop)
}
/// 给网页看的，请求头里可能有密钥，值都遮住。
pub fn masked(c: &Config) -> Config {
    let hide = |k: &str, v: &str| match k {
        "headers" => v.lines().filter_map(|l| Some(format!("{}: {STARS}", l.split_once(':')?.0.trim()))).collect::<Vec<_>>().join("\n"),
        _ => v.to_string(),
    };
    c.iter().map(|(k, v)| (k.clone(), hide(k, v))).collect()
}
/// 遮住的换回原来的。没有原来的可用时算错；要发到别处去时也算错，不然谁能改网址，谁就能把存着的密钥骗出来。
pub fn unmask(new: &mut Config, old: &Config) -> Result<()> {
    // 没有写就是不改
    let moved = new.get(URL).is_some_and(|a| old.get(URL).is_none_or(|b| a != b && !fetch::same_place(a, b)));
    let was = if moved { "" } else { old.get("headers").map_or("", String::as_str) };
    let was = heads(was).unwrap_or_default();
    let Some(text) = new.get_mut("headers") else { return Ok(()) };
    let mut now = heads(text)?;
    for (k, v) in now.iter_mut().filter(|h| h.1 == STARS) {
        let why = if moved { "地址换了" } else { "没有存过" };
        *v = was.iter().find(|h| h.0.eq_ignore_ascii_case(k)).ok_or_else(|| format!("{k} 的值是 {STARS}，但{why}，请重新填写"))?.1.clone();
    }
    *text = now.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
    Ok(())
}

/// 送出若干件，返回送到了前几件，以及后面的为什么没有送到。
pub fn deliver(s: &Stream, all: &[Item], line: &mut Line) -> (usize, Option<String>) {
    let get = |k: &str| s.config.get(k).map_or("", String::as_str);
    let h = heads(get("headers")).unwrap_or_default();
    for (i, x) in all.iter().enumerate() {
        let body = if get("body_template").is_empty() { Ok(x.json().to_string()) } else { x.fill(get("body_template")) };
        if let Err(e) = body.and_then(|b| post(line, get(URL), &h, &b)) {
            return (i, Some(e));
        }
    }
    (all.len(), None)
}
/// 发给一个网址，一次一件。
pub fn post(line: &mut Line, url: &str, heads: &[(String, String)], body: &str) -> Result<()> {
    let mut h = heads.to_vec();
    if !h.iter().any(|h| h.0.eq_ignore_ascii_case("content-type")) {
        h.push(("Content-Type".into(), "application/json".into()));
    }
    match line.send("POST", url, &h, body.as_bytes())?.0 {
        200..300 => Ok(()),
        // 不喜欢的是内容，再发多少次也一样，不能让它挡住后面的。
        c @ (400 | 413 | 422) => Err(format!("{REFUSED}{c}")),
        c => Err(format!("对方答了 {c}")),
    }
}
/// 对方明确不收这一件时，原因的开头。
pub const REFUSED: &str = "对方不收这样的内容，答了 ";

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> Item {
        let meta = json!({"name": "甲\"", "email": "a@b"});
        let e = Event {
            id: "7".into(),
            timestamp: Time::parse("2026-12-26T20:05:00Z").unwrap(),
            activity: String::new(),
            activity_code: "user.join".into(),
            initiator_id: "u1".into(),
            initiator_name: "乙".into(),
            initiator_email: "c@d".into(),
            target_id: "u2".into(),
            meta: meta.as_object().unwrap().clone(),
        };
        Item::new(e, None, true, "https://wwg.example")
    }

    #[test]
    fn what_is_said() {
        let x = item();
        assert_eq!((x.message.as_str(), x.link.as_str()), ("用户用身份服务登记：甲\"", "https://wwg.example/events"));
        assert_eq!(x.json()["meta"], json!({"name": "甲\"", "email": "a@b", "initiator_name": "乙", "initiator_email": "c@d"}));
        assert_eq!(
            x.fill(r#"{"text": "{{.Message}} {{ .Timestamp }}", "id": {{.ID}}}"#).unwrap(),
            r#"{"text": "用户用身份服务登记：甲\" 2026-12-26T20:05:00Z", "id": 7}"#
        );
        assert!(x.fill("{{.Nope}}").is_err() && x.fill("{{.ID").is_err() && x.fill("{{ID}}").is_err() && x.fill("a}}b").unwrap() == "a}}b");
        // 没有允许带上用户的邮箱时，只剩编号；设备的名称照样写。
        let e = |code: &str, name: &str| Event {
            activity_code: code.into(),
            meta: json!({"name": name, "email": "a@b"}).as_object().unwrap().clone(),
            id: "1".into(),
            timestamp: Time::NEVER,
            activity: String::new(),
            initiator_id: "u1".into(),
            initiator_name: "乙".into(),
            initiator_email: "c@d".into(),
            target_id: String::new(),
        };
        let x = Item::new(e("user.join", "甲"), None, false, "");
        assert!(x.meta.is_empty() && x.message == "用户用身份服务登记" && x.by == "u1" && x.link.is_empty(), "{x:?}");
        assert_eq!(Item::new(e("peer.rename", "a"), None, false, "").message, "设备改名：a");
        let v = json!({
            "id": "x-1", "receive_timestamp": "2026-12-26T20:05:00Z", "protocol": 6, "num_of_drops": 1, "user": {"id": "u1", "email": "c@d", "name": "乙"},
            "source": {"id": "p1", "name": "a", "address": "100.64.0.1:5"}, "destination": {"id": "", "name": "", "address": "10.0.0.9:22"},
        });
        let x = Item::flow(v, false, "");
        assert_eq!((x.message.as_str(), &x.meta["user"], x.by.as_str()), ("流量被拦下：a（100.64.0.1:5） 到 10.0.0.9:22，TCP", &json!({"id": "u1"}), "p1"));
    }

    #[test]
    fn settings() {
        let c = |v: Value| serde_json::from_value::<Config>(v).unwrap();
        assert!(check(&c(json!({"url": "https://a/x", "headers": "A: 1\n\nB-c: x: y", "body_template": "{{.ID}}"}))).is_ok());
        for bad in [
            json!({}),
            json!({"url": " "}),
            json!({"url": "a"}),
            json!({"url": "https://a", "site": "x"}),
            json!({"url": "https://a", "headers": "A"}),
            json!({"url": "https://a", "headers": "Host: b"}),
            json!({"url": "https://a", "headers": "A b: 1"}),
            json!({"url": "https://a", "body_template": "{{.X}}"}),
        ] {
            assert!(check(&c(bad.clone())).is_err(), "{bad}");
        }
        let old = c(json!({"url": "https://a/x", "headers": "A: 1\nB: 2"}));
        assert_eq!(masked(&old)["headers"], "A: ****\nB: ****");
        let after = |v: Value| {
            let mut n = c(v);
            unmask(&mut n, &old).map(|()| n)
        };
        assert_eq!(after(json!({"url": "https://a/y", "headers": "b: ****\nA: 3"})).unwrap()["headers"], "b: 2\nA: 3");
        assert_eq!(after(json!({"headers": "A: ****"})).unwrap()["headers"], "A: 1");
        // 没有存过的；换了地方，不能把存着的带过去
        for bad in [json!({"headers": "C: ****"}), json!({"url": "http://a/x", "headers": "A: ****"}), json!({"url": "https://b", "headers": "A: ****"})] {
            assert!(after(bad.clone()).is_err(), "{bad}");
        }
    }
}
