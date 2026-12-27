//! 控制台的静态文件，编译时从 `web/dist` 收进程序。没有这个目录时只给一页说明，接口照常可用。

use crate::error::{Fail, Result};
use crate::http::{Body, Request, Response};

/// 路径（以 / 开头）和内容。
static FILES: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/web.rs"));
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const NONE: &str = "<!doctype html><meta charset=utf-8><title>WWG</title><p>这个 wwg-ctl 编译时没有带上网页控制台，管理接口可以照常使用。";

fn kind(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=UTF-8",
        "js" => "text/javascript; charset=UTF-8",
        "css" => "text/css; charset=UTF-8",
        "json" | "webmanifest" => "application/json; charset=UTF-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=UTF-8",
        _ => "application/octet-stream",
    }
}

pub fn page(req: &Request) -> Result<Response> {
    if req.method != "GET" {
        return Err(Fail::new(405, "这里只能读取。"));
    }
    let path = format!("/{}", req.path.join("/"));
    let file = |p: &str| FILES.iter().find(|f| f.0 == p);
    let (path, body) = match file(&path) {
        Some(f) => *f,
        // 带内容摘要的文件找不到，是页面旧了；给它首页只会让脚本报出莫名其妙的错。
        None if path.starts_with("/assets/") => return Err(Fail::new(404, "没有这个文件，请刷新页面。")),
        None => file("/index.html").copied().unwrap_or(("/index.html", NONE.as_bytes())),
    };
    let age = if path.starts_with("/assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    let r = Response { code: 200, kind: kind(path), headers: vec![], body: Body::Static(body) };
    Ok(r.with("Cache-Control", age).with("Content-Security-Policy", POLICY))
}
