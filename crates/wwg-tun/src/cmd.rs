//! 运行系统命令。
use std::io::{self, Write};
use std::process::{Command, Stdio};

fn path() -> String {
    // 服务的 PATH 里常常没有 sbin。空的一项表示当前目录，不能留下。
    let old = std::env::var("PATH").unwrap_or_default();
    let dirs = old.split(':').chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"]);
    dirs.filter(|d| d.starts_with('/')).collect::<Vec<_>>().join(":")
}
/// 运行命令并等它结束，返回标准输出；失败时把它的报错放进错误里。
pub fn run(prog: &str, args: &[&str], stdin: &str) -> io::Result<String> {
    output(prog, args, stdin).map(|x| x.0)
}
/// 同上，返回标准输出和标准错误。
pub fn output(prog: &str, args: &[&str], stdin: &str) -> io::Result<(String, String)> {
    let mut c = Command::new(prog);
    let mut p = c
        .args(args)
        .env("PATH", path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| crate::explain(format!("无法运行 {prog}"), e))?;
    // 输入都很短，不会因为管道写满而互相等待；对方提前退出时以它的报错为准。
    let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = p.wait_with_output()?;
    let e = String::from_utf8_lossy(&o.stderr);
    if o.status.success() {
        return Ok((String::from_utf8_lossy(&o.stdout).into(), e.into()));
    }
    Err(io::Error::other(format!("{prog} {}：{}", args.join(" "), e.trim())))
}
#[cfg(target_os = "linux")]
pub fn exists(prog: &str) -> bool {
    path().split(':').any(|d| std::path::Path::new(d).join(prog).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// 没有 PATH 时也不能运行当前目录里的程序：服务是以 root 运行的。改环境变量会影响别的线程，因此另起一个进程。
    #[test]
    fn never_runs_from_current_dir() {
        if std::env::var_os("WWG_CHILD").is_some() {
            return assert!(run("planted", &[], "").is_err() && run("true", &[], "").is_ok());
        }
        let dir = std::env::temp_dir().join(format!("wwg-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("planted"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(dir.join("planted"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = std::env::current_exe().unwrap();
        let o = Command::new(me).arg("never_runs_from_current_dir").current_dir(&dir).env("PATH", "").env("WWG_CHILD", "1").output().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    }
}
