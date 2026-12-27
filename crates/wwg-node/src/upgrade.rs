//! `wwg upgrade`：换成新版本。
//!
//! 下载、核对、换文件、重启服务、起不来时换回，都由安装脚本来做。脚本编译在程序里，所以升级和安装走的是同一条路。
//! 只在运行这个命令时联网，平时不检查。

const HELP: &str = "\
用法：wwg upgrade [--check] [--version 版本] [--from 目录或网址] [--no-start]

  把 WWG 换成最新的版本，再重启本机正在运行的 WWG 服务，连接中断一两秒。已经是最新版本时什么也不做。
  新版本启动不了时，自动换回原来的版本并恢复运行。可以经隧道远程运行：登录断开以后仍会做完。

  --check              只看有没有新版本，不需要管理员权限
  --version 版本       换成指定的版本，例如 0.1.0，可以比现在的旧
  --from 目录或网址    从这里取安装文件，不从 GitHub 下载；目录里要有安装包、VERSION 和 SHA256SUMS
  --no-start           只换文件，不重启服务
";

#[cfg(target_os = "linux")]
pub fn run(args: Vec<String>) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    const SCRIPT: &str = include_str!("../../../dist/install.sh");
    let mut left = args.iter();
    while let Some(a) = left.next() {
        match a.as_str() {
            "help" | "--help" | "-h" => {
                print!("{HELP}");
                return Ok(());
            }
            "--check" | "--no-start" => {}
            "--version" | "--from" => drop(left.next().ok_or(format!("{a} 后面缺少值"))?),
            _ => return Err(format!("不认识的参数：{a}。运行 wwg upgrade --help 查看用法")),
        }
    }
    // 直接换成脚本去运行，不留在旁边等：程序文件马上就要被换掉。
    let e = std::process::Command::new("sh").args(["-c", SCRIPT, "wwg upgrade", "--upgrade"]).args(args).exec();
    Err(format!("运行不了 sh：{e}"))
}
#[cfg(not(target_os = "linux"))]
pub fn run(_: Vec<String>) -> Result<(), String> {
    Err(format!("现在只能在 Linux 上自动升级\n\n{HELP}"))
}
