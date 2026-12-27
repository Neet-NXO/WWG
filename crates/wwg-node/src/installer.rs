//! `wwg upgrade` 和 `wwg uninstall`：换成新版本，或者卸载。
//!
//! 下载、核对、换文件、重启服务、起不来时换回、卸载，都由安装脚本来做。脚本编译在程序里，所以不用另外去找，
//! 和安装走的也是同一条路。只有升级时才联网，平时不检查新版本。

const UPGRADE: &str = "\
用法：wwg upgrade [--check] [--version 版本] [--from 目录或网址] [--no-start]

  把 WWG 换成最新的版本，再重启本机正在运行的 WWG 服务，连接中断一两秒。已经是最新版本时什么也不做。
  新版本启动不了时，自动换回原来的版本并恢复运行。可以经隧道远程运行：登录断开以后仍会做完。

  --check              只看有没有新版本，不需要管理员权限
  --version 版本       换成指定的版本，例如 0.1.0，可以比现在的旧
  --from 目录或网址    从这里取安装文件，不从 GitHub 下载，例如解压后的离线安装包
  --no-start           只换文件，不重启服务
";
const UNINSTALL: &str = "\
用法：wwg uninstall [--purge] [member | ctl | relay]…

  停止服务，还原路由、防火墙规则和 DNS，再删除程序。不联网。
  默认保留身份和设置，以后重新安装会接着用。不写角色就全部卸载；只写其中几个时，别的角色照常运行。

  --purge              连成员和中继的身份与设置一起删除，不能恢复。控制器的签名私钥仍会留下
";

/// 升级。args 是命令后面的全部参数。
pub fn upgrade(args: Vec<String>) -> Result<(), String> {
    let mut left = args.iter();
    while let Some(a) = left.next() {
        match a.as_str() {
            "help" | "--help" | "-h" => return help(UPGRADE),
            "--check" | "--no-start" => {}
            "--version" | "--from" => drop(left.next().ok_or(format!("{a} 后面缺少值"))?),
            _ => return Err(format!("不认识的参数：{a}。运行 wwg upgrade --help 查看用法")),
        }
    }
    script("wwg upgrade", [vec!["--upgrade".into()], args].concat(), "现在只能在 Linux 上自动升级")
}

/// 卸载。从 `wwg ctl`、`wwg relay` 运行时，only 是那个角色，只卸载它。
pub fn uninstall(args: Vec<String>, only: Option<&str>) -> Result<(), String> {
    let (mut run, mut roles) = (vec!["--uninstall".to_string()], Vec::from_iter(only.map(String::from)));
    for a in args {
        match a.as_str() {
            "help" | "--help" | "-h" => return help(UNINSTALL),
            "--purge" => run.push(a),
            "member" | "ctl" | "relay" if only.is_none() => roles.push(a),
            _ => return Err(format!("不认识的参数：{a}。运行 wwg uninstall --help 查看用法")),
        }
    }
    run.append(&mut roles);
    script("wwg uninstall", run, "在这个系统上，用 wwg service remove 卸载后台服务")
}

fn help(text: &str) -> Result<(), String> {
    print!("{text}");
    Ok(())
}

/// 直接换成脚本去运行，不留在旁边等：程序文件马上就要被换掉或者删除。
#[cfg(target_os = "linux")]
fn script(name: &str, args: Vec<String>, _: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    const SCRIPT: &str = include_str!("../../../dist/install.sh");
    let e = std::process::Command::new("sh").args(["-c", SCRIPT, name]).args(args).exec();
    Err(format!("运行不了 sh：{e}"))
}
#[cfg(not(target_os = "linux"))]
fn script(_: &str, _: Vec<String>, other: &str) -> Result<(), String> {
    Err(other.into())
}
