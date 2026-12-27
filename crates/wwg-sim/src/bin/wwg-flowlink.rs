//! 按流限速的链路：每条流（五元组）有自己的限速、队列和丢包过程，另可限制总速率。用法见 `--help`。
#[cfg(target_os = "linux")]
fn main() {
    wwg_sim::run(true);
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("只能在 Linux 上运行");
}
