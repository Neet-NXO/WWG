//! 单瓶颈链路：一条总带宽、一个先进先出的队列。用法见 `--help`。
#[cfg(target_os = "linux")]
fn main() {
    wwg_sim::run(false);
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("只能在 Linux 上运行");
}
