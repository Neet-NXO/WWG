//! 发送：UDP 按批合并，流承载写进各自的积压。
use crate::fifo::Pool;
use crate::stream::Stream;
use crate::{MAX_LEN, SockId, sys};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;

/// 一次系统调用最多合并这么多包、这么多字节。内核的上限是 64 段和 65,535 字节（含包头）。
const SEGS: usize = 60;
const BYTES: usize = 64_000;

pub struct Port {
    pub udp: sys::Udp,
    pub v6: bool,
    pub faults: u8, // 连续的接收错误
}
pub struct Listener {
    pub sock: TcpListener,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub retry: f64, // 到时再试一次接受连接
}
pub enum Sock {
    Udp(Port),
    Listen(Listener),
    Stream(Box<Stream>),
}

/// 编号 = 代数 16 位 | 下标 16 位。同一下标每次换新代数，旧编号不会误中新的套接字。
#[derive(Default)]
pub struct Table {
    cells: Vec<(u16, Option<Sock>)>,
    free: VecDeque<u16>, // 先释放的先用，代数因此增长得慢
}
impl Table {
    pub fn get(&self, id: SockId) -> Option<&Sock> {
        self.cells.get(id as u16 as usize).filter(|c| c.0 == (id >> 16) as u16)?.1.as_ref()
    }
    pub fn get_mut(&mut self, id: SockId) -> Option<&mut Sock> {
        self.cells.get_mut(id as u16 as usize).filter(|c| c.0 == (id >> 16) as u16)?.1.as_mut()
    }
    pub fn insert(&mut self, s: Sock) -> Option<SockId> {
        let i = match self.free.pop_front() {
            Some(i) => i as usize,
            None if self.cells.len() < 1 << 16 => {
                self.cells.push((0, None));
                self.cells.len() - 1
            }
            None => return None,
        };
        let c = &mut self.cells[i];
        *c = (c.0.checked_add(1).unwrap_or(1), Some(s)); // 不用 0，编号 0 因此总是无效
        Some((c.0 as u32) << 16 | i as u32)
    }
    pub fn remove(&mut self, id: SockId) -> Option<Sock> {
        self.get(id)?;
        self.free.push_back(id as u16);
        self.cells[id as u16 as usize].1.take()
    }
    pub fn iter(&self) -> impl Iterator<Item = (SockId, &Sock)> {
        self.cells.iter().enumerate().filter_map(|(i, c)| Some(((c.0 as u32) << 16 | i as u32, c.1.as_ref()?)))
    }
    pub fn len(&self) -> usize {
        self.cells.len()
    }
    /// 第 i 个位置上的编号。
    pub fn nth(&self, i: usize) -> Option<SockId> {
        self.cells.get(i).filter(|c| c.1.is_some()).map(|c| (c.0 as u32) << 16 | i as u32)
    }
}

/// 发送的累计计数，都以数据报为单位，calls 除外。
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct TxStats {
    /// UDP 发送的批数，约等于系统调用次数。
    pub calls: u64,
    /// 发送缓冲或网卡队列已满而丢弃。
    pub full: u64,
    /// 超过网卡 MTU 而丢弃，详情见 `Tx::too_big`。
    pub too_big: u64,
    /// 没有路由或对方不可达。
    pub unreachable: u64,
    /// 其他原因，例如被本机防火墙拦下。
    pub other: u64,
}

/// 有数据报超过了本机网卡的 MTU，没有发出。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TooBig {
    pub sock: SockId,
    pub to: SocketAddr,
    /// 数据报的长度，不含 IP 和 UDP 头。
    pub len: u16,
}

/// 正在攒的一批：同一套接字、同一目的地址，只有最后一个可以更短。
struct Lane {
    sock: SockId, // 0 为没有
    to: SocketAddr,
    buf: Box<[u8]>,
    used: usize,
    seg: usize,
    count: usize,
    short: bool, // 最后一个比 seg 短，不能再加
}
impl Lane {
    fn new() -> Lane {
        Lane { sock: 0, to: (Ipv4Addr::UNSPECIFIED, 0).into(), buf: vec![0; BYTES].into(), used: 0, seg: 0, count: 0, short: false }
    }
    fn flush(&mut self, table: &mut Table, stats: &mut TxStats, big: &mut Vec<TooBig>) {
        if self.used == 0 {
            return;
        }
        if let Some(Sock::Udp(p)) = table.get_mut(self.sock) {
            stats.calls += 1;
            let (sock, to) = (self.sock, self.to);
            p.udp.send(to, &self.buf[..self.used], self.seg, &mut |f, n, len| {
                let n = n as u64;
                match f {
                    sys::Fault::Big => {
                        stats.too_big += n;
                        // 上层不来取也不能无限增长；同一路径只记最短的。
                        if let Some(b) = big.iter_mut().find(|b| (b.sock, b.to) == (sock, to)) {
                            b.len = b.len.min(len as u16);
                        } else if big.len() < 64 {
                            big.push(TooBig { sock, to, len: len as u16 });
                        }
                    }
                    sys::Fault::Full => stats.full += n,
                    sys::Fault::Unreachable => stats.unreachable += n,
                    sys::Fault::Unsupported | sys::Fault::Other => stats.other += n,
                }
            });
        }
        (self.used, self.count, self.short) = (0, 0, false);
    }
}

/// 发送端，是 `Net` 的公开字段。
pub struct Tx {
    pub stats: TxStats,
    pub(crate) table: Table,
    pub(crate) pool: Pool,
    lanes: [Lane; 2],
    dirty: Vec<SockId>,        // 有新内容要发的流
    pub(crate) relieved: bool, // flush 之后有流又能写了，但不会有事件：wait 应当立即返回
    big: Vec<TooBig>,
}
impl Tx {
    pub(crate) fn new() -> Tx {
        Tx {
            stats: TxStats::default(),
            table: Table::default(),
            pool: Pool::default(),
            lanes: [Lane::new(), Lane::new()],
            dirty: vec![],
            relieved: false,
            big: vec![],
        }
    }

    /// 预留 len 字节，调用者必须全部写满（里面是旧内容）。内容先攒着，`flush` 时发出。
    ///
    /// lane 0 放源包，lane 1 放其他包：两类各自成批，互不打断；流承载不分 lane。to 在流承载上忽略。
    /// 返回 None 的情况：套接字不存在或还不能发送（未连上、未准许、积压过多），地址族不符，
    /// 长度超过 `Buf::RX_LEN`，流承载上不足 24 字节。
    #[inline]
    pub fn slot(&mut self, sock: SockId, to: SocketAddr, lane: usize, len: usize) -> Option<&mut [u8]> {
        if len == 0 || len > MAX_LEN {
            return None;
        }
        let l = self.lanes.get(lane)?;
        let same = l.sock == sock && l.to == to && sock != 0;
        if !same {
            match self.table.get(sock)? {
                Sock::Udp(p) if p.v6 == to.is_ipv6() => {}
                Sock::Stream(_) => return self.frame(sock, len),
                _ => return None,
            }
        }
        let l = &mut self.lanes[lane];
        if !same || (l.used > 0 && (len > l.seg || l.short || l.count == SEGS || l.used + len > BYTES)) {
            l.flush(&mut self.table, &mut self.stats, &mut self.big);
            (l.sock, l.to) = (sock, to);
        }
        if l.used == 0 {
            l.seg = len;
        }
        l.short = len < l.seg;
        l.count += 1;
        let at = l.used;
        l.used += len;
        Some(&mut l.buf[at..at + len])
    }
    fn frame(&mut self, sock: SockId, len: usize) -> Option<&mut [u8]> {
        let Some(Sock::Stream(s)) = self.table.get_mut(sock) else { return None };
        if !s.dirty {
            s.dirty = true;
            self.dirty.push(sock);
        }
        s.slot(len, &mut self.pool)
    }

    /// 流承载能不能再收：积压超过 128 KB 时为 false，减少之后 `wait` 会返回。UDP 总是 true。
    pub fn room(&self, sock: SockId) -> bool {
        match self.table.get(sock) {
            Some(Sock::Stream(s)) => s.room(),
            Some(Sock::Udp(_)) => true,
            _ => false,
        }
    }

    /// 把攒着的都发出去。每轮循环的末尾调用一次。
    pub fn flush(&mut self) {
        for l in &mut self.lanes {
            l.flush(&mut self.table, &mut self.stats, &mut self.big);
        }
        for id in self.dirty.drain(..) {
            if let Some(Sock::Stream(s)) = self.table.get_mut(id) {
                s.dirty = false;
                self.relieved |= s.push(&mut self.pool);
            }
        }
    }

    /// 取出一条“超过网卡 MTU”的记录，供路径 MTU 探测使用。同一路径在取走之前只记最短的一次。
    pub fn too_big(&mut self) -> Option<TooBig> {
        self.big.pop()
    }

    /// 套接字即将关闭：先发出为它攒着的包。
    pub(crate) fn release(&mut self, sock: SockId) {
        for l in self.lanes.iter_mut().filter(|l| l.sock == sock) {
            l.flush(&mut self.table, &mut self.stats, &mut self.big);
            l.sock = 0;
        }
    }
}
