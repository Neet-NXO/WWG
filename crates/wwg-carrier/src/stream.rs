//! 一条 TCP 或 TLS 流：连接、TLS 握手、认证、分帧。格式见 design.md 第 8 节末尾。
//! 所有读写都不阻塞；readable、writable 记录边沿触发的通知，读写到 WouldBlock 才清除。
use crate::fifo::{Fifo, Pool};
use crate::keys::{self, HEAD, Lens};
use crate::{MAX_LEN, MIN_LEN, Pkt, sys, tls};
use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use wwg_base::{now, rand_range};

/// 内核里还没发出的数据超过这么多就不再收（TCP_NOTSENT_LOWAT），其余排在 output 里。
pub const UNSENT: i32 = 64 << 10;
/// 发出的内容过了这么多秒还没有确认，内核就断开：对方断了电，默认要一刻钟以上才放弃，期间一直占着描述符。
/// 不用 keepalive：没有数据时定时发包，本身就是特征。
pub const DEAD: i32 = 60;
/// output 超过 BUSY 时 room 为 false，请上层先别发；超过 FULL 时不再接收。
/// 上层每 0.5 ms 补一次，BUSY 因此决定了单条连接的最高速率：128 KB 约合 1.7 Gbps；再大只会增加时延。
const BUSY: usize = 128 << 10;
const FULL: usize = 256 << 10;
/// 每次读取的上限；对方通过认证之前只给很小的一份。
const READ: usize = 48 << 10;
const READ_GUEST: usize = 2 << 10;
/// TLS 里可以有无数合法却没有内容的记录（空记录、换密钥、会话票据），处理一条要几微秒。
/// 所以对方通过流密钥认证之前总共只读这么多，之后每次调用 frames 只读几回，不让一条流占住整个循环。
const TRIAL_GUEST: usize = 32 << 10;
const TRIAL_HOST: usize = 256 << 10; // 对方的证书链可能很长
const FILLS: usize = 2;
/// TCP 上，上层确认之前一共读这么多，不论认证到了哪一步，于是从读了多少看不出结果。
const GUEST: usize = 1 << 20;
const HTTP_HEAD: usize = 8 << 10;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Phase {
    /// 等 TCP 连上。
    Connect,
    /// TLS 握手。
    Tls,
    /// 接受方等对方的开头。
    Hello,
    /// TLS 上通不过认证，当作 HTTP 请求处理。true 表示判断过一次，请求还不完整。
    Http(bool),
    Open,
    /// 认证失败：收到的都读掉，到 deadline 关闭。
    Drain,
}

/// TCP 上陌生连接的期限，秒。随机，不让探测者看出固定的超时。
pub fn patience() -> f64 {
    rand_range(10.0, 30.0)
}
/// TLS 上装作网站，而网站的期限都是固定的：握手和之后等请求头的秒数，取 axum-server 与 hyper 的默认值。
pub const SHAKE: f64 = 10.0;
const REQUEST: f64 = 30.0;

pub enum Step {
    Idle,
    Opened,
    Gone,
}

/// 发送时用内核的不产生 SIGPIPE 的写法。
struct Wire<'a>(&'a TcpStream);
impl Write for Wire<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        sys::send(self.0, &[IoSlice::new(b)])
    }
    fn write_vectored(&mut self, b: &[IoSlice<'_>]) -> io::Result<usize> {
        sys::send(self.0, b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Stream {
    pub sock: TcpStream,
    tls: Option<Box<rustls::Connection>>,
    pub peer: SocketAddr,
    /// 接受它的监听套接字；自己发起的没有。
    pub listener: Option<u32>,
    pub phase: Phase,
    /// 接受的连接，上层还没有确认：数量和时间都受限。
    pub guest: bool,
    /// 上层还没有准许发送：一个字节也不发。
    pub mute: bool,
    /// 上层知道这条流，失效时要通知。
    pub reported: bool,
    pub born: f64,
    pub deadline: f64,
    pub readable: bool,
    pub writable: bool,
    pub eof: bool,
    /// 收到的内容不合法。
    pub bad: bool,
    /// 已在待办的名单里：打开之前等着处理 TLS，打开之后等上层来取。
    pub queued: bool,
    /// 已在待发的名单里。
    pub dirty: bool,
    fin: bool,   // 发完之后关闭写方向
    left: usize, // 对方通过认证（TCP 上是得到确认）之前还能读多少
    key: [u8; 32],
    rk: Option<Lens>,
    tk: Option<Lens>,
    skip: usize, // 还没跳过的填充
    want: usize, // 已解出的帧长，0 为还没有
    input: Fifo,
    output: Fifo,
}

impl Stream {
    /// listener 为 None 时是自己发起的，key 为流密钥；否则认证时再从候选中选出。
    pub fn new(sock: TcpStream, tls: Option<rustls::Connection>, peer: SocketAddr, listener: Option<u32>, key: [u8; 32], limit: f64) -> Stream {
        let guest = listener.is_some();
        let t = now();
        Stream {
            sock,
            left: match (guest, &tls) {
                (_, None) => GUEST,
                (true, _) => TRIAL_GUEST,
                (false, _) => TRIAL_HOST,
            },
            phase: match (guest, &tls) {
                (false, _) => Phase::Connect,
                (true, Some(_)) => Phase::Tls,
                (true, None) => Phase::Hello,
            },
            tls: tls.map(Box::new),
            peer,
            listener,
            guest,
            mute: guest,
            reported: !guest,
            born: t,
            deadline: t + limit,
            readable: false,
            writable: false,
            eof: false,
            bad: false,
            queued: false,
            dirty: false,
            fin: false,
            key,
            rk: None,
            tk: None,
            skip: 0,
            want: 0,
            input: Fifo::default(),
            output: Fifo::default(),
        }
    }

    /// 推进到打开为止；打开以后只负责把积压发出去。
    pub fn step(&mut self, keys: &[[u8; 32]], pool: &mut Pool) -> Step {
        loop {
            if self.phase != Phase::Connect {
                self.push(pool);
            }
            match self.phase {
                Phase::Connect => {
                    if !self.writable {
                        return Step::Idle;
                    }
                    if !matches!(self.sock.take_error(), Ok(None)) {
                        return Step::Gone;
                    }
                    if self.sock.peer_addr().is_err() {
                        self.writable = false; // 还没连上，等下一次通知
                        return Step::Idle;
                    }
                    if self.tls.is_none() {
                        return self.open();
                    }
                    self.phase = Phase::Tls;
                    continue;
                }
                Phase::Tls if !self.tls.as_ref().is_some_and(|t| t.is_handshaking()) => {
                    if !self.guest {
                        return self.open();
                    }
                    self.phase = Phase::Hello;
                    self.deadline = now() + REQUEST;
                    continue;
                }
                Phase::Hello => {
                    let (d, tls) = (self.input.data(), self.tls.is_some());
                    // 发起方把开头和第一帧写在同一条 TLS 记录里，所以 TLS 上看头一段就能判断，不必等满：
                    // 等的话，回应的快慢会随长度突变，露出开头有多长。
                    if d.len() >= HEAD || tls && !d.is_empty() {
                        // 太短的补零，照样算一遍，花的时间就与长度无关。
                        let (mut head, n) = ([0; HEAD], d.len().min(HEAD));
                        head[..n].copy_from_slice(&d[..n]);
                        let found = keys.iter().find_map(|k| Some((k, keys::check(k, 0, &head)?)));
                        if let Some((key, (pad, lens))) = found
                            && n == HEAD
                        {
                            (self.key, self.rk, self.skip) = (*key, Some(lens), pad);
                            self.input.take(HEAD);
                            return self.open();
                        }
                        if tls {
                            self.phase = Phase::Http(false);
                        } else {
                            self.reject();
                        }
                        continue;
                    }
                }
                Phase::Http(again) => {
                    let d = self.input.data();
                    let status = if !again || tls::head_complete(d) { tls::judge(d) } else { None };
                    if let Some(status) = status.or((d.len() >= HTTP_HEAD).then_some(431)) {
                        self.answer(status);
                        continue;
                    }
                    self.phase = Phase::Http(true);
                }
                Phase::Open => return Step::Idle,
                Phase::Drain => {
                    if self.left > 0 && self.readable && !self.eof {
                        let mut b = pool.get();
                        let k = self.left.min(b.len());
                        let r = (&self.sock).read(&mut b[..k]);
                        pool.put(b);
                        self.left -= self.note(r);
                        continue;
                    }
                    if self.eof {
                        return Step::Gone;
                    }
                    if self.fin && !self.pending() {
                        self.fin = false;
                        let _ = self.sock.shutdown(Shutdown::Write);
                    }
                    return Step::Idle;
                }
                Phase::Tls => {}
            }
            if self.eof {
                return Step::Gone;
            }
            if !self.readable {
                return Step::Idle;
            }
            self.fill(if self.guest { READ_GUEST } else { READ }, pool);
        }
    }
    fn open(&mut self) -> Step {
        self.phase = Phase::Open;
        if !self.guest {
            self.deadline = f64::INFINITY;
        }
        Step::Opened
    }

    /// 认证失败。TLS 上装作普通网站。TCP 上保持沉默，期限和读取的总量都不变：
    /// 改了的话，从关闭的时刻或方式（有没读完的数据时内核会发重置）就能看出认证的结果，以及是在第几个字节失败的。
    fn reject(&mut self) {
        if self.tls.is_some() {
            return self.answer(400);
        }
        self.phase = Phase::Drain;
        if self.deadline == f64::INFINITY {
            self.deadline = now() + patience();
        }
    }
    /// 按网站的样子应答，然后关闭；status 见 [`tls::judge`]。
    fn answer(&mut self, status: u16) {
        let Some(t) = &mut self.tls else { return };
        if status != 0 {
            let _ = t.writer().write_all(&tls::reply(self.input.data(), status, wwg_base::unix_ms() / 1000));
            t.send_close_notify();
        }
        self.input.clear();
        self.fin = true;
        self.phase = Phase::Drain;
        self.left = GUEST; // 把请求剩下的部分读掉，否则关闭时发出的重置可能使应答作废
        self.deadline = now() + rand_range(1.0, 4.0);
    }
    /// 不再使用；bad 表示因为收到的内容不合法。返回 false 表示还要按认证失败处理一阵，之后自行关闭。
    pub fn finish(&mut self, bad: bool, pool: &mut Pool) -> bool {
        if self.phase == Phase::Drain {
            return false;
        }
        // 确认之后，TLS 自己能发现改动，不合法的内容只可能来自对方，不必再装。
        if self.mute || bad && self.tls.is_none() {
            self.reject();
            return false;
        }
        if self.phase != Phase::Connect {
            self.push(pool);
            if let Some(t) = &mut self.tls {
                t.send_close_notify(); // 要在积压之后：对方不理会它后面的内容
                self.push(pool);
            }
        }
        true
    }

    /// 记下一次读取的结果，返回字节数。连接出错与对方关闭同样处理：已收到的照常交付。
    fn note(&mut self, r: io::Result<usize>) -> usize {
        match r {
            Ok(n) if n > 0 => return n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => self.readable = false,
            _ => (self.eof, self.readable) = (true, false),
        }
        0
    }
    /// 读一次，解开 TLS，放进 input。
    fn fill(&mut self, limit: usize, pool: &mut Pool) {
        if self.tls.is_none() {
            let limit = if self.guest { limit.min(self.left) } else { limit };
            let b = self.input.tail(limit.min(READ_GUEST));
            let k = b.len().min(limit);
            let r = (&self.sock).read(&mut b[..k]);
            let n = self.note(r);
            if self.guest {
                self.left -= n;
            }
            return self.input.add(n);
        }
        let mut b = pool.get();
        let r = (&self.sock).read(&mut b[..limit]);
        let n = self.note(r);
        if self.rk.is_none() {
            self.left = self.left.saturating_sub(n);
        }
        if let Some(t) = &mut self.tls
            && (self.left == 0 || decrypt(t, &b[..n], &mut self.input).is_none())
        {
            (self.eof, self.readable) = (true, false);
            self.push(pool); // 出错时 rustls 备好了警报
        }
        pool.put(b);
    }

    /// 取出已经到齐的帧，返回个数。不足 out.len() 个时，readable 为真表示还没读空。
    pub fn frames(&mut self, out: &mut [Pkt], pool: &mut Pool) -> usize {
        let (mut n, mut fills) = (0, 0);
        while n < out.len() && !self.bad {
            match self.frame(&mut out[n]) {
                Some(true) => n += 1,
                Some(false) if !self.readable || fills == FILLS => break,
                Some(false) if self.guest && self.left == 0 => self.bad = true,
                Some(false) => {
                    fills += 1;
                    pool.lend(&mut self.input);
                    self.fill(READ, pool);
                }
                None => self.bad = true,
            }
        }
        pool.reclaim(&mut self.input);
        n
    }
    /// 取一帧。Some(false) 表示还没到齐，None 表示内容不合法。
    fn frame(&mut self, p: &mut Pkt) -> Option<bool> {
        let rk = match &mut self.rk {
            Some(k) => k,
            None => {
                let Some(head) = self.input.data().first_chunk::<HEAD>() else { return Some(false) };
                let (pad, lens) = keys::check(&self.key, 1, head)?;
                self.skip = pad;
                self.input.take(HEAD);
                self.rk.insert(lens)
            }
        };
        if self.skip > 0 {
            let k = self.skip.min(self.input.len());
            self.input.take(k);
            self.skip -= k;
        }
        if self.want == 0 {
            // 填充没跳完时 input 已空，也走这里返回。
            let Some(&len) = self.input.data().first_chunk::<2>() else { return Some(false) };
            self.want = (u16::from_be_bytes(len) ^ rk.next()) as usize;
            self.input.take(2);
            if !(MIN_LEN..=MAX_LEN).contains(&self.want) {
                return None;
            }
        }
        let Some(d) = self.input.data().get(..self.want) else { return Some(false) };
        p.buf.datagram(d.len()).copy_from_slice(d);
        (p.len, p.from) = (d.len() as u16, self.peer);
        self.input.take(self.want);
        self.want = 0;
        Some(true)
    }

    /// TLS 上还没有通过认证的一方：为它花的计算要节制。
    pub fn stranger(&self) -> bool {
        self.guest && self.tls.is_some() && matches!(self.phase, Phase::Tls | Phase::Hello | Phase::Http(_))
    }
    /// 有没有要交给上层的：数据、不全的数据或结束。
    pub fn waiting(&self) -> bool {
        self.phase == Phase::Open && (self.readable || self.eof || self.input.len() > 0)
    }
    pub fn room(&self) -> bool {
        self.phase == Phase::Open && !self.mute && self.output.len() < BUSY
    }
    /// 预留一帧。流的开头在发第一帧时才写，于是与第一个包一起发出。
    pub fn slot(&mut self, len: usize, pool: &mut Pool) -> Option<&mut [u8]> {
        if self.phase != Phase::Open || self.mute || self.output.len() > FULL || !(MIN_LEN..=MAX_LEN).contains(&len) {
            return None;
        }
        pool.lend(&mut self.output);
        let tk = self.tk.get_or_insert_with(|| keys::open(&self.key, self.listener.is_some() as u8, &mut self.output));
        let head = (len as u16 ^ tk.next()).to_be_bytes();
        let b = self.output.tail(2 + len);
        b[..2].copy_from_slice(&head);
        self.output.add(2 + len);
        Some(self.output.last(len))
    }
    fn pending(&self) -> bool {
        self.output.len() > 0 || self.tls.as_ref().is_some_and(|t| t.wants_write())
    }
    /// 尽量发送。写出错时丢掉积压，错误由随后的读取发现。返回 true 表示 room 由 false 变成了 true。
    pub fn push(&mut self, pool: &mut Pool) -> bool {
        let busy = self.output.len() >= BUSY;
        while self.writable {
            let r = match &mut self.tls {
                Some(t) if t.wants_write() => t.write_tls(&mut Wire(&self.sock)).map(|_| 0),
                Some(t) if self.output.len() > 0 => t.writer().write(self.output.data()),
                None if self.output.len() > 0 => Wire(&self.sock).write(self.output.data()),
                _ => break,
            };
            match r {
                Ok(n) => self.output.take(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    self.writable = false;
                    if e.kind() != ErrorKind::WouldBlock {
                        self.output.clear();
                    }
                }
            }
        }
        pool.reclaim(&mut self.output);
        busy && self.output.len() < BUSY
    }
}

/// 喂给 rustls，取出明文。None 表示对方已结束，或内容不合法。
fn decrypt(t: &mut rustls::Connection, mut wire: &[u8], out: &mut Fifo) -> Option<()> {
    while !wire.is_empty() {
        if t.read_tls(&mut wire).ok()? == 0 {
            return None;
        }
        let st = t.process_new_packets().ok()?;
        let n = st.plaintext_bytes_to_read();
        if n > 0 {
            t.reader().read_exact(&mut out.tail(n)[..n]).ok()?;
            out.add(n);
        }
        if st.peer_has_closed() {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use wwg_base::Rng;

    fn guest(tls: bool) -> (TcpStream, Stream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, peer) = l.accept().unwrap();
        b.set_nonblocking(true).unwrap();
        a.set_nodelay(true).unwrap();
        let tls = tls.then(|| rustls::ServerConnection::new(tls::server(None).unwrap()).unwrap().into());
        let mut s = Stream::new(b, tls, peer, Some(1), [0; 32], 10.0);
        s.writable = true;
        (a, s)
    }

    /// 写进去，并等到对方能读：有的系统上，回环也不是立刻送到的。
    fn feed(a: &mut TcpStream, s: &Stream, part: &[u8]) {
        let mut b = vec![0; 64 << 10];
        let mut waiting = || s.sock.peek(&mut b).unwrap_or(0);
        let (want, t) = (waiting() + part.len(), now());
        a.write_all(part).unwrap();
        while waiting() < want && now() - t < 1.0 {
            std::thread::yield_now();
        }
    }

    /// 流的开头正确，后面的内容任意：不会出错，交出的帧长度都合法，不合法时能认出来。
    #[test]
    fn random_bytes_after_a_valid_head() {
        let (mut r, mut pool) = (Rng(77), Pool::default());
        let (mut bad, mut frames) = (0, 0);
        for round in 0..300 {
            let (mut a, mut s) = guest(false);
            let mut f = Fifo::default();
            let mut lens = keys::open(&[5; 32], 0, &mut f);
            let good = r.below(4) as usize; // 先有几个合法的帧
            for _ in 0..good {
                let n = MIN_LEN + r.below((MAX_LEN - MIN_LEN + 1) as u64) as usize;
                let b = f.tail(2 + n);
                b[..2].copy_from_slice(&(n as u16 ^ lens.next()).to_be_bytes());
                f.add(2 + n);
            }
            let mut data = f.data().to_vec();
            data.extend((0..r.below(6000)).map(|_| r.next() as u8));
            if round % 5 == 0 {
                let i = r.below(HEAD as u64) as usize;
                data[i] ^= 1 << r.below(8); // 开头被改动
            }
            let (mut n, mut opened) = (0, false);
            let mut out: Vec<Pkt> = (0..1 + r.below(64)).map(|_| Pkt::default()).collect();
            for part in data.chunks(1 + r.below(3000) as usize) {
                feed(&mut a, &s, part);
                s.readable = true;
                match s.step(&[[4; 32], [5; 32]], &mut pool) {
                    Step::Opened => opened = true,
                    Step::Gone => panic!("提早关闭"),
                    Step::Idle => {}
                }
                while s.phase == Phase::Open {
                    let k = s.frames(&mut out, &mut pool);
                    assert!(out[..k].iter().all(|p| (MIN_LEN..=MAX_LEN).contains(&(p.len as usize))));
                    n += k;
                    if k == 0 {
                        break;
                    }
                }
            }
            assert_eq!(opened, round % 5 != 0);
            if opened {
                assert!(n >= good || s.bad);
                frames += n;
                bad += s.bad as u32;
            } else {
                assert!(s.phase == Phase::Drain && !s.pending());
            }
        }
        assert!(bad > 50 && frames > 100, "{bad} {frames}");
    }

    /// 随机内容喂给 TLS 接受方。
    #[test]
    fn random_bytes_as_tls() {
        let (mut r, mut pool) = (Rng(78), Pool::default());
        for round in 0..60 {
            let (mut a, mut s) = guest(true);
            let mut data: Vec<u8> = (0..1 + r.below(5000)).map(|_| r.next() as u8).collect();
            if round % 2 == 0 {
                // 像是一条握手记录
                let n = (data.len() as u16).to_be_bytes();
                data.splice(0..0, [22, 3, 1, n[0], n[1], 1, 0, n[0], n[1], 3, 3]);
            }
            for part in data.chunks(700) {
                if a.write_all(part).is_err() {
                    break;
                }
                s.readable = true;
                if let Step::Gone = s.step(&[[4; 32]], &mut pool) {
                    break;
                }
            }
            assert!(!s.reported && s.phase == Phase::Tls);
        }
    }

    /// 陌生连接不论停在哪一步，读取的总量和关闭的时刻都不变；确认过的流被改动之后，与陌生连接一样再等一阵。
    #[test]
    fn drain_is_bounded() {
        let mut pool = Pool::default();
        let junk = [7; 10_000];
        let mut good = Fifo::default();
        let mut lens = keys::open(&[1; 32], 0, &mut good);
        while good.len() < 3 << 20 {
            good.tail(1002)[..2].copy_from_slice(&(1000 ^ lens.next()).to_be_bytes());
            good.add(1002);
        }
        let mut times = vec![];
        // 开头不对；开头对，之后都是合法的帧；开头对，之后是垃圾。
        for (round, head) in [0, good.len(), 5000].into_iter().cycle().take(9).enumerate() {
            let (mut a, mut s) = guest(false);
            a.set_nonblocking(true).unwrap();
            let (t, mut sent) = (s.deadline, 0);
            let mut out: Vec<Pkt> = (0..64).map(|_| Pkt::default()).collect();
            for _ in 0..3000 {
                let part = if sent < head { &good.data()[sent..head.min(sent + 10_000)] } else { &junk };
                sent += a.write(part).unwrap_or(0);
                s.readable = true;
                s.step(&[[1; 32]], &mut pool);
                if s.phase == Phase::Open && s.frames(&mut out, &mut pool) == 0 && s.bad {
                    assert!(!s.finish(true, &mut pool));
                }
            }
            assert!(sent > GUEST && s.phase == Phase::Drain && s.left == 0 && s.deadline == t, "{round} {sent} {}", s.left);
            // 确认之后才坏掉的。
            let (_a, mut s) = guest(false);
            (s.phase, s.guest, s.mute, s.deadline) = (Phase::Open, false, false, f64::INFINITY);
            assert!(!s.finish(true, &mut pool) && s.phase == Phase::Drain);
            times.push(s.deadline - now());
        }
        times.sort_by(f64::total_cmp);
        assert!(times[0] > 9.9 && times[8] < 30.1 && times[8] - times[0] > 0.5, "{times:?}");
    }
}
