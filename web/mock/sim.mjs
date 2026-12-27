// 模拟一个网络：设备、线路和流量。数值随时间平滑变化，同一个种子每次都一样。

let seed = 20261226;
export function rnd() {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 2 ** 32;
}
export const id = (prefix = '') =>
  prefix + Array.from({ length: 20 }, () => 'abcdefghijklmnopqrstuv0123456789'[Math.floor(rnd() * 32)]).join('');

const DAY = 86400_000;
export const iso = (ms) => new Date(ms).toISOString();
export const NEVER = '0001-01-01T00:00:00Z';

const places = {
  hk: ['HK', '香港', 1819729],
  tyo: ['JP', '东京', 1850144],
  sin: ['SG', '新加坡', 1880252],
  lax: ['US', '洛杉矶', 5368361],
  fra: ['DE', '法兰克福', 2925533],
  sh: ['CN', '上海', 1796236],
  sz: ['CN', '深圳', 1795565],
};
// 到各地的大致往返毫秒，按两地经度粗算出来即可，只求看着合理。
const lon = { hk: 114, tyo: 139, sin: 104, lax: 242, fra: 8, sh: 121, sz: 114 };

export const machines = [
  ['香港网关', 'hk', 'Debian GNU/Linux 13', '6.12.48', 1, ['服务器', '出口'], {}],
  ['东京 VPS', 'tyo', 'Ubuntu 24.04', '6.8.0-88', 1, ['服务器', '出口'], {}],
  ['新加坡中继', 'sin', 'Alpine Linux 3.23', '6.18.2', 1, ['服务器'], {}],
  ['洛杉矶节点', 'lax', 'Debian GNU/Linux 13', '6.12.48', 1, ['服务器', '出口'], {}],
  ['法兰克福节点', 'fra', 'Debian GNU/Linux 12', '6.1.0-41', 1, ['服务器'], {}],
  ['公司网关', 'sz', 'Ubuntu 22.04', '5.15.0-161', 1, ['办公室'], {}],
  ['公司 NAS', 'sz', 'Debian GNU/Linux 12', '6.1.0-41', 1, ['办公室'], {}],
  ['构建机', 'sz', 'Fedora Linux 43', '6.17.9', 1, ['办公室', '开发'], {}],
  ['家里路由器', 'sh', 'OpenWrt 24.10', '6.6.119', 1, ['家庭'], {}],
  ['家里 NAS', 'sh', 'Debian GNU/Linux 13', '6.12.48', 1, ['家庭'], {}],
  ['笔记本', 'sh', 'Arch Linux', '6.18.2', 1, ['开发', '家庭'], { user: 0 }],
  ['开发虚拟机', 'sh', 'Ubuntu 24.04', '6.8.0-88', 1, ['开发'], { user: 1 }],
  ['客厅盒子', 'sh', 'Debian GNU/Linux 12', '6.1.0-41', 0, ['家庭'], {}],
  ['备用机', 'sz', 'Debian GNU/Linux 12', '6.1.0-41', 0, [], { expired: true, user: 1 }],
  ['测试容器', 'hk', 'Alpine Linux 3.23', '6.12.48', 1, ['开发'], { ephemeral: true }],
  ['新笔记本', 'sh', 'Fedora Linux 43', '6.17.9', 0, [], { pending: true, user: 2 }],
];

export function makePeers(now, groupsByName, users) {
  return machines.map(([name, place, os, kernel, up, groups, x], i) => {
    const [country_code, city_name, geoname_id] = places[place];
    const host = [
      'hk-gw',
      'tyo-vps',
      'sin-relay',
      'lax-1',
      'fra-1',
      'office-gw',
      'office-nas',
      'builder',
      'home-router',
      'home-nas',
      'laptop',
      'dev-vm',
      'living-room',
      'spare',
      'ci-runner',
      'laptop-2',
    ][i];
    const label = `${host}.wwg.internal`;
    return {
      place,
      peer: {
        id: id(),
        name,
        created_at: iso(now - (90 - i * 5) * DAY),
        ip: `100.92.${i < 8 ? 0 : 1}.${11 + i * 7}`,
        ipv6: `fd57:5747::${(0x11 + i * 7).toString(16)}`,
        network_addresses: [{ net_ip: `192.168.${10 + (i % 4)}.${20 + i}/24`, mac: `02:57:47:00:00:${(16 + i).toString(16)}` }],
        connection_ip: `203.0.113.${10 + i}`,
        connected: !!up,
        last_seen: iso(now - (up ? 2000 : (i - 10) * 7 * 3600_000)),
        os,
        kernel_version: kernel,
        geoname_id,
        version: '0.1.0',
        groups: ['All', ...groups].map((g) => groupsByName.get(g)),
        ssh_enabled: false,
        user_id: x.user === undefined ? '' : users[x.user].id,
        hostname: host,
        ui_version: '',
        dns_label: label,
        login_expiration_enabled: x.user !== undefined,
        login_expired: !!x.expired,
        last_login: iso(now - i * 3 * DAY),
        inactivity_expiration_enabled: false,
        approval_required: !!x.pending,
        country_code,
        city_name,
        serial_number: i % 3 ? '' : `S${1000 + i * 37}`,
        extra_dns_labels: i === 6 ? ['files', '*.app'] : [],
        ephemeral: !!x.ephemeral,
        local_flags: {
          remote_jobs_allowed: i !== 6,
          disable_client_routes: false,
          disable_dns: i === 5,
        },
        accessible_peers_count: 0,
      },
    };
  });
}

/** 每一对设备一条线路，状态随时间推进。 */
export class Mesh {
  constructor(nodes) {
    this.nodes = nodes;
    this.links = new Map();
    for (let i = 0; i < nodes.length; i++)
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i];
        const b = nodes[j];
        let d = Math.abs(lon[a.place] - lon[b.place]);
        d = Math.min(d, 360 - d);
        const min = a.place === b.place ? 0.4 + rnd() : 6 + d * 1.15 + rnd() * 8;
        const r = rnd();
        // 少数线路丢包高，少数在忙，其余基本空闲。
        const bad = r < 0.12 ? 1.5 + rnd() * 9 : r < 0.3 ? 0.25 + rnd() : 0;
        const busy = rnd();
        this.links.set(`${i}/${j}`, {
          i,
          j,
          min,
          loss: [bad * (0.7 + rnd() * 0.6), bad * (0.4 + rnd() * 0.8)],
          peak: busy < 0.16 ? [rnd() * 9e8, rnd() * 2.6e8] : busy < 0.5 ? [rnd() * 9e6, rnd() * 3e7] : [rnd() * 9e3, rnd() * 9e3],
          phase: rnd() * 100,
          speed: 6 + rnd() * 30,
          relayed: r > 0.93,
          // 从来没有流量，所以没有连接。
          idle: busy > 0.85,
          kind: r > 0.93 ? 'tls' : r > 0.84 ? 'tcp' : 'udp',
          carriers: bad > 4 ? 32 : busy < 0.16 ? 4 : 1,
          mtu: a.place === b.place ? 1500 : [1452, 1480, 1492, 1500][Math.floor(rnd() * 4)],
          mult: [1, 1],
          total: [Math.floor(rnd() * 4e11), Math.floor(rnd() * 9e11)],
          now: null,
        });
      }
    this.t = 0;
    // 几条有代表性的线路写死，页面上才看得到各种情况。
    const set = (a, b, x) => {
      const i = nodes.findIndex((n) => n.peer.name === a);
      const j = nodes.findIndex((n) => n.peer.name === b);
      if (i < 0 || j < 0) return;
      Object.assign(this.links.get(i < j ? `${i}/${j}` : `${j}/${i}`), {
        relayed: false,
        idle: false,
        kind: 'udp',
        loss: [0, 0],
        ...x,
      });
    };
    set('香港网关', '东京 VPS', { peak: [6.4e8, 2.1e8], carriers: 4 });
    set('香港网关', '洛杉矶节点', { peak: [2.9e8, 4.6e8], loss: [2.6, 1.1], carriers: 16 });
    set('香港网关', '家里路由器', { peak: [1.7e8, 3.4e7], loss: [0.7, 0.4], carriers: 8 });
    set('香港网关', '笔记本', { peak: [6.2e7, 8e6], loss: [6.8, 3.1], carriers: 32 });
    set('香港网关', '公司网关', { peak: [4e6, 1.2e7], kind: 'tls', carriers: 2 });
    set('香港网关', '开发虚拟机', { peak: [9e5, 2e5], kind: 'tls', relayed: true, carriers: 1, min: 71 });
  }

  up(i) {
    return this.nodes[i].peer.connected && !this.nodes[i].peer.approval_required;
  }

  step(t) {
    const dt = this.t ? Math.min(5, (t - this.t) / 1000) : 1;
    this.t = t;
    for (const l of this.links.values()) {
      if (l.idle || !this.up(l.i) || !this.up(l.j)) {
        l.now = null;
        continue;
      }
      const s = t / 1000 / l.speed + l.phase;
      const wave = 0.55 + 0.32 * Math.sin(s) + 0.13 * Math.sin(s * 3.7);
      const jitter = () => 0.9 + rnd() * 0.2;
      l.mult = l.mult.map((m) => m + ((rnd() < 0.02 ? rnd() * 1.4 : 1) - m) * 0.15);
      const bps = l.peak.map((p, k) => Math.round(p * wave * jitter() * l.mult[k]));
      const load = Math.min(1, (bps[0] + bps[1]) / 1.2e9);
      const loss = l.loss.map((x) => (x === 0 ? 0 : Math.max(0, x * (0.7 + 0.6 * rnd()))));
      const fec = loss.map((x) => x > 0.2);
      l.total = l.total.map((x, k) => x + Math.round((bps[k] * dt) / 8));
      l.now = {
        bps,
        loss,
        after: loss.map((x) => (x > 6 ? x * 0.04 * rnd() : 0)),
        left: loss.map((x) => (x > 9 ? 0.02 * rnd() : 0)),
        fec,
        red: loss.map((x, k) => (fec[k] ? x * 1.6 + 2.2 : 0)),
        rtt: l.min * (1 + 0.02 * rnd()) + load * 14 + rnd() * 1.2,
      };
    }
  }

  /** 测速这类要用到线路的事，会让两台设备连上。 */
  wake(i, j) {
    const l = this.links.get(i < j ? `${i}/${j}` : `${j}/${i}`);
    if (!l.idle) return;
    l.idle = false;
    this.step(this.t);
  }

  /** 从 i 的角度看到 j 的线路。 */
  view(i, j, paths) {
    const l = this.links.get(i < j ? `${i}/${j}` : `${j}/${i}`);
    const peer = this.nodes[j].peer.id;
    const n = l.now;
    const keys = [
      'tx_bps',
      'rx_bps',
      'wire_bps',
      'loss',
      'tx_loss',
      'after_fec',
      'tx_after_fec',
      'residual',
      'tx_residual',
      'redundancy',
      'fec',
      'rtt_ms',
      'min_rtt_ms',
      'mtu',
      'kind',
      'carriers',
      'relayed',
      'relay',
      'capacity_mbps',
      'cipher',
      'tx_total',
      'rx_total',
    ];
    if (!n) return { peer, up: false, ...Object.fromEntries(keys.map((k) => [k, null])) };
    const o = i < j ? 0 : 1; // 本机发出的方向
    const r = 1 - o;
    const cap = Math.round((l.peak[o] / 1e6) * 1.3 + 180);
    const relay = l.relayed ? 'tls://sg.relay.example.com:443' : null;
    const out = {
      peer,
      up: true,
      tx_bps: n.bps[o],
      rx_bps: n.bps[r],
      wire_bps: Math.round(n.bps[o] * (1.045 + n.red[o] / 100)),
      loss: round(n.loss[r]),
      tx_loss: round(n.loss[o]),
      after_fec: round(n.after[r]),
      tx_after_fec: round(n.after[o]),
      residual: round(n.left[r]),
      tx_residual: round(n.left[o]),
      redundancy: round(n.red[o]),
      fec: n.fec[o],
      rtt_ms: round(n.rtt),
      min_rtt_ms: round(l.min),
      mtu: l.mtu,
      kind: l.kind,
      carriers: l.carriers,
      relayed: l.relayed,
      relay,
      capacity_mbps: cap,
      cipher: 'aes',
      tx_total: l.total[o],
      rx_total: l.total[r],
    };
    if (paths) {
      const n1 = Math.min(3, l.carriers);
      out.paths = Array.from({ length: n1 + 1 }, (_, k) => ({
        kind: k === n1 ? 'tls' : l.kind,
        relay: k === n1 ? 'tls://sg.relay.example.com:443' : relay,
        mtu: l.mtu,
        active: k < n1,
        dead: false,
        rtt_ms: round(n.rtt * (k === n1 ? 1.7 : 1) + k * 0.3),
        min_ms: round(l.min * (k === n1 ? 1.7 : 1)),
        mbps: k === n1 ? null : round(cap / n1),
      }));
    }
    return out;
  }

  peerTick(i, detail) {
    if (!this.up(i)) return { t: this.t, links: null };
    const links = [];
    for (let j = 0; j < this.nodes.length; j++) {
      if (j === i || this.nodes[j].peer.approval_required) continue;
      links.push(this.view(i, j, this.nodes[j].peer.id === detail));
    }
    return { t: this.t, links };
  }

  netTick(withPeers) {
    let bps = 0;
    let wire = 0;
    let lost = 0;
    let left = 0;
    let relayed = 0;
    let n = 0;
    const pairs = [];
    const peers = {};
    for (const l of this.links.values()) {
      if (!l.now) continue;
      n++;
      if (l.relayed) relayed++;
      const [x, y] = l.now.bps;
      bps += x + y;
      wire += x * (1.045 + l.now.red[0] / 100) + y * (1.045 + l.now.red[1] / 100);
      lost += x * l.now.loss[0] + y * l.now.loss[1];
      left += x * l.now.left[0] + y * l.now.left[1];
      const [i, j] = x >= y ? [l.i, l.j] : [l.j, l.i];
      pairs.push({ from: this.nodes[i].peer.id, ...this.view(i, j) });
      if (withPeers) {
        const a = (peers[this.nodes[l.i].peer.id] ??= [0, 0]);
        const b = (peers[this.nodes[l.j].peer.id] ??= [0, 0]);
        a[0] += x;
        a[1] += y;
        b[0] += y;
        b[1] += x;
      }
    }
    const top = (f, keep) =>
      pairs
        .filter(keep)
        .sort((a, b) => f(b) - f(a))
        .slice(0, 8);
    const worst = (p) => Math.max(p.loss, p.tx_loss);
    return {
      t: this.t,
      bps,
      wire_bps: Math.round(wire),
      loss: round(lost / Math.max(1, bps)),
      residual: round(left / Math.max(1, bps)),
      links_up: n,
      links_relayed: relayed,
      busiest: top(
        (p) => p.tx_bps + p.rx_bps,
        (p) => p.tx_bps + p.rx_bps > 0,
      ),
      lossy: top(worst, (p) => worst(p) > 0.2),
      ...(withPeers ? { peers } : {}),
    };
  }
}

export const round = (v, d = 3) => Math.round(v * 10 ** d) / 10 ** d;
