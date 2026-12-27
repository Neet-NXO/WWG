import { id, iso, rnd } from './sim.mjs';

// 流量记录和“对接”各页的模拟数据和接口：通知、事件外发。

const MINUTE = 60_000;
const DAY = 86400_000;
const KEEP = '****';

/** 由服务端分页的列表：新的在前，取一页。 */
function paged(list, query, time) {
  const all = [...list].sort((a, b) => (time(a) < time(b) ? 1 : time(a) > time(b) ? -1 : 0));
  const size = Math.min(100, Number(query.get('page_size') ?? 50));
  const page = Math.max(1, Number(query.get('page') ?? 1));
  return {
    data: all.slice((page - 1) * size, page * size),
    page,
    page_size: size,
    total_records: all.length,
    total_pages: Math.ceil(all.length / size),
  };
}

const between = (query, at) => {
  const from = query.get('start_date');
  const to = query.get('end_date');
  return (!from || at >= from) && (!to || at <= to);
};

// 服务端列出全部审计名称，这里只取几种，写法与它相同。
const eventTypes = {
  'wwg.peer.pending': '设备等待批准',
  'wwg.peer.leave': '设备离开网络',
  'peer.user.add': '用户加入设备',
  'peer.login.expire': '设备登录过期',
  'network.router.delete': '删除内网路由设备',
  'user.join': '用户用身份服务登记',
  'service.user.create': '新建服务账号',
  'wwg.login.fail': '登录失败',
};

/** 几个小时里的流量，每一条由两端各报一次；经转发设备的由发起的一端和转发设备报。 */
function flows(state, peers, resources) {
  const now = Date.now();
  const by = (name) => peers.find((p) => p.name === name);
  const peerEnd = (p, port) => ({
    id: p.id,
    type: 'PEER',
    name: p.name,
    geo_location: { city_name: p.city_name, country_code: p.country_code },
    os: p.os,
    address: port ? `${p.ip}:${port}` : p.ip,
    dns_label: p.dns_label,
  });
  const resourceEnd = (r, ip, port) => ({
    id: r.id,
    type: 'HOST_RESOURCE',
    name: r.name,
    geo_location: { city_name: '', country_code: '' },
    os: null,
    address: `${ip}:${port}`,
    dns_label: r.type === 'domain' ? r.address : null,
  });
  const resource = (name) => resources.find((r) => r.name === name);
  const policy = (name) => state.policies.find((p) => p.name === name);
  // 来源、去向、协议、端口、放行的策略、被拦下、大小（发、收）
  const plan = [
    [by('笔记本'), by('香港网关'), 6, 443, '开发访问服务器', false, [40e3, 2.4e6]],
    [by('开发虚拟机'), by('东京 VPS'), 6, 22, '开发访问服务器', false, [180e3, 96e3]],
    [by('构建机'), by('法兰克福节点'), 6, 8080, '开发访问服务器', false, [310e6, 1.2e6]],
    [by('笔记本'), by('家里 NAS'), 6, 445, '家庭内部互通', false, [2.2e6, 860e6]],
    [by('笔记本'), by('洛杉矶节点'), 6, 3306, '', true, [240, 0]],
    [by('开发虚拟机'), by('公司 NAS'), 6, 445, '', true, [180, 0]],
    [by('家里 NAS'), by('家里路由器'), 17, 53, '家庭内部互通', false, [3.1e3, 8.8e3]],
    [by('构建机'), by('香港网关'), 1, 0, '开发访问服务器', false, [840, 840]],
    [by('公司 NAS'), resource('代码仓库'), 6, 443, '办公室访问代码仓库', false, [52e3, 18e6], '192.168.10.12'],
    [by('构建机'), resource('打印机'), 6, 9100, '', true, [300, 0], '192.168.10.40'],
  ];
  const out = [];
  for (let i = 0; i < 90; i++) {
    const [from, to, protocol, port, rule, blocked, [tx, rx], ip] = plan[Math.floor(rnd() * plan.length)];
    if (!from || !to) continue;
    const start = now - i * 2 * MINUTE - rnd() * MINUTE;
    const end = start + 20_000 + rnd() * 9 * MINUTE;
    const size = 0.3 + rnd() * 1.6;
    const times = 1 + Math.floor(rnd() * 4);
    const u = state.users.find((x) => x.id === from.user_id);
    const own = 40_000 + Math.floor(rnd() * 20_000);
    const routed = !to.ip;
    const router = routed ? by('公司网关') : to;
    const destination = routed ? resourceEnd(to, ip, port) : peerEnd(to, port);
    const report = (reporter, inbound) => {
      const [a, b] = inbound ? [rx, tx] : [tx, rx];
      const dropped = blocked && inbound;
      const packets = (n) => (n ? Math.ceil((n * size) / 1200) : 0);
      const flow = `${id()}-${i}`;
      out.push({
        id: `${reporter.id}-${flow}`,
        flow_id: flow,
        receive_timestamp: iso(end + 30_000),
        reporter_id: reporter.id,
        source: peerEnd(from, protocol === 1 ? 0 : own),
        destination,
        user: { id: u?.id ?? '', email: u?.email ?? '', name: u?.name ?? '' },
        policy: { id: inbound && rule ? policy(rule).id : '', name: inbound ? rule : '' },
        icmp: protocol === 1 ? { type: 8, code: 0 } : { type: 0, code: 0 },
        protocol,
        direction: inbound ? 'INGRESS' : 'EGRESS',
        rx_bytes: dropped ? Math.round(tx * size) : Math.round(b * size),
        rx_packets: dropped ? times : packets(b),
        tx_bytes: dropped ? 0 : Math.round(a * size),
        tx_packets: dropped ? 0 : packets(a),
        num_of_starts: dropped ? 0 : times,
        num_of_ends: dropped ? 0 : times,
        num_of_drops: dropped ? times : 0,
        window_start: iso(start),
        window_end: iso(end),
        events: dropped
          ? Array.from({ length: times }, (_, k) => ({ type: 'TYPE_DROP', timestamp: iso(start + k * 1000) }))
          : [
              { type: 'TYPE_START', timestamp: iso(start) },
              { type: 'TYPE_END', timestamp: iso(end) },
            ],
        routed,
      });
    };
    report(from, false);
    report(router, true);
  }
  return out;
}

export function cloudRoutes({ add, crud, need, state, peers, resources, ApiFail }) {
  const now = Date.now();
  const fresh = state.setup;
  let serial = 100;
  const next = () => ++serial;
  const log = (c, code, activity, name, target = '') => state.log(c.user.id, code, activity, target, name ? { name } : {});

  // 流量记录
  const recorded = fresh ? [] : flows(state, peers(), resources());
  add('GET', '/api/events/network-traffic', (c) => {
    const q = c.query;
    const is = (k, v) => !q.get(k) || q.get(k) === String(v);
    const text = q.get('search')?.toLowerCase();
    const happened = (e, t) => ({ TYPE_DROP: e.num_of_drops, TYPE_START: e.num_of_starts, TYPE_END: e.num_of_ends })[t] ?? 0;
    const rows = recorded.filter(
      (e) =>
        is('user_id', e.user.id) &&
        is('reporter_id', e.reporter_id) &&
        is('source_id', e.source.id) &&
        is('destination_id', e.destination.id) &&
        is('protocol', e.protocol) &&
        is('direction', e.direction) &&
        is('connection_type', e.routed ? 'ROUTED' : 'P2P') &&
        (!q.get('type') || happened(e, q.get('type')) > 0) &&
        between(q, e.window_start) &&
        (!text ||
          [e.user.email, e.source.name, e.destination.name, e.source.address, e.destination.address].some((x) =>
            x.toLowerCase().includes(text),
          )),
    );
    const page = paged(rows, q, (e) => e.window_start);
    return { ...page, data: page.data.map(({ routed: _, ...e }) => e) };
  });

  // 网址里有 down 的假装连不上。
  const undelivered = (url, enabled) =>
    enabled && /\/\/down\./.test(url ?? '') ? { last_error: `${new URL(url).hostname} 太久没有应答。` } : {};

  // 通知
  add('GET', '/api/integrations/notifications/types', () => eventTypes);
  const masked = (h) => Object.fromEntries(Object.keys(h ?? {}).map((k) => [k, KEEP]));
  const channels = fresh
    ? []
    : [
        {
          id: id(),
          type: 'email',
          target: { emails: ['admin@example.com', 'ops@example.com'] },
          event_types: ['wwg.peer.pending', 'wwg.peer.leave', 'wwg.login.fail'],
          enabled: true,
        },
        {
          id: id(),
          type: 'webhook',
          target: { url: 'https://down.example.com/wwg', headers: { Authorization: 'Bearer demo' } },
          event_types: Object.keys(eventTypes),
          enabled: true,
        },
      ];
  crud('/api/integrations/notifications/channels', channels, {
    code: 'integration',
    noun: '通知',
    name: (x) => (x.type === 'email' ? x.target.emails[0] : x.target.url),
    check: (b, old) => {
      need(!old || b.type === old.type, '通知的方式不能改，请新建一条。');
      need(b.type !== 'email' || b.target?.emails?.length > 0, '请至少写一个邮箱。');
      need(b.type !== 'webhook' || /^https?:\/\//.test(b.target?.url), '地址要以 https:// 或 http:// 开头。');
      need(
        b.event_types.every((t) => eventTypes[t]),
        '有不认识的事件。',
      );
    },
    make: ({ id: _, ...b }, old) => ({
      ...b,
      target:
        b.type === 'email'
          ? { emails: b.target.emails }
          : {
              url: b.target.url,
              headers: Object.fromEntries(
                Object.entries(b.target.headers ?? {}).map(([k, v]) => [k, v === KEEP ? (old?.target.headers[k] ?? '') : v]),
              ),
            },
    }),
    show: (x) => {
      const out = { ...x, ...undelivered(x.target.url, x.enabled) };
      return x.type === 'email' ? out : { ...out, target: { ...x.target, headers: masked(x.target.headers) } };
    },
  });

  // 发信服务器
  let mail = fresh
    ? { host: '', port: 465, security: 'tls', username: '', password: '', from: '' }
    : { host: 'smtp.example.com', port: 465, security: 'tls', username: 'wwg', password: 'demo', from: 'wwg@example.com' };
  const mailView = () => {
    const { password, ...rest } = mail;
    return { ...rest, password_set: !!password };
  };
  add('GET', '/api/wwg/mail', mailView);
  add('PUT', '/api/wwg/mail', (c) => {
    need(!c.body.host || /@/.test(c.body.from), '请填写发件人的邮箱。');
    mail = { ...mail, ...c.body };
    log(c, 'wwg.mail.update', '修改发信服务器', mail.host);
    return mailView();
  });
  add('POST', '/api/wwg/mail/test', () => {
    if (!mail.host) throw new ApiFail(412, '还没有设置发信服务器。');
    return {};
  });

  // 事件外发
  const streams = fresh
    ? []
    : [
        {
          id: next(),
          platform: 'generic_http',
          enabled: true,
          config: { url: 'https://logs.example.com/ingest/wwg', headers: 'Authorization: Bearer demo' },
          created_at: iso(now - 40 * DAY),
          updated_at: iso(now - 40 * DAY),
        },
      ];
  const headerLines = (text, f) =>
    text
      .split('\n')
      .map((line) => {
        const at = line.indexOf(':');
        const name = line.slice(0, at).trim();
        return `${name}: ${f(name, line.slice(at + 1).trim())}`;
      })
      .join('\n');
  const showStream = (s) => ({
    ...s,
    ...undelivered(s.config.url, s.enabled),
    account_id: state.account.id,
    config: Object.fromEntries(Object.entries(s.config).map(([k, v]) => [k, k === 'headers' ? headerLines(v, () => KEEP) : v])),
  });
  const keepStream = (config, old = {}) =>
    Object.fromEntries(
      Object.entries(config).map(([k, v]) => {
        if (k !== 'headers') return [k, v];
        const before = Object.fromEntries((old.headers ?? '').split('\n').map((l) => l.split(/:\s*/, 2)));
        return [k, headerLines(v, (name, x) => (x === KEEP ? before[name] : x))];
      }),
    );
  const tryStream = (s) => {
    need(s.platform === 'generic_http', 'platform 只能是 generic_http。');
    if (/refuse/.test(s.config.url)) throw new ApiFail(422, '测试事件没有送到：对方答了 403。');
  };
  const stream = (c) => {
    const s = streams.find((x) => String(x.id) === c.params[0]);
    if (!s) throw new ApiFail(404, '找不到，可能已经被删除。');
    return s;
  };
  add('GET', '/api/event-streaming', () => streams.map(showStream));
  add('POST', '/api/event-streaming', (c) => {
    const s = { ...c.body, id: next(), created_at: iso(Date.now()), updated_at: iso(Date.now()) };
    tryStream(s);
    streams.push(s);
    log(c, 'integration.create', '新建对接', s.config.url, String(s.id));
    return showStream(s);
  });
  add('GET', '/api/event-streaming/:id', (c) => showStream(stream(c)));
  add('PUT', '/api/event-streaming/:id', (c) => {
    const s = stream(c);
    const after = { ...s, config: keepStream(c.body.config, s.config), enabled: c.body.enabled, updated_at: iso(Date.now()) };
    if (after.enabled) tryStream(after);
    Object.assign(s, after);
    log(c, 'integration.update', '修改对接', s.config.url, String(s.id));
    return showStream(s);
  });
  add('DELETE', '/api/event-streaming/:id', (c) => {
    const s = stream(c);
    streams.splice(streams.indexOf(s), 1);
    log(c, 'integration.delete', '删除对接', s.config.url, String(s.id));
    return {};
  });
}
