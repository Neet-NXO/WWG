import { cloudRoutes } from './cloud.mjs';
import { id, iso, machines, makePeers, Mesh, NEVER, rnd, round } from './sim.mjs';

/** 不是 JSON 的应答，例如下载文件。 */
export class File {
  constructor(type, name, data) {
    Object.assign(this, { type, name, data });
  }
}

export class ApiFail extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

const DAY = 86400_000;
const need = (ok, message) => {
  if (!ok) throw new ApiFail(422, message);
};

const modules = [
  'accounts',
  'settings',
  'peers',
  'setup_keys',
  'groups',
  'policies',
  'posture_checks',
  'networks',
  'routes',
  'exit_nodes',
  'exit_routes',
  'dns',
  'nameservers',
  'users',
  'pats',
  'events',
  'identity_providers',
  'remote_jobs',
  'notifications',
  'event_streaming',
  'speedtests',
];

/** 真的服务端还没有全部做好。这里默认都打开，好检查每个页面；FEATURES= 可以只开其中几个。 */
const features = process.env.FEATURES?.split(',') ?? [
  'identity_providers',
  'remote_jobs',
  'network_traffic',
  'notifications',
  'event_streaming',
  'geo_check',
  'certificate_check',
  'auto_update',
  'metrics_push',
  'lazy_connection',
  'routing_dns',
  'delete_account',
];

function strong(p) {
  need(
    p?.length >= 8 && /[0-9]/.test(p) && /[A-Z]/.test(p) && /[^A-Za-z0-9]/.test(p),
    '密码至少 8 个字符，要有数字、大写字母和符号。',
  );
}

function permissions(role, blocked) {
  const admin = role === 'owner' || role === 'admin';
  const all = (v) => ({ read: v, create: v, update: v, delete: v });
  return {
    is_restricted: !admin,
    modules: Object.fromEntries(modules.map((m) => [m, admin ? all(true) : all(false)])),
    view_blocked: !admin && blocked,
    features,
  };
}

const countries = {
  CN: 'China',
  HK: 'Hong Kong',
  JP: 'Japan',
  SG: 'Singapore',
  US: 'United States',
  DE: 'Germany',
  GB: 'United Kingdom',
  FR: 'France',
  KR: 'South Korea',
  TW: 'Taiwan',
};
const blankGeo = {
  installed: false,
  type: '',
  cities: false,
  built_at: '0001-01-01T00:00:00Z',
  size: 0,
  credit: null,
  busy: false,
  received: 0,
  total: null,
  error: '',
};

export const SETUP_CODE = 'WWG2SETUP7';

export function createState({ setup }) {
  const now = Date.now();
  const user = (name, email, role, x = {}) => ({
    id: id(),
    email,
    name,
    role,
    status: 'active',
    last_login: iso(now - Math.floor(rnd() * 9) * DAY - 3600_000),
    auto_groups: [],
    is_service_user: false,
    is_blocked: false,
    pending_approval: false,
    issued: 'api',
    ...x,
  });
  const users = setup
    ? []
    : [
        user('林远', 'admin@example.com', 'owner'),
        user('陈默', 'chenmo@example.com', 'admin'),
        user('周宁', 'zhouning@example.com', 'user'),
        user('Terraform', '', 'admin', { is_service_user: true }),
        user('监控', '', 'user', { is_service_user: true }),
      ];
  const owner = users[0]?.id ?? 'system';

  const groupNames = ['All', '服务器', '出口', '办公室', '家庭', '开发'];
  const groupMin = new Map(
    groupNames.map((name) => [name, { id: id(), name, peers_count: 0, resources_count: 0, issued: 'api' }]),
  );
  if (users[1]) users[1].auto_groups = [groupMin.get('开发').id];
  const nodes = setup ? [] : makePeers(now, groupMin, users);
  const g = (n) => groupMin.get(n).id;
  const peer = (n) => nodes[machines.findIndex((m) => m[0] === n)]?.peer.id;
  for (const n of nodes) for (const x of n.peer.groups) x.peers_count++;

  const rule = (from, to, x = {}) => ({
    id: id(),
    name: x.name ?? '规则',
    description: '',
    enabled: true,
    action: 'accept',
    bidirectional: true,
    protocol: 'all',
    sources: from.map(g),
    destinations: to.map(g),
    ...x,
  });
  const policy = (name, description, rules, x = {}) => ({
    id: id(),
    name,
    description,
    enabled: true,
    source_posture_checks: [],
    rules,
    ...x,
  });

  const net = setup
    ? []
    : [
        { id: id(), name: '公司内网', description: '深圳办公室', routers: [], resources: [] },
        { id: id(), name: '家里', description: '', routers: [], resources: [] },
      ];
  const resources = new Map();
  const routers = new Map();
  if (!setup) {
    const res = (n, type, name, address, groups) => ({
      id: id(),
      type,
      name,
      description: '',
      address,
      enabled: true,
      groups: groups.map(g),
    });
    resources.set(net[0].id, [
      res(0, 'subnet', '办公网段', '192.168.10.0/24', ['办公室']),
      res(0, 'host', '打印机', '192.168.10.40/32', ['办公室']),
      res(0, 'domain', '代码仓库', 'git.corp.example.com', ['开发']),
    ]);
    resources.set(net[1].id, [res(1, 'subnet', '家庭网段', '192.168.31.0/24', ['家庭'])]);
    routers.set(net[0].id, [{ id: id(), peer: peer('公司网关'), peer_groups: [], metric: 100, masquerade: true, enabled: true }]);
    routers.set(net[1].id, [{ id: id(), peer: '', peer_groups: [g('家庭')], metric: 9999, masquerade: true, enabled: true }]);
  }
  const exits = setup
    ? []
    : [
        {
          id: id(),
          name: '香港',
          description: '日常使用',
          enabled: true,
          auto_apply: false,
          peers: [
            { peer_id: peer('香港网关'), metric: 10, enabled: true },
            { peer_id: peer('东京 VPS'), metric: 100, enabled: true },
          ],
        },
        {
          id: id(),
          name: '洛杉矶',
          description: '',
          enabled: true,
          auto_apply: false,
          peers: [{ peer_id: peer('洛杉矶节点'), metric: 100, enabled: true }],
        },
      ];
  const dev = id();
  const key = (name, type, x = {}) => ({
    id: id(),
    key: `${id().toUpperCase().slice(0, 5)}****`,
    name,
    expires: iso(now + 20 * DAY),
    type,
    valid: true,
    revoked: false,
    used_times: 0,
    last_used: NEVER,
    state: 'valid',
    auto_groups: [],
    updated_at: iso(now - 10 * DAY),
    usage_limit: 0,
    ephemeral: false,
    allow_extra_dns_labels: false,
    ...x,
  });

  const state = {
    setup,
    owner,
    passwords: new Map(users.filter((u) => !u.is_service_user).map((u) => [u.email, 'password'])),
    sessions: new Map(),
    totp: new Map(),
    users,
    invites: setup
      ? []
      : [
          {
            id: id(),
            email: 'wangyu@example.com',
            name: '王雨',
            role: 'user',
            auto_groups: [g('开发')],
            expires_at: iso(now + 2 * DAY),
            created_at: iso(now - DAY),
            expired: false,
            token: 'demo-invite',
          },
        ],
    tokens: new Map(
      users.map((u, i) => [
        u.id,
        i === 3
          ? [
              {
                id: id(),
                name: '自动部署',
                expiration_date: iso(now + 60 * DAY),
                created_by: owner,
                created_at: iso(now - 30 * DAY),
                last_used: iso(now - 3600_000),
              },
            ]
          : [],
      ]),
    ),
    groupMin,
    groups: new Map([...groupMin.values()].map((m) => [m.id, m])),
    nodes,
    mesh: new Mesh(nodes),
    keys: setup
      ? []
      : [
          key('家里的设备', 'reusable', { auto_groups: [g('家庭')], used_times: 3, last_used: iso(now - 12 * DAY) }),
          key('云服务器', 'reusable', {
            auto_groups: [g('服务器')],
            usage_limit: 10,
            used_times: 5,
            last_used: iso(now - 2 * DAY),
          }),
          key('持续集成', 'reusable', {
            auto_groups: [g('开发')],
            ephemeral: true,
            used_times: 41,
            last_used: iso(now - 3600_000),
          }),
          key('旧笔记本', 'one-off', {
            usage_limit: 1,
            used_times: 1,
            last_used: iso(now - 40 * DAY),
            valid: false,
            state: 'overused',
            expires: iso(now - 10 * DAY),
          }),
          key('给同事试用', 'one-off', { usage_limit: 1, valid: false, revoked: true, state: 'revoked' }),
        ],
    policies: setup
      ? [policy('默认', '所有设备互通', [rule(['All'], ['All'])])]
      : [
          policy('家庭内部互通', '', [rule(['家庭'], ['家庭'])]),
          policy(
            '开发访问服务器',
            '只开放 SSH 和网页',
            [
              rule(['开发'], ['服务器'], {
                protocol: 'tcp',
                port_ranges: [
                  { start: 22, end: 22 },
                  { start: 443, end: 443 },
                  { start: 8000, end: 8100 },
                ],
                bidirectional: false,
              }),
            ],
            { source_posture_checks: [dev] },
          ),
          policy('办公室访问代码仓库', '', [
            rule(['办公室'], [], {
              protocol: 'tcp',
              ports: ['22', '443'],
              bidirectional: false,
              destinations: [],
              destinationResource: { id: resources.get(net[0].id)[2].id, type: 'domain' },
            }),
          ]),
          policy('香港出口', '谁可以用香港出口', [
            rule(['开发', '家庭'], [], {
              destinations: [],
              bidirectional: false,
              destinationResource: { id: exits[0].id, type: 'exit_node' },
            }),
          ]),
          policy('临时全部互通', '迁移时用', [rule(['All'], ['All'])], { enabled: false }),
        ],
    posture: setup
      ? []
      : [
          {
            id: dev,
            name: '开发机要求',
            description: '版本够新，并且在国内或香港',
            checks: {
              nb_version_check: { min_version: '0.1.0' },
              os_version_check: { linux: { min_kernel_version: '6.1.0' } },
              geo_location_check: { locations: [{ country_code: 'CN' }, { country_code: 'HK' }], action: 'allow' },
            },
          },
        ],
    geo: setup
      ? { ...blankGeo }
      : {
          ...blankGeo,
          installed: true,
          type: 'DBIP-City-Lite',
          cities: true,
          built_at: iso(now - 25 * DAY),
          size: 131_203_072,
          credit: { text: 'IP Geolocation by DB-IP', url: 'https://db-ip.com' },
        },
    networks: net,
    resources,
    routers,
    routes: setup
      ? []
      : [
          {
            id: id(),
            network_type: 'IPv4',
            description: '机房管理网段',
            network_id: '机房管理网',
            enabled: true,
            peer: peer('法兰克福节点'),
            network: '10.20.0.0/16',
            metric: 100,
            masquerade: true,
            groups: [g('服务器')],
            keep_route: false,
            access_control_groups: [],
            skip_auto_apply: false,
          },
          {
            id: id(),
            network_type: 'Domain',
            description: '',
            network_id: '海外接口',
            enabled: true,
            peer_groups: [g('出口')],
            domains: ['api.example.net', '*.cdn.example.net'],
            metric: 9999,
            masquerade: true,
            groups: [g('开发')],
            keep_route: true,
            access_control_groups: [],
            skip_auto_apply: false,
          },
        ],
    exits,
    exitRoutes: setup
      ? []
      : [
          {
            id: id(),
            name: '测试网段走洛杉矶',
            enabled: true,
            networks: ['203.0.113.0/24', '2001:db8:100::/40'],
            via: exits[1].id,
            groups: [g('开发')],
          },
          {
            id: id(),
            name: '国内直连',
            enabled: true,
            networks: ['198.51.100.0/24', '192.0.2.0/24'],
            via: 'direct',
            groups: [g('All')],
          },
        ],
    nameservers: setup
      ? []
      : [
          {
            id: id(),
            name: '公司内部域名',
            description: '',
            nameservers: [{ ip: '192.168.10.2', ns_type: 'udp', port: 53 }],
            enabled: true,
            groups: [g('办公室'), g('开发')],
            primary: false,
            domains: ['corp.example.com'],
            search_domains_enabled: true,
          },
          {
            id: id(),
            name: '默认解析',
            description: '其余全部域名',
            nameservers: [
              { ip: '1.1.1.1', ns_type: 'udp', port: 53 },
              { ip: '9.9.9.9', ns_type: 'udp', port: 53 },
            ],
            enabled: true,
            groups: [g('All')],
            primary: true,
            domains: [],
            search_domains_enabled: false,
          },
        ],
    dns: { disabled_management_groups: setup ? [] : [g('服务器')] },
    zones: setup
      ? []
      : [
          {
            id: id(),
            name: '家里的服务',
            domain: 'home.example.com',
            enabled: true,
            enable_search_domain: false,
            distribution_groups: [g('家庭')],
            records: [
              { id: id(), name: 'nas.home.example.com', type: 'A', content: '100.92.1.74', ttl: 300 },
              { id: id(), name: 'photos.home.example.com', type: 'CNAME', content: 'nas.home.example.com', ttl: 300 },
            ],
          },
        ],
    idps: [],
    jobs: new Map(),
    events: [],
    speedtests: [],
    account: {
      id: id(),
      domain: 'example.com',
      domain_category: 'private',
      created_at: iso(now - 120 * DAY),
      created_by: owner,
      onboarding: { signup_form_pending: false, onboarding_flow_pending: false },
      settings: {
        peer_login_expiration_enabled: true,
        peer_login_expiration: 7 * 86400,
        peer_inactivity_expiration_enabled: false,
        peer_inactivity_expiration: 86400,
        regular_users_view_blocked: false,
        groups_propagation_enabled: true,
        jwt_groups_enabled: false,
        jwt_groups_claim_name: '',
        jwt_allow_groups: [],
        routing_peer_dns_resolution_enabled: true,
        dns_domain: 'wwg.internal',
        network_range: '100.92.0.0/16',
        network_range_v6: 'fd57:5747::/64',
        peer_expose_enabled: false,
        peer_expose_groups: [],
        lazy_connection_enabled: false,
        auto_update_version: 'disabled',
        auto_update_always: false,
        metrics_push_enabled: false,
        peer_login_select_account_enabled: false,
        peer_hostname_collision_rejected: false,
        pq_mlkem_mode: 'strict',
        embedded_idp_enabled: true,
        local_auth_disabled: false,
        local_mfa_enabled: false,
        ipv6_enabled_groups: [g('All')],
        extra: {
          peer_approval_enabled: true,
          user_approval_required: true,
          network_traffic_logs_enabled: !setup,
          network_traffic_logs_groups: [],
          network_traffic_packet_counter_enabled: !setup,
        },
      },
    },
    settings: {
      name: 'home',
      fec: 'auto',
      carriers: { kinds: ['udp', 'tcp', 'tls'] },
      addrs: ['udp://203.0.113.10:4433', 'tls://[2001:db8::10]:443'],
      rotate_days: 30,
      last_rotated: iso(now - 9 * DAY),
      version: '0.1.0',
    },
    step(t) {
      this.mesh.step(t);
      for (const n of nodes) if (n.peer.connected) n.peer.last_seen = iso(t);
      for (const s of this.speedtests) advance(this, s, t);
    },
  };

  state.log = (who, code, activity, target = '', meta = {}) => {
    const u = users.find((x) => x.id === who);
    state.events.unshift({
      id: String(1000 + state.events.length),
      timestamp: iso(Date.now()),
      activity,
      activity_code: code,
      initiator_id: who ?? '',
      initiator_name: u?.name ?? '系统',
      initiator_email: u?.email ?? '',
      target_id: target,
      meta,
    });
  };
  if (!setup) {
    const past = [
      [0, 'peer.setupkey.add', '设备用安装密钥加入', '测试容器', 0.02],
      [0, 'policy.update', '修改策略', '开发访问服务器', 0.2],
      [1, 'wwg.speedtest.start', '发起测速', '香港网关 到 东京 VPS', 0.3],
      [0, 'exit.node.update', '修改出口', '香港', 1.1],
      [1, 'group.add', '新建组', '开发', 2.4],
      [0, 'setupkey.revoke', '作废安装密钥', '给同事试用', 3.2],
      [0, 'peer.approve', '批准设备', '构建机', 5],
      [0, 'wwg.key.rotate', '更换网络密钥', '', 9],
      [1, 'user.invite.link.create', '新建邀请链接', '王雨', 9.4],
      [0, 'dns.zone.create', '新建域名区', '家里的服务', 12],
    ];
    state.events = past.map(([u, activity_code, activity, name, days, more], i) => ({
      id: String(900 - i),
      timestamp: iso(now - days * DAY),
      activity,
      activity_code,
      initiator_id: users[u]?.id ?? '',
      initiator_name: users[u]?.name ?? '',
      initiator_email: users[u]?.email ?? '',
      target_id: id(),
      meta: { ...(name ? { name } : {}), ...more },
    }));
    state.mesh.step(now - 1000);
    // 先补几条以前的测速结果，页面上才有东西可以比较。
    for (const [a, b, days] of [
      ['香港网关', '东京 VPS', 0.3],
      ['香港网关', '东京 VPS', 6],
      ['公司网关', '家里路由器', 2],
      ['洛杉矶节点', '香港网关', 11],
    ]) {
      const s = newTest(state, { from: peer(a), to: peer(b), direction: 'both', seconds: 10 }, users[0].id, now - days * DAY);
      advance(state, s, now);
    }
  }
  return state;
}

// ---- 测速 ----

const IDLE = 2000;

function newTest(state, { from, to, direction, seconds }, by, at) {
  const i = state.nodes.findIndex((n) => n.peer.id === from);
  const j = state.nodes.findIndex((n) => n.peer.id === to);
  state.mesh.wake(i, j);
  const l = state.mesh.view(i, j);
  const phases = [
    ['idle', IDLE],
    ...(direction !== 'down' ? [['up', seconds * 1000]] : []),
    ...(direction !== 'up' ? [['down', seconds * 1000]] : []),
  ];
  const cap = 300 + rnd() * 900;
  const plan = [];
  for (const [phase, len] of phases) {
    for (let t = 250; t <= len; t += 250) {
      const idle = phase === 'idle';
      const ramp = Math.min(1, t / 1000);
      const loss = (phase === 'down' ? l.loss : l.tx_loss) ?? 0;
      plan.push({
        phase,
        t,
        mbps: idle ? null : round(cap * (phase === 'down' ? 0.86 : 1) * (0.35 + 0.65 * ramp) * (0.95 + rnd() * 0.08), 1),
        rtt_ms: round((l.min_rtt_ms ?? 1) * (1 + rnd() * 0.03) + (idle ? rnd() * 0.6 : 4 + ramp * 6 + rnd() * 5), 1),
        loss: idle ? null : round(loss * (0.7 + rnd() * 0.6), 2),
        residual: idle ? null : 0,
      });
    }
  }
  const s = {
    id: id(),
    from,
    to,
    direction,
    seconds,
    status: 'running',
    error: null,
    started_at: iso(at),
    finished_at: null,
    started_by: by,
    kind: l.kind,
    carriers: l.carriers,
    relayed: l.relayed,
    idle: null,
    up: null,
    down: null,
    samples: [],
    plan,
    at,
    watchers: new Set(),
  };
  state.speedtests.unshift(s);
  return s;
}

const avg = (a) => a.reduce((x, y) => x + y, 0) / Math.max(1, a.length);
function delay(a) {
  const s = [...a].sort((x, y) => x - y);
  return {
    min: s[0],
    mean: round(avg(a), 1),
    p99: s[s.length - 1],
    jitter: round(avg(a.slice(1).map((v, i) => Math.abs(v - a[i]))), 2),
  };
}

function finish(state, s, status, t) {
  s.status = status;
  s.finished_at = iso(t);
  for (const phase of ['up', 'down']) {
    const part = s.samples.filter((x) => x.phase === phase);
    if (!part.length) continue;
    const loss = round(avg(part.map((x) => x.loss)), 2);
    s[phase] = {
      rate: round(avg(part.map((x) => x.mbps)), 1),
      loss,
      after_fec: 0,
      residual: 0,
      repair: loss > 0.2 ? round(loss * 1.6 + 2, 1) : 0,
      rtx: 0,
      dropped: 0,
      delay: delay(part.map((x) => x.rtt_ms)),
    };
  }
  for (const w of s.watchers) w('end', publicTest(s, true));
}

function advance(state, s, t) {
  if (s.status !== 'running') return;
  const n = Math.min(s.plan.length, Math.floor((t - s.at) / 250));
  while (s.samples.length < n) {
    const x = s.plan[s.samples.length];
    s.samples.push(x);
    for (const w of s.watchers) w('sample', x);
  }
  const idle = s.samples.filter((x) => x.phase === 'idle');
  if (!s.idle && s.samples.length > idle.length) s.idle = delay(idle.map((x) => x.rtt_ms));
  if (s.samples.length === s.plan.length) finish(state, s, 'done', t);
}

function publicTest(s, samples) {
  const { plan, at, watchers, samples: all, ...rest } = s;
  return samples ? { ...rest, samples: all } : rest;
}

// ---- 接口 ----

export function createRoutes(state) {
  const routes = [];
  const add = (method, path, run, opts = {}) =>
    routes.push({ method, re: new RegExp(`^${path.replace(/:[a-z]+/gi, '([^/]+)')}$`), run, ...opts });
  const find = (list, key) => {
    const x = list.find((v) => v.id === key);
    if (!x) throw new ApiFail(404, '找不到，可能已经被删除。');
    return x;
  };

  /** 一套标准的增删改查。 */
  function crud(base, list, { make, show = (x) => x, code, created = 'create', noun, check, name = (x) => x.name }) {
    const items = typeof list === 'function' ? list : () => list;
    const event = (ctx, verb, op, x) => state.log(ctx.user.id, `${code}.${op}`, `${verb}${noun}`, x.id, { name: name(x) });
    add('GET', base, (c) => items(c).map(show));
    add('POST', base, (c) => {
      check?.(c.body, null, c);
      const x = { id: id(), ...make(c.body, null, c) };
      items(c).push(x);
      event(c, '新建', created, x);
      return show(x);
    });
    const one = (c) => find(items(c), c.params[c.params.length - 1]);
    add('GET', `${base}/:id`, (c) => show(one(c)));
    add('PUT', `${base}/:id`, (c) => {
      const x = one(c);
      check?.(c.body, x, c);
      Object.assign(x, make(c.body, x, c));
      event(c, '修改', 'update', x);
      return show(x);
    });
    add('DELETE', `${base}/:id`, (c) => {
      const x = one(c);
      const all = items(c);
      all.splice(all.indexOf(x), 1);
      event(c, '删除', 'delete', x);
      return {};
    });
  }

  const gmin = (gid) => {
    const g = state.groups.get(gid);
    need(g, '选中的用户组不存在，可能刚被删除。');
    return g;
  };
  const peers = () => state.nodes.map((n) => n.peer);

  // 实例、登录
  add('GET', '/api/instance', () => ({ setup_required: state.setup, setup_code_required: state.setup }), { open: true });
  add('GET', '/api/instance/version', () => ({ management_current_version: '0.1.0', management_update_available: false }), {
    open: true,
  });
  add(
    'POST',
    '/api/setup',
    (c) => {
      if (!state.setup) throw new ApiFail(412, '已经有管理员了。');
      need(c.body.setup_code === SETUP_CODE, '建立码不对。');
      strong(c.body.password);
      const u = {
        id: id(),
        email: c.body.email,
        name: c.body.name,
        role: 'owner',
        status: 'active',
        last_login: NEVER,
        auto_groups: [],
        is_service_user: false,
        is_blocked: false,
        pending_approval: false,
        issued: 'api',
      };
      state.users.push(u);
      state.tokens.set(u.id, []);
      state.passwords.set(u.email, c.body.password);
      state.setup = false;
      return { user_id: u.id, email: u.email };
    },
    { open: true },
  );
  const me = (u) => ({
    ...u,
    is_current: true,
    permissions: permissions(u.role, state.account.settings.regular_users_view_blocked),
  });
  add('GET', '/api/wwg/login/providers', () => state.idps.map(({ id, type, name }) => ({ id, type, name })), { open: true });
  // 真的控制器会跳到身份服务，这里直接当作对方已经同意，每个身份服务只有一个固定的人。
  add(
    'GET',
    '/api/wwg/login/oidc/:id',
    (c) => {
      const idp = state.idps.find((x) => x.id === c.params[0]);
      const back = (why) => void c.res.setHeader('Location', why ? `/#sso_error=${encodeURIComponent(why)}` : '/');
      if (!idp) return back('没有这个身份服务。');
      let u = state.users.find((x) => x.idp_id === idp.id);
      if (!u) {
        const wait = state.account.settings.extra.user_approval_required;
        u = {
          id: id(),
          email: `sso-${idp.id.slice(-5)}@example.com`,
          name: `${idp.name}的人`,
          role: 'user',
          status: 'active',
          last_login: NEVER,
          auto_groups: [],
          is_service_user: false,
          is_blocked: wait,
          pending_approval: wait,
          issued: 'api',
          idp_id: idp.id,
        };
        state.users.push(u);
        state.tokens.set(u.id, []);
      }
      if (u.pending_approval) return back('账号已经建好，要等管理员批准之后才能登录。');
      if (u.is_blocked) return back('这个账号已被停用，请联系管理员。');
      const sid = id();
      state.sessions.set(sid, u);
      u.last_login = iso(Date.now());
      c.res.setHeader('Set-Cookie', `wwg=${sid}; HttpOnly; SameSite=Lax; Path=/`);
      back();
    },
    { open: true, status: 302 },
  );
  add(
    'POST',
    '/api/wwg/login',
    (c) => {
      const u = state.users.find((x) => x.email && x.email === c.body.email);
      if (!u || state.passwords.get(u.email) !== c.body.password) throw new ApiFail(401, '邮箱或密码不对。');
      if (u.is_blocked) throw new ApiFail(403, '这个账号已被停用，请联系管理员。');
      if (state.totp.get(u.id)?.enabled) {
        if (!c.body.code) throw new ApiFail(401, '请输入两步验证码。', { totp_required: true });
        if (c.body.code !== '123456')
          throw new ApiFail(401, '验证码不对，请用验证器里最新的 6 位数字。', { totp_required: true });
      }
      const sid = id();
      state.sessions.set(sid, u);
      u.last_login = iso(Date.now());
      c.res.setHeader('Set-Cookie', `wwg=${sid}; HttpOnly; SameSite=Strict; Path=/`);
      return me(u);
    },
    { open: true },
  );
  add(
    'POST',
    '/api/wwg/logout',
    (c) => {
      c.res.setHeader('Set-Cookie', 'wwg=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    },
    { open: true, status: 204 },
  );
  add('GET', '/api/wwg/totp', (c) => ({
    enabled: !!state.totp.get(c.user.id)?.enabled,
    required: !!state.account.settings.local_mfa_enabled,
  }));
  add('POST', '/api/wwg/totp', (c) => {
    if (c.user.idp_id) throw new ApiFail(412, '你用外部身份服务登录，密码和两步验证请在那边设置。');
    if (c.body.password !== state.passwords.get(c.user.email)) throw new ApiFail(422, '密码不对。');
    state.totp.set(c.user.id, { enabled: false });
    return {
      secret: 'JBSWY3DPEHPK3PXP',
      uri: `otpauth://totp/WWG:${encodeURIComponent(c.user.email)}?secret=JBSWY3DPEHPK3PXP&issuer=WWG`,
    };
  });
  add('POST', '/api/wwg/totp/confirm', (c) => {
    need(c.body.code === '123456', '验证码不对，请用验证器里最新的 6 位数字。');
    state.totp.set(c.user.id, { enabled: true });
    return { recovery_codes: Array.from({ length: 8 }, () => `${id().slice(0, 5)}-${id().slice(0, 5)}`) };
  });
  add(
    'POST',
    '/api/wwg/totp/disable',
    (c) => {
      if (c.body.password !== state.passwords.get(c.user.email)) throw new ApiFail(422, '密码不对。');
      state.totp.delete(c.user.id);
    },
    { status: 204 },
  );

  // 账号
  const noSettings = ({ embedded_idp_enabled, local_auth_disabled, pq_mlkem_mode, ...s }) => s;
  add('GET', '/api/accounts', () => [state.account]);
  add('PUT', '/api/accounts/:id', (c) => {
    Object.assign(state.account.settings, noSettings(c.body.settings));
    state.log(c.user.id, 'account.setting.peer.login.expiration.update', '修改设备登录有效期');
    return state.account;
  });
  add('DELETE', '/api/accounts/:id', () => ({}));

  // 用户
  const invite = ({ token, ...i }) => i;
  add('GET', '/api/users/current', (c) => me(c.user));
  add('GET', '/api/users/invites', () => state.invites.map(invite));
  add('POST', '/api/users/invites', (c) => {
    need(!state.users.some((u) => u.email === c.body.email), '这个邮箱已经有账号了。');
    const i = {
      id: id(),
      ...c.body,
      expires_at: iso(Date.now() + (c.body.expires_in ?? 259200) * 1000),
      created_at: iso(Date.now()),
      expired: false,
      token: id(),
    };
    delete i.expires_in;
    state.invites.push(i);
    state.log(c.user.id, 'user.invite.link.create', '新建邀请链接', i.id, { name: i.name });
    return { ...invite(i), invite_token: i.token };
  });
  add('POST', '/api/users/invites/:id/regenerate', (c) => {
    const i = find(state.invites, c.params[0]);
    i.token = id();
    i.expires_at = iso(Date.now() + (c.body?.expires_in ?? 259200) * 1000);
    return { invite_token: i.token, invite_expires_at: i.expires_at };
  });
  add('DELETE', '/api/users/invites/:id', (c) => {
    state.invites.splice(state.invites.indexOf(find(state.invites, c.params[0])), 1);
    return {};
  });
  const byToken = (t) => {
    const i = state.invites.find((x) => x.token === t);
    if (!i) throw new ApiFail(404, '这个邀请不存在，可能已经用过或被撤回。');
    return i;
  };
  add(
    'GET',
    '/api/users/invites/:token',
    (c) => {
      const i = byToken(c.params[0]);
      return { email: i.email, name: i.name, expires_at: i.expires_at, valid: true, invited_by: state.users[0].name };
    },
    { open: true },
  );
  add(
    'POST',
    '/api/users/invites/:token/accept',
    (c) => {
      const i = byToken(c.params[0]);
      strong(c.body.password);
      state.invites.splice(state.invites.indexOf(i), 1);
      const u = {
        id: id(),
        email: i.email,
        name: i.name,
        role: i.role,
        status: 'active',
        last_login: NEVER,
        auto_groups: i.auto_groups,
        is_service_user: false,
        is_blocked: false,
        pending_approval: false,
        issued: 'api',
      };
      state.users.push(u);
      state.tokens.set(u.id, []);
      state.passwords.set(u.email, c.body.password);
      return { success: true };
    },
    { open: true },
  );
  add('GET', '/api/users', (c) => {
    const s = c.query.get('service_user');
    return state.users
      .filter((u) => s === null || String(u.is_service_user) === s)
      .map((u) => ({ ...u, is_current: u === c.user }));
  });
  add('POST', '/api/users', (c) => {
    const u = {
      id: id(),
      email: c.body.email ?? '',
      name: c.body.name ?? '',
      role: c.body.role,
      status: 'active',
      last_login: NEVER,
      auto_groups: c.body.auto_groups,
      is_service_user: c.body.is_service_user,
      is_blocked: false,
      pending_approval: false,
      issued: 'api',
    };
    state.users.push(u);
    state.tokens.set(u.id, []);
    state.log(c.user.id, 'service.user.create', '新建服务账号', u.id, { name: u.name });
    return u;
  });
  add('PUT', '/api/users/:id', (c) => {
    const u = find(state.users, c.params[0]);
    need(
      u.role !== 'owner' || c.body.role === 'owner' || state.users.filter((x) => x.role === 'owner').length > 1,
      '至少要有一个所有者。',
    );
    Object.assign(u, {
      role: c.body.role,
      auto_groups: c.body.auto_groups,
      is_blocked: c.body.is_blocked,
      status: c.body.is_blocked ? 'blocked' : 'active',
    });
    state.log(c.user.id, 'user.role.update', '修改用户角色', u.id, { name: u.name });
    return u;
  });
  add('DELETE', '/api/users/:id', (c) => {
    const u = find(state.users, c.params[0]);
    need(u !== c.user, '不能删除自己。');
    state.users.splice(state.users.indexOf(u), 1);
    state.log(c.user.id, 'user.delete', '删除用户', u.id, { name: u.name });
    return {};
  });
  add('POST', '/api/users/:id/approve', (c) =>
    Object.assign(find(state.users, c.params[0]), { pending_approval: false, is_blocked: false }),
  );
  add('DELETE', '/api/users/:id/reject', (c) => {
    const u = find(state.users, c.params[0]);
    if (!u.pending_approval) throw new ApiFail(412, '这个用户不是在等待批准。');
    state.users.splice(state.users.indexOf(u), 1);
    return {};
  });
  add('PUT', '/api/users/:id/password', (c) => {
    const u = find(state.users, c.params[0]);
    if (u.idp_id) throw new ApiFail(412, '你用外部身份服务登录，密码和两步验证请在那边设置。');
    need(state.passwords.get(u.email) === c.body.old_password, '现在的密码不对。');
    strong(c.body.new_password);
    state.passwords.set(u.email, c.body.new_password);
    return {};
  });
  const tokens = (c) => state.tokens.get(c.params[0]) ?? [];
  add('GET', '/api/users/:id/tokens', tokens);
  add('POST', '/api/users/:id/tokens', (c) => {
    need(c.body.expires_in >= 1 && c.body.expires_in <= 365, '有效期要在 1 到 365 天之间。');
    const t = {
      id: id(),
      name: c.body.name,
      expiration_date: iso(Date.now() + c.body.expires_in * DAY),
      created_by: c.user.id,
      created_at: iso(Date.now()),
    };
    tokens(c).push(t);
    return { plain_token: `nbp_${id()}${id()}`, personal_access_token: t };
  });
  add('GET', '/api/users/:id/tokens/:token', (c) => find(tokens(c), c.params[1]));
  add('DELETE', '/api/users/:id/tokens/:token', (c) => {
    tokens(c).splice(tokens(c).indexOf(find(tokens(c), c.params[1])), 1);
    return {};
  });

  // 设备
  const node = (pid) => state.nodes[state.nodes.findIndex((n) => n.peer === find(peers(), pid))];
  const reach = (p) => (p.approval_required ? [] : peers().filter((x) => x !== p && !x.approval_required));
  add('GET', '/api/peers', () => peers().map((p) => ({ ...p, accessible_peers_count: reach(p).length })));
  add('GET', '/api/peers/:id', (c) => {
    const { accessible_peers_count, ...p } = node(c.params[0]).peer;
    return p;
  });
  add('PUT', '/api/peers/:id', (c) => {
    const p = node(c.params[0]).peer;
    need(c.body.name?.trim(), '请填写名称。');
    const was = p.approval_required;
    Object.assign(p, c.body);
    if (was && !p.approval_required) p.connected = true;
    state.log(
      c.user.id,
      was && !p.approval_required ? 'peer.approve' : 'peer.rename',
      was && !p.approval_required ? '批准设备' : '设备改名',
      p.id,
      { name: p.name },
    );
    const { accessible_peers_count, ...out } = p;
    return out;
  });
  add('DELETE', '/api/peers/:id', (c) => {
    const p = node(c.params[0]).peer;
    state.nodes.splice(
      state.nodes.findIndex((n) => n.peer === p),
      1,
    );
    state.mesh = new Mesh(state.nodes);
    state.mesh.step(Date.now());
    for (const g of p.groups) g.peers_count--;
    state.log(c.user.id, 'user.peer.delete', '删除设备', p.id, { name: p.name });
    return {};
  });
  add('GET', '/api/peers/:id/accessible-peers', (c) =>
    reach(node(c.params[0]).peer).map(
      ({ id, name, ip, ipv6, dns_label, user_id, os, country_code, city_name, geoname_id, connected, last_seen }) => ({
        id,
        name,
        ip,
        ipv6,
        dns_label,
        user_id,
        os,
        country_code,
        city_name,
        geoname_id,
        connected,
        last_seen,
      }),
    ),
  );
  const jobs = (c) => {
    if (!state.jobs.has(c.params[0])) state.jobs.set(c.params[0], []);
    return state.jobs.get(c.params[0]);
  };
  add('GET', '/api/peers/:id/jobs', jobs);
  add(
    'POST',
    '/api/peers/:id/jobs',
    (c) => {
      const { peer } = node(c.params[0]);
      if (!peer.connected) throw new ApiFail(412, '这台设备不在线。');
      if (!peer.local_flags.remote_jobs_allowed)
        throw new ApiFail(412, '这台设备没有允许远程任务，请先在设备上运行 wwg set remote_jobs=true。');
      if (jobs(c).some((j) => j.status === 'pending')) throw new ApiFail(409, '这台设备正在收集诊断资料，请等它完成。');
      // 没有值的字段不出现，不是 null。
      const j = {
        id: id(),
        created_at: iso(Date.now()),
        triggered_by: c.user.id,
        status: 'pending',
        workload: { ...c.body.workload, result: {} },
      };
      jobs(c).unshift(j);
      state.log(c.user.id, 'peer.job.create', '让设备收集诊断资料', peer.id, { name: peer.name });
      setTimeout(
        () =>
          Object.assign(j, {
            status: 'succeeded',
            completed_at: iso(Date.now()),
            workload: { ...j.workload, result: { upload_key: j.id } },
          }),
        2000,
      ).unref();
      return j;
    },
    { status: 201 },
  );
  const anyJob = (c) => {
    for (const [peer, list] of state.jobs) {
      const j = list.find((x) => x.id === c.params[0]);
      if (j) return { j, list, peer: node(peer).peer };
    }
    throw new ApiFail(404, '没有这次远程任务。');
  };
  add('GET', '/api/wwg/jobs/:id/bundle', (c) => {
    const { peer } = anyJob(c);
    state.log(c.user.id, 'wwg.job.download', '下载诊断资料', peer.id, { name: peer.name });
    // 一个空的 zip。
    return new File('application/zip', 'wwg-diagnostics.zip', Buffer.from('504b0506'.padEnd(44, '0'), 'hex'));
  });
  add('DELETE', '/api/wwg/jobs/:id', (c) => {
    const { j, list, peer } = anyJob(c);
    if (j.status === 'pending') throw new ApiFail(409, '这台设备正在收集诊断资料，请等它完成。');
    list.splice(list.indexOf(j), 1);
    state.log(c.user.id, 'wwg.job.delete', '删除诊断资料', peer.id, { name: peer.name });
    return {};
  });
  add('GET', '/api/peers/:id/jobs/:job', (c) => find(jobs(c), c.params[1]));

  // 加入密钥
  add('GET', '/api/setup-keys', () => state.keys);
  add('GET', '/api/setup-keys/:id', (c) => find(state.keys, c.params[0]));
  add('POST', '/api/setup-keys', (c) => {
    const b = c.body;
    need(b.name?.trim(), '请填写名称。');
    need(b.expires_in >= 86400 && b.expires_in <= 31536000, '有效期要在 1 天到 365 天之间。');
    b.auto_groups.forEach(gmin);
    const clear = Array.from({ length: 6 }, () => id()).join('');
    const k = {
      id: id(),
      key: `${clear.slice(0, 5)}****`,
      name: b.name,
      expires: iso(Date.now() + b.expires_in * 1000),
      type: b.type,
      valid: true,
      revoked: false,
      used_times: 0,
      last_used: NEVER,
      state: 'valid',
      auto_groups: b.auto_groups,
      updated_at: iso(Date.now()),
      usage_limit: b.usage_limit,
      ephemeral: !!b.ephemeral,
      allow_extra_dns_labels: !!b.allow_extra_dns_labels,
    };
    state.keys.push(k);
    state.log(c.user.id, 'setupkey.add', '新建安装密钥', k.id, { name: k.name });
    return { ...k, key: clear };
  });
  add('PUT', '/api/setup-keys/:id', (c) => {
    const k = find(state.keys, c.params[0]);
    Object.assign(k, c.body, c.body.revoked ? { valid: false, state: 'revoked' } : {});
    state.log(
      c.user.id,
      c.body.revoked ? 'setupkey.revoke' : 'setupkey.update',
      c.body.revoked ? '作废安装密钥' : '修改安装密钥',
      k.id,
      { name: k.name },
    );
    return k;
  });
  add('DELETE', '/api/setup-keys/:id', (c) => {
    state.keys.splice(state.keys.indexOf(find(state.keys, c.params[0])), 1);
    return {};
  });

  // 用户组
  const showGroup = (g) => {
    const members = peers()
      .filter((p) => p.groups.includes(g))
      .map((p) => ({ id: p.id, name: p.name }));
    const resources = [...state.resources.values()]
      .flat()
      .filter((r) => r.groups.includes(g.id))
      .map((r) => ({ id: r.id, type: r.type }));
    return { ...g, peers: members, peers_count: members.length, resources, resources_count: resources.length };
  };
  const setMembers = (g, b) => {
    for (const p of peers()) {
      const on = (b.peers ?? []).includes(p.id);
      const has = p.groups.includes(g);
      if (on && !has) p.groups.push(g);
      if (!on && has) p.groups.splice(p.groups.indexOf(g), 1);
    }
    for (const r of [...state.resources.values()].flat()) {
      const on = (b.resources ?? []).some((x) => x.id === r.id);
      r.groups = r.groups.filter((x) => x !== g.id);
      if (on) r.groups.push(g.id);
    }
    g.peers_count = peers().filter((p) => p.groups.includes(g)).length;
    g.resources_count = (b.resources ?? []).length;
  };
  add('GET', '/api/groups', () => [...state.groups.values()].map(showGroup));
  add('GET', '/api/groups/:id', (c) => showGroup(gmin(c.params[0])));
  add('POST', '/api/groups', (c) => {
    need(c.body.name?.trim(), '请填写名称。');
    need(![...state.groups.values()].some((g) => g.name === c.body.name), `已经有叫“${c.body.name}”的用户组。`);
    const g = { id: id(), name: c.body.name, peers_count: 0, resources_count: 0, issued: 'api' };
    state.groups.set(g.id, g);
    setMembers(g, c.body);
    state.log(c.user.id, 'group.add', '新建组', g.id, { name: g.name });
    return showGroup(g);
  });
  add('PUT', '/api/groups/:id', (c) => {
    const g = gmin(c.params[0]);
    need(g.name !== 'All', 'All 包含全部设备，不能修改。');
    g.name = c.body.name;
    setMembers(g, c.body);
    state.log(c.user.id, 'group.update', '修改组', g.id, { name: g.name });
    return showGroup(g);
  });
  add('DELETE', '/api/groups/:id', (c) => {
    const g = gmin(c.params[0]);
    const used = state.policies.find((p) => p.rules.some((r) => r.sources?.includes(g.id) || r.destinations?.includes(g.id)));
    if (used) throw new ApiFail(400, `访问策略“${used.name}”还在用这个组，请先从策略里移除。`);
    setMembers(g, {});
    state.groups.delete(g.id);
    state.log(c.user.id, 'group.delete', '删除组', g.id, { name: g.name });
    return {};
  });

  // 访问策略
  crud('/api/policies', state.policies, {
    code: 'policy',
    created: 'add',
    noun: '策略',
    check: (b) => {
      need(b.name?.trim() && b.rules?.length, '策略要有名称和至少一条规则。');
    },
    make: (b) => ({
      name: b.name,
      description: b.description ?? '',
      enabled: b.enabled,
      source_posture_checks: b.source_posture_checks ?? [],
      rules: b.rules.map((r) => ({ id: id(), ...r })),
    }),
    show: (p) => ({
      ...p,
      rules: p.rules.map((r) => ({ ...r, sources: (r.sources ?? []).map(gmin), destinations: (r.destinations ?? []).map(gmin) })),
    }),
  });
  const geo = () => {
    const g = state.geo;
    // 模拟下载：两秒多一点收完，再核对一会儿。
    if (g.busy && Date.now() >= g.until) {
      const size = g.want ? 125e6 : 8e6;
      Object.assign(g, { ...blankGeo, installed: true, cities: g.want, built_at: iso(Date.now()), size });
      g.type = `DBIP-${g.want ? 'City' : 'Country'}-Lite`;
      g.credit = { text: 'IP Geolocation by DB-IP', url: 'https://db-ip.com' };
    } else if (g.busy) g.received = Math.round(g.total * Math.min(1, 1 - (g.until - 500 - Date.now()) / 2000));
    const { want: _, until: __, ...out } = g;
    return out;
  };
  const geoReady = () => {
    if (!geo().installed) throw new ApiFail(412, '还没有地区数据库，请先下载。');
  };
  crud('/api/posture-checks', state.posture, {
    code: 'posture.check',
    noun: '合规检查',
    check: (b) => b.checks?.geo_location_check && geoReady(),
    make: (b) => ({ name: b.name, description: b.description, checks: b.checks ?? {} }),
  });

  // 内网
  const resShow = (r) => ({ ...r, groups: r.groups.map(gmin) });
  const netShow = (n) => ({
    ...n,
    routers: (state.routers.get(n.id) ?? []).map((r) => r.id),
    routing_peers_count: (state.routers.get(n.id) ?? []).reduce(
      (s, r) => s + (r.peer ? 1 : r.peer_groups.reduce((k, g) => k + gmin(g).peers_count, 0)),
      0,
    ),
    resources: (state.resources.get(n.id) ?? []).map((r) => r.id),
    policies: state.policies
      .filter((p) =>
        p.rules.some((r) =>
          (state.resources.get(n.id) ?? []).some(
            (x) => x.id === r.destinationResource?.id || r.destinations?.some((g) => x.groups.includes(g)),
          ),
        ),
      )
      .map((p) => p.id),
  });
  add('GET', '/api/networks/routers', () => [...state.routers.values()].flat());
  crud('/api/networks', state.networks, {
    code: 'network',
    noun: '内网',
    show: netShow,
    make: (b) => ({ name: b.name, description: b.description ?? '' }),
  });
  const sub = (map) => (c) => {
    find(state.networks, c.params[0]);
    if (!map.has(c.params[0])) map.set(c.params[0], []);
    return map.get(c.params[0]);
  };
  const kind = (a) =>
    /^[\d.]+$/.test(a) || /^[\d.]+\/32$/.test(a) || /\/128$/.test(a) ? 'host' : a.includes('/') ? 'subnet' : 'domain';
  crud('/api/networks/:id/resources', sub(state.resources), {
    code: 'network.resource',
    noun: '内网资源',
    show: resShow,
    make: (b) => ({
      type: kind(b.address),
      name: b.name,
      description: b.description ?? '',
      address: b.address,
      enabled: b.enabled,
      groups: b.groups,
    }),
  });
  crud('/api/networks/:id/routers', sub(state.routers), {
    code: 'network.router',
    noun: '内网路由设备',
    name: () => '',
    check: (b) => need(!!b.peer !== !!b.peer_groups?.length, '请选一台设备，或者选用户组，不能两样都选。'),
    make: (b) => ({
      peer: b.peer ?? '',
      peer_groups: b.peer_groups ?? [],
      metric: b.metric,
      masquerade: b.masquerade,
      enabled: b.enabled,
    }),
  });

  crud('/api/routes', state.routes, {
    code: 'route',
    created: 'add',
    noun: '路由',
    name: (r) => r.network_id,
    make: (b) => ({ ...b, network_type: b.domains?.length ? 'Domain' : b.network.includes(':') ? 'IPv6' : 'IPv4' }),
  });

  // 出口
  crud('/api/exit-nodes', state.exits, {
    code: 'exit.node',
    noun: '出口',
    check: (b, old) => {
      const other = state.exits.find((e) => e !== old && e.peers.some((p) => b.peers.some((x) => x.peer_id === p.peer_id)));
      need(!other, `一台设备只能属于一个出口，它已经在“${other?.name}”里了。`);
    },
    make: (b) => ({
      name: b.name,
      description: b.description ?? '',
      enabled: b.enabled,
      auto_apply: b.auto_apply ?? true,
      peers: b.peers,
    }),
  });
  crud('/api/wwg/exit-routes', state.exitRoutes, {
    code: 'wwg.exit.route',
    noun: '出口路由表',
    check: (b, old) => {
      need(b.networks?.length, '至少写一个网段。');
      const clash = state.exitRoutes.find(
        (r) => r !== old && r.networks.some((n) => b.networks.includes(n)) && r.groups.some((g) => b.groups.includes(g)),
      );
      need(!clash, `“${clash?.name}”已经给同样的设备写了同样的网段。`);
    },
    make: (b) => ({ name: b.name, enabled: b.enabled, networks: b.networks, via: b.via, groups: b.groups }),
  });

  // 域名解析
  crud('/api/dns/nameservers', state.nameservers, {
    code: 'nameserver.group',
    created: 'add',
    noun: '域名服务器',
    make: (b) => ({ ...b }),
  });
  add('GET', '/api/dns/settings', () => state.dns);
  add('PUT', '/api/dns/settings', (c) => Object.assign(state.dns, c.body));
  crud('/api/dns/zones', state.zones, {
    code: 'dns.zone',
    noun: '域名区',
    make: (b, old) => ({
      name: b.name,
      domain: b.domain,
      enabled: b.enabled ?? true,
      enable_search_domain: b.enable_search_domain,
      distribution_groups: b.distribution_groups,
      records: old?.records ?? [],
    }),
  });
  crud('/api/dns/zones/:id/records', (c) => find(state.zones, c.params[0]).records, {
    code: 'dns.zone.record',
    noun: '域名记录',
    make: (b, _old, c) => {
      const z = find(state.zones, c.params[0]);
      need(b.name === z.domain || b.name.endsWith(`.${z.domain}`), `名称要以 ${z.domain} 结尾。`);
      return { name: b.name, type: b.type, content: b.content, ttl: b.ttl };
    },
  });

  crud('/api/identity-providers', state.idps, {
    code: 'identityprovider',
    noun: '身份服务',
    make: ({ client_secret, ...b }) => b,
  });
  add('GET', '/api/wwg/geo', geo);
  add('POST', '/api/wwg/geo', (c) => {
    if (geo().busy) throw new ApiFail(409, '正在下载，请等它完成。');
    Object.assign(state.geo, { busy: true, received: 0, total: c.body.cities ? 60e6 : 4e6, error: '' });
    Object.assign(state.geo, { want: !!c.body.cities, until: Date.now() + 2500 });
    return geo();
  });
  add('GET', '/api/locations/countries', () => {
    geoReady();
    return Object.entries(countries).map(([country_code, country_name]) => ({ country_code, country_name }));
  });
  add('GET', '/api/locations/countries/:cc/cities', (c) => {
    geoReady();
    if (!state.geo.cities) throw new ApiFail(412, '现在的地区数据只到国家，要选城市，请先下载带城市的版本。');
    // 美国有上万个城市，页面要受得住。
    if (c.params[0] === 'US')
      return ['Springfield', ...Array.from({ length: 15_000 }, (_, i) => `Town ${i + 1}`)].map((city_name, i) => ({
        geoname_id: 4_000_000 + i,
        city_name,
      }));
    return c.params[0] === 'CN'
      ? [
          { geoname_id: 1796236, city_name: 'Shanghai' },
          { geoname_id: 1795565, city_name: 'Shenzhen' },
        ]
      : [{ geoname_id: 1, city_name: 'Capital' }];
  });
  add('GET', '/api/events/audit', (c) => state.events.slice(0, Number(c.query.get('limit') ?? 10_000)));

  // WWG
  add('POST', '/api/wwg/enroll', () => ({
    key: Array.from({ length: 6 }, () => id()).join(''),
    expires: iso(Date.now() + 3600_000),
  }));
  add('POST', '/api/wwg/peers/:id/login', (c) => {
    const p = node(c.params[0]).peer;
    Object.assign(p, { login_expired: false, last_login: iso(Date.now()) });
    state.log(c.user.id, 'user.peer.login', '设备重新登录', p.id, { name: p.name });
    const { accessible_peers_count, ...out } = p;
    return out;
  });
  add('GET', '/api/wwg/settings', () => state.settings);
  add('PUT', '/api/wwg/settings', (c) => {
    const { name, fec, carriers, addrs, rotate_days } = c.body;
    need(carriers.kinds.length, '至少允许一种承载。');
    state.log(c.user.id, 'wwg.settings.update', '修改 WWG 设置');
    return Object.assign(state.settings, { name, fec, carriers, addrs, rotate_days });
  });
  add('POST', '/api/wwg/rotate', (c) => {
    state.log(c.user.id, 'wwg.key.rotate', '更换网络密钥');
    return Object.assign(state.settings, { last_rotated: iso(Date.now()) });
  });

  const every = (emit, f) => {
    emit('tick', f());
    const t = setInterval(() => emit('tick', f()), 1000);
    return () => clearInterval(t);
  };
  add(
    'GET',
    '/api/wwg/live',
    (c, emit) => {
      // 第一次还没有设备报上来。
      let first = true;
      const none = {
        bps: null,
        wire_bps: null,
        loss: null,
        residual: null,
        links_up: null,
        links_relayed: null,
        busiest: [],
        lossy: [],
      };
      return every(emit, () => {
        const v = state.mesh.netTick(c.query.get('peers') === '1');
        if (first) Object.assign(v, none, v.peers && { peers: {} });
        first = false;
        return v;
      });
    },
    { stream: true },
  );
  add(
    'GET',
    '/api/wwg/live/peers/:id',
    (c, emit) => {
      node(c.params[0]);
      return every(emit, () => {
        const i = state.nodes.findIndex((n) => n.peer.id === c.params[0]);
        return i < 0 ? { t: Date.now(), links: null } : state.mesh.peerTick(i, c.query.get('detail'));
      });
    },
    { stream: true },
  );

  add('GET', '/api/wwg/speedtests', (c) => {
    const p = c.query.get('peer');
    return state.speedtests.filter((s) => !p || s.from === p || s.to === p).map((s) => publicTest(s));
  });
  add(
    'POST',
    '/api/wwg/speedtests',
    (c) => {
      const { from, to, seconds } = c.body;
      need(from !== to, '请选两台不同的设备。');
      need(seconds >= 3 && seconds <= 30, '时长要在 3 到 30 秒之间。');
      const a = node(from);
      const b = node(to);
      need(a.peer.connected && b.peer.connected, '两台设备都要在线才能测速。');
      if (state.speedtests.some((s) => s.status === 'running' && [s.from, s.to].some((x) => x === from || x === to)))
        throw new ApiFail(409, '其中一台设备正在测速，请等它结束。');
      const s = newTest(state, c.body, c.user.id, Date.now());
      const t = setInterval(() => {
        advance(state, s, Date.now());
        if (s.status !== 'running') clearInterval(t);
      }, 250);
      state.log(c.user.id, 'wwg.speedtest.start', '发起测速', s.id, { name: `${a.peer.name} 到 ${b.peer.name}` });
      return publicTest(s, true);
    },
    { status: 201 },
  );
  add('GET', '/api/wwg/speedtests/:id', (c) => publicTest(find(state.speedtests, c.params[0]), true));
  add('DELETE', '/api/wwg/speedtests/:id', (c) => {
    const s = find(state.speedtests, c.params[0]);
    if (s.status === 'running') throw new ApiFail(409, '还在测速，请先停止。');
    state.speedtests.splice(state.speedtests.indexOf(s), 1);
    return {};
  });
  add('POST', '/api/wwg/speedtests/:id/cancel', (c) => {
    const s = find(state.speedtests, c.params[0]);
    if (s.status === 'running') finish(state, s, 'canceled', Date.now());
    return publicTest(s, true);
  });
  add(
    'GET',
    '/api/wwg/speedtests/:id/live',
    (c, emit, end) => {
      const s = find(state.speedtests, c.params[0]);
      for (const x of s.samples) emit('sample', x);
      if (s.status !== 'running') {
        emit('end', publicTest(s, true));
        end();
        return;
      }
      const w = (ev, d) => {
        emit(ev, d);
        if (ev === 'end') {
          s.watchers.delete(w);
          end();
        }
      };
      s.watchers.add(w);
      return () => s.watchers.delete(w);
    },
    { stream: true },
  );

  cloudRoutes({ add, crud, need, state, peers, resources: () => [...state.resources.values()].flat(), ApiFail });
  return routes;
}
