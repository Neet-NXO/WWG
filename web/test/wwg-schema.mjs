// API.md 里 /api/wwg/ 部分的格式。改接口时两边一起改。

const str = { type: 'string' };
const bool = { type: 'boolean' };
const num = { type: 'number' };
const int = { type: 'integer' };
const time = { type: 'string', format: 'date-time' };
const maybe = (s) => ({ ...s, nullable: true });
const list = (items) => ({ type: 'array', items });
const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
const pct = { type: 'number', minimum: 0, maximum: 100 };
const bps = { type: 'integer', minimum: 0 };
const kind = { type: 'string', enum: ['udp', 'tcp', 'tls', 'raw'] };
const obj = (properties, optional = []) => ({
  type: 'object',
  properties,
  required: Object.keys(properties).filter((k) => !optional.includes(k)),
});

const link = {
  peer: str,
  up: bool,
  tx_bps: maybe(bps),
  rx_bps: maybe(bps),
  wire_bps: maybe(bps),
  loss: maybe(pct),
  tx_loss: maybe(pct),
  after_fec: maybe(pct),
  tx_after_fec: maybe(pct),
  residual: maybe(pct),
  tx_residual: maybe(pct),
  redundancy: maybe({ type: 'number', minimum: 0 }),
  fec: maybe(bool),
  rtt_ms: maybe(num),
  min_rtt_ms: maybe(num),
  mtu: maybe(int),
  kind: maybe(kind),
  carriers: maybe(int),
  relayed: maybe(bool),
  relay: maybe(str),
  capacity_mbps: maybe(num),
  cipher: maybe(str),
  tx_total: maybe(bps),
  rx_total: maybe(bps),
  paths: list(ref('LinkPath')),
};

const speedTest = {
  id: str,
  from: str,
  to: str,
  direction: { type: 'string', enum: ['both', 'up', 'down'] },
  seconds: { type: 'integer', minimum: 3, maximum: 30 },
  status: { type: 'string', enum: ['running', 'done', 'failed', 'canceled'] },
  error: maybe(str),
  started_at: time,
  finished_at: maybe(time),
  started_by: str,
  kind: maybe(kind),
  carriers: maybe(int),
  relayed: maybe(bool),
  idle: maybe(ref('DelayStats')),
  up: maybe(ref('SpeedResult')),
  down: maybe(ref('SpeedResult')),
  samples: list(ref('SpeedSample')),
};

const exitRoute = { name: str, enabled: bool, networks: list(str), via: str, groups: list(str) };
const settings = {
  name: str,
  fec: { type: 'string', enum: ['auto', 'off'] },
  carriers: obj({ kinds: list(kind) }),
  addrs: list({ type: 'string', pattern: '^(udp|tcp|tls|raw)://.+:[0-9]+$' }),
  rotate_days: { type: 'integer', minimum: 0 },
};
const mail = {
  host: str,
  port: int,
  security: { type: 'string', enum: ['tls', 'starttls', 'none'] },
  username: str,
  from: str,
};

export const wwgSchemas = {
  WwgError: obj({ message: { type: 'string', minLength: 1 }, code: int, totp_required: bool }, ['totp_required']),
  LinkPath: obj({
    kind,
    relay: maybe(str),
    mtu: int,
    active: bool,
    dead: bool,
    rtt_ms: maybe(num),
    min_ms: maybe(num),
    mbps: maybe(num),
  }),
  Link: obj(link, ['paths']),
  Pair: obj({ ...link, from: str }, ['paths']),
  PeerTick: obj({ t: int, links: maybe(list(ref('Link'))) }),
  NetTick: obj(
    {
      t: int,
      bps: maybe(bps),
      wire_bps: maybe(bps),
      loss: maybe(pct),
      residual: maybe(pct),
      links_up: maybe(int),
      links_relayed: maybe(int),
      busiest: list(ref('Pair')),
      lossy: list(ref('Pair')),
      peers: { type: 'object', additionalProperties: list(bps) },
    },
    ['peers'],
  ),
  DelayStats: obj({ min: num, mean: num, p99: num, jitter: num }),
  SpeedResult: obj({
    rate: num,
    loss: pct,
    after_fec: pct,
    residual: pct,
    repair: num,
    rtx: num,
    dropped: num,
    delay: maybe(ref('DelayStats')),
  }),
  SpeedSample: obj({
    phase: { type: 'string', enum: ['idle', 'up', 'down'] },
    t: int,
    mbps: maybe(num),
    rtt_ms: maybe(num),
    loss: maybe(pct),
    residual: maybe(pct),
  }),
  SpeedTest: obj(speedTest, ['samples']),
  ExitRoute: obj({ id: str, ...exitRoute }),
  ExitRouteRequest: obj(exitRoute),
  GeoStatus: obj({
    installed: bool,
    type: str,
    cities: bool,
    built_at: time,
    size: int,
    credit: maybe(obj({ text: str, url: str })),
    busy: bool,
    received: int,
    total: maybe(int),
    error: str,
  }),
  MailServer: obj({ ...mail, password_set: bool }),
  MailServerRequest: obj({ ...mail, password: str }, ['password']),
  WwgSettings: obj({ ...settings, last_rotated: maybe(time), version: str }),
  WwgSettingsRequest: obj({ ...settings, last_rotated: maybe(time), version: str }, ['last_rotated', 'version']),
};

export const wwgPaths = {
  'POST /api/wwg/login': { request: obj({ email: str, password: str, code: str }, ['code']), status: 200, response: ref('User') },
  'POST /api/wwg/logout': { status: 204 },
  'GET /api/wwg/login/providers': { status: 200, response: list(obj({ id: str, type: str, name: str })) },
  'GET /api/wwg/totp': { status: 200, response: obj({ enabled: bool, required: bool }) },
  'POST /api/wwg/totp': { request: obj({ password: str }), status: 200, response: obj({ secret: str, uri: str }) },
  'POST /api/wwg/totp/confirm': { request: obj({ code: str }), status: 200, response: obj({ recovery_codes: list(str) }) },
  'POST /api/wwg/totp/disable': { request: obj({ password: str, code: str }), status: 204 },
  'GET /api/wwg/speedtests': { status: 200, response: list(ref('SpeedTest')) },
  'POST /api/wwg/speedtests': {
    request: obj({ from: str, to: str, direction: speedTest.direction, seconds: speedTest.seconds }),
    status: 201,
    response: ref('SpeedTest'),
  },
  'GET /api/wwg/speedtests/{id}': { status: 200, response: ref('SpeedTest') },
  'DELETE /api/wwg/speedtests/{id}': { status: 200 },
  'POST /api/wwg/speedtests/{id}/cancel': { status: 200, response: ref('SpeedTest') },
  // 下载的是 zip，由浏览器测试核对。
  'DELETE /api/wwg/jobs/{id}': { status: 200 },
  'GET /api/wwg/exit-routes': { status: 200, response: list(ref('ExitRoute')) },
  'POST /api/wwg/exit-routes': { request: ref('ExitRouteRequest'), status: 200, response: ref('ExitRoute') },
  'GET /api/wwg/exit-routes/{id}': { status: 200, response: ref('ExitRoute') },
  'PUT /api/wwg/exit-routes/{id}': { request: ref('ExitRouteRequest'), status: 200, response: ref('ExitRoute') },
  'DELETE /api/wwg/exit-routes/{id}': { status: 200 },
  'GET /api/wwg/settings': { status: 200, response: ref('WwgSettings') },
  'PUT /api/wwg/settings': { request: ref('WwgSettingsRequest'), status: 200, response: ref('WwgSettings') },
  'POST /api/wwg/enroll': { status: 200, response: obj({ key: str, expires: time }) },
  'POST /api/wwg/peers/{id}/login': { status: 200, response: ref('Peer') },
  'GET /api/wwg/geo': { status: 200, response: ref('GeoStatus') },
  'POST /api/wwg/geo': { request: obj({ cities: bool }), status: 200, response: ref('GeoStatus') },
  'GET /api/wwg/mail': { status: 200, response: ref('MailServer') },
  'PUT /api/wwg/mail': { request: ref('MailServerRequest'), status: 200, response: ref('MailServer') },
  'POST /api/wwg/mail/test': { request: obj({ to: str }), status: 200 },
  'POST /api/wwg/rotate': { status: 200, response: ref('WwgSettings') },
};
