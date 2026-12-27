// 用浏览器把每个页面的操作做一遍，同时逐字段核对每次接口往返。
//
//   npm run e2e                      用自带的模拟服务
//   WWG_API=http://… npm run e2e     用真的服务端，说明见 API.md
//   npm run e2e -- 策略 DNS           只跑名称里有这些字的几项

import { readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTcp } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { preview } from 'vite';
import { SETUP_CODE } from '../mock/api.mjs';
import { start } from '../mock/server.mjs';
import { launch } from './browser.mjs';
import { loadContract } from './contract.mjs';

const real = process.env.WWG_API;
const email = process.env.WWG_EMAIL ?? 'admin@example.com';
const password = process.env.WWG_PASSWORD ?? 'password';
const only = process.argv.slice(2);

const contract = await loadContract();
const browser = await launch();
const problems = [];
const tag = Date.now().toString(36).slice(-5);

let base;
let close;
if (real) {
  const s = await preview({ preview: { port: 0, host: '127.0.0.1', proxy: { '/api': { target: real, changeOrigin: false } } } });
  base = `http://127.0.0.1:${s.httpServer.address().port}`;
  close = () => s.close();
} else {
  const s = await start();
  base = s.url;
  close = s.close;
}

// ---- 工具 ----

/** 打开一个独立的浏览器环境。它发出的每个接口请求都会核对，报错也会记下来。 */
async function open(options = {}, url = base) {
  const context = await browser.newContext({
    baseURL: url,
    locale: 'zh-CN',
    timezoneId: 'Asia/Shanghai',
    viewport: { width: 1280, height: 860 },
    ...options,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  page.pending = [];
  /** 测试故意触发的失败，写在这里就不算问题。 */
  page.expected = [401];
  page.on('response', (r) => {
    const u = new URL(r.url());
    if (!u.pathname.startsWith('/api/') || /\/(live|bundle)(\/|$)/.test(u.pathname)) return;
    page.pending.push(
      (async () => {
        // 页面已经转到别处时读不到内容，这一次就不核对。
        const text = await r.text().catch(() => null);
        if (text === null) return;
        const req = r.request();
        let response;
        try {
          response = text ? JSON.parse(text) : undefined;
        } catch {
          problems.push(`${req.method()} ${u.pathname}：应答不是 JSON：${text.slice(0, 80)}`);
          return;
        }
        const body = req.postData();
        problems.push(
          ...contract.exchange({
            method: req.method(),
            path: u.pathname,
            request: body ? JSON.parse(body) : undefined,
            status: r.status(),
            response,
          }),
        );
        if (req.method() !== 'GET' && req.headers()['x-wwg'] !== '1')
          problems.push(`${req.method()} ${u.pathname}：没有带 X-WWG`);
      })(),
    );
  });
  page.on('pageerror', (e) => problems.push(`${page.url()} 脚本出错：${e.message}`));
  page.on('console', (m) => {
    if (m.type() !== 'error' && m.type() !== 'warning') return;
    const code = /status of (\d+)/.exec(m.text())?.[1];
    if (code && page.expected.includes(Number(code))) return;
    // 各项检查同时在跑，列出来的内网可能刚被另一项删掉。
    if (code === '404' && /\/api\/networks\/[^/]+\/resources$/.test(m.location().url)) return;
    problems.push(`${page.url()} 控制台：${m.text()} ${m.location().url}`);
  });
  page.shut = async () => {
    // 页面没读完的应答拿不到内容，最多等 3 秒。
    await Promise.race([Promise.all(page.pending), sleep(3000)]);
    await context.close();
  };
  return page;
}

/** 语言文件。操作测试都用简体中文，其他语言只看每个页面译全了没有、排不排得下。 */
const locales = Object.fromEntries(
  readdirSync(new URL('../src/locales/', import.meta.url))
    .filter((f) => f.endsWith('.json'))
    .map((f) => [f.slice(0, -5), JSON.parse(readFileSync(new URL(`../src/locales/${f}`, import.meta.url)))]),
);
const texts = (id) => Object.values(locales[id]).flatMap((o) => Object.values(o));

async function login(page, who = email, pass = password) {
  await page.goto('/');
  await page.locator('[name=email]').fill(who);
  await page.locator('[name=password]').fill(pass);
  await page.locator('button[type=submit]').click();
}

async function admin(options) {
  const page = await open(options);
  await login(page);
  await page.locator('.side').waitFor({ state: 'attached' });
  return page;
}

/** 在一个全新的控制器上建立管理员。 */
async function setup(url) {
  const page = await open({}, url);
  await page.goto(`/setup#code=${SETUP_CODE}`);
  await page.getByLabel('名字').fill('林远');
  equal(new URL(page.url()).hash, '', '建立码不留在地址栏');
  await page.getByLabel('邮箱').fill('first@example.com');
  for (const box of await page.locator('input[type=password]').all()) await box.fill('First-password1');
  await page.locator('button[type=submit]').click();
  await button(page, '添加第一台设备').waitFor();
  return page;
}

const button = (scope, name) => scope.getByRole('button', { name, exact: true });
const dialog = (page) => page.locator('dialog[open]');
const row = (page, text) => page.locator('.table tbody tr').filter({ hasText: text });
const toastText = (page, text) => page.locator('.toast').filter({ hasText: text }).first().waitFor();

/** 在可搜索的下拉框里选一项。 */
async function pick(page, label, text) {
  const d = dialog(page);
  const box = d.getByRole('combobox', { name: label, exact: true });
  await box.click();
  if (text) await box.fill(text);
  await d.locator('.pick-list [role=option]').first().click();
  await d.locator('header h2').click();
}

/** 文字输入框。选项按钮常与输入框同名，所以按种类找。 */
const field = (scope, name) => scope.getByRole('textbox', { name, exact: true });

/** 对话框里只显示一次的内容。 */
async function secrets(page, count) {
  const s = dialog(page).locator('.secret code');
  await s.nth(count - 1).waitFor();
  return s.allInnerTexts();
}

async function menu(page, text, item) {
  await row(page, text).getByRole('button', { name: '更多操作' }).click();
  await page.getByRole('menuitem', { name: item, exact: true }).click();
}

async function submit(page, name) {
  const d = dialog(page);
  const title = await d.locator('header h2').innerText();
  await button(d, name).click();
  // 关闭，或者换成下一个对话框。
  await page.waitForFunction((t) => document.querySelector('dialog[open] header h2')?.textContent !== t, title);
}

async function remove(page, text) {
  await menu(page, text, '删除');
  await submit(page, '删除');
  await row(page, text).waitFor({ state: 'detached' });
}

/** 写成 JSON，对象的键按名称排序。 */
const text = (v) =>
  JSON.stringify(v, (_, x) =>
    x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort()) : x,
  );

function equal(a, b, what) {
  if (text(a) !== text(b)) throw new Error(`${what}：应为 ${text(b)}，实际是 ${text(a)}`);
}

/** 直接问服务端，核对页面操作真的生效了。 */
const get = (page, path) => page.evaluate((p) => fetch(p).then((r) => r.json()), path);

/** 服务端有没有这个可选功能。没有时页面上不该有入口。 */
const has = async (page, feature) => !!(await get(page, '/api/users/current')).permissions.features?.includes(feature);

/** 最简单的身份服务：谁来都放行，马上跳回去。 */
async function fakeIdp() {
  const server = createServer(async (req, res) => {
    const issuer = `http://${req.headers.host}`;
    const u = new URL(req.url, issuer);
    const q = u.searchParams;
    if (u.pathname === '/auth') {
      const who = { iss: issuer, aud: q.get('client_id'), exp: Math.floor(Date.now() / 1000) + 60, nonce: q.get('nonce') };
      const code = Buffer.from(JSON.stringify({ ...who, sub: tag, email: `sso-${tag}@example.com`, name: `单点-${tag}` }));
      const back = new URL(q.get('redirect_uri'));
      back.searchParams.set('state', q.get('state'));
      back.searchParams.set('code', code.toString('base64url'));
      res.writeHead(302, { Location: back.href }).end();
      return;
    }
    let text = '';
    for await (const chunk of req) text += chunk;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify(
        req.method === 'POST'
          ? { id_token: `e30.${new URLSearchParams(text).get('code')}.x` }
          : { issuer, authorization_endpoint: `${issuer}/auth`, token_endpoint: `${issuer}/token` },
      ),
    );
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  return { issuer: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

// ---- 各项 ----

const tests = [];
const test = (name, run) => tests.push({ name, run });

test('登录失败时说明原因，成功后进入总览', async () => {
  const page = await open();
  await login(page, email, 'wrong-password');
  await page.getByRole('alert').waitFor();
  await page.getByLabel('密码').fill(password);
  await button(page, '登录').click();
  await page.locator('.net').waitFor();
  await page.locator('.side-foot .menu-trigger').click();
  await page.getByRole('menuitem', { name: '退出登录' }).click();
  await page.getByLabel('邮箱').waitFor();
  await page.shut();
});

const everywhere = [
  '/',
  '/peers',
  '/speedtests',
  '/policies',
  '/groups',
  '/posture-checks',
  '/setup-keys',
  '/networks',
  '/exits',
  '/exits/routes',
  '/routes',
  '/dns',
  '/dns/zones',
  '/dns/settings',
  '/users',
  '/users/service',
  '/users/invites',
  '/events',
  '/settings',
  '/settings/network',
  '/settings/tunnel',
  '/settings/about',
  '/me',
];
const screens = [
  ['电脑', {}],
  ['手机', { viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true }],
];
const everyScreen = Object.keys(locales).flatMap((id) => screens.map(([name, options]) => [id, name, options]));
for (const [id, name, options] of everyScreen) {
  test(`${id}，${name}：每个页面都译全了，排得下`, async () => {
    const page = await admin({ ...options, locale: id });
    const wrong = [];
    const peers = await get(page, '/api/peers');
    const nets = await get(page, '/api/networks');
    const zones = await get(page, '/api/dns/zones');
    const users = await get(page, '/api/users');
    // 只在简体中文里出现的文字，在别的语言里看到就是漏译。用户起的名字可能正好相同，不算。
    const fine = new Set([...texts(id), ...(await get(page, '/api/groups')).map((g) => g.name)]);
    // 语言文件里缺了一条时，页面上显示的是它的名称。
    const keys = Object.entries(locales['zh-Hans']).flatMap(([s, o]) => Object.keys(o).map((k) => `${s}.${k}`));
    const foreign = texts('zh-Hans').filter((x) => /[\u3400-\u9fff]/.test(x) && !fine.has(x));
    const extra = [
      ...['', '/info', '/reach', ...((await has(page, 'remote_jobs')) ? ['/jobs'] : [])].map((t) => `/peers/${peers[0].id}${t}`),
      ...nets.slice(0, 1).map((n) => `/networks/${n.id}`),
      ...zones.slice(0, 1).map((z) => `/dns/zones/${z.id}`),
      `/users/${users[0].id}`,
      ...((await has(page, 'network_traffic')) ? ['/events/traffic'] : []),
      ...((await has(page, 'notifications')) ? ['/integrations'] : []),
      ...((await has(page, 'event_streaming')) ? ['/integrations/events'] : []),
    ];
    for (const path of [...everywhere, ...extra]) {
      await page.goto(path);
      await page.locator('main.page h1').waitFor();
      await page.waitForFunction(() => !document.querySelector('.loading'));
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      if (wide > 0) wrong.push(`${path} 横向超出 ${wide} 像素`);
      const cut = await page.evaluate(() =>
        Math.max(0, ...[...document.querySelectorAll('.table-scroll')].map((t) => t.scrollWidth - t.clientWidth)),
      );
      if (cut > 1) wrong.push(`${path} 的表格被截掉 ${cut} 像素`);
      const left = await page.evaluate(
        (list) => {
          const bad = new Set(list);
          const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          const found = [];
          while (walk.nextNode()) {
            const x = walk.currentNode.data.trim();
            if (bad.has(x)) found.push(x);
          }
          return found;
        },
        [...foreign, ...keys],
      );
      if (left.length) wrong.push(`${path} 没有翻译：${left.join('、')}`);
      // 手机上一页不该拉很长：列表分页，其余的分节折叠。
      const tall = await page.evaluate(() => document.documentElement.scrollHeight / innerHeight);
      if (options.isMobile && tall > 1.3) wrong.push(`${path} 在手机上有 ${tall.toFixed(1)} 屏长`);
      const notice = await page.locator('.notice.bad').count();
      if (notice) wrong.push(`${path} 显示了错误：${await page.locator('.notice.bad').first().innerText()}`);
    }
    await page.goto('/no-such-page');
    await page.getByText(locales[id].app.page_not_found).waitFor();
    await page.shut();
    if (wrong.length) throw new Error(wrong.join('\n'));
  });
}

test('手机：菜单、列表翻页、长表单一次展开一节', async () => {
  const page = await admin({ viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true });
  await button(page, '打开菜单').click();
  await page.getByRole('link', { name: '设备', exact: true }).click();
  await page.locator('main h1').getByText('设备').waitFor();
  const total = (await get(page, '/api/peers')).length;
  equal(await page.locator('.table tbody tr').count(), Math.min(8, total), '第一页的行数');
  if (total > 8) {
    const first = await page.locator('.table tbody tr').first().innerText();
    await button(page, '下一页').click();
    await page.getByText(`9–${Math.min(16, total)}，共 ${total} 条`).waitFor();
    if ((await page.locator('.table tbody tr').first().innerText()) === first) throw new Error('翻页后还是原来的内容');
  }
  await page.goto('/policies');
  await button(page, '新建访问策略').click();
  const d = dialog(page);
  await field(d, '名称').fill(`手机-${tag}`);
  equal(await d.getByLabel('协议').isVisible(), false, '规则先折着');
  await d.getByRole('button', { name: /^规则/ }).click();
  await d.getByLabel('协议').waitFor();
  equal(await field(d, '名称').isVisible(), false, '展开规则后名称收起');
  // 折起来的一节里写错了也要说出来，填好的内容不会丢。
  await button(d, '新建').click();
  await d.getByText('请选择来源').waitFor();
  await d.getByRole('button', { name: /^名称/ }).click();
  equal(await field(d, '名称').inputValue(), `手机-${tag}`, '名称还在');
  await page.shut();
});

test('用户组：新建、改名、删除', async () => {
  const page = await admin();
  await page.goto('/groups');
  await button(page, '新建用户组').click();
  await field(dialog(page), '名称').fill(`组-${tag}`);
  await pick(page, '设备');
  await submit(page, '新建');
  await row(page, `组-${tag}`).click();
  await field(dialog(page), '名称').fill(`改名-${tag}`);
  await submit(page, '保存');
  const g = (await get(page, '/api/groups')).find((x) => x.name === `改名-${tag}`);
  equal(g?.peers_count, 1, '改名后设备还在组里');
  await remove(page, `改名-${tag}`);
  await page.shut();
});

test('加入密钥：新建后显示一次，停用，删除', async () => {
  const page = await admin();
  await page.goto('/setup-keys');
  await button(page, '新建加入密钥').click();
  await field(dialog(page), '名称').fill(`密钥-${tag}`);
  await dialog(page).getByText('多次', { exact: true }).click();
  await dialog(page).getByLabel('最多用几次').fill('5');
  await dialog(page).getByRole('switch', { name: '允许设备自带额外域名' }).click();
  await submit(page, '新建');
  const shown = await secrets(page, 2);
  if (shown[1].length < 20) throw new Error(`没有显示完整的加入密钥：${shown}`);
  await dialog(page).getByRole('tab', { name: '安卓手机' }).click();
  await dialog(page).getByRole('img', { name: '加入密钥的二维码' }).waitFor();
  equal(await secrets(page, 1), [shown[1]], '给手机的加入密钥');
  await button(dialog(page), '完成').click();
  await row(page, `密钥-${tag}`).waitFor();
  const k = (await get(page, '/api/setup-keys')).find((x) => x.name === `密钥-${tag}`);
  equal([k.usage_limit, k.type, k.valid, k.allow_extra_dns_labels], [5, 'reusable', true, true], '保存的内容');
  if (shown[1].includes(k.key) || k.key === shown[1]) throw new Error('列表里不应该再给出完整的加入密钥');
  await menu(page, `密钥-${tag}`, '停用');
  await submit(page, '停用');
  await page.getByText(/^全部 /).click();
  await row(page, `密钥-${tag}`).getByText('已停用').waitFor();
  await remove(page, `密钥-${tag}`);
  await page.shut();
});

test('设备：附加的域名带上后缀显示，能搜到', async () => {
  const page = await admin();
  const p = (await get(page, '/api/peers')).find((x) => x.extra_dns_labels.includes('*.app'));
  await page.goto(`/peers/${p.id}/info`);
  await page.getByText(`*.app.${p.dns_label.replace(/^[^.]+\./, '')}`, { exact: true }).waitFor();
  await page.goto('/peers');
  await page.getByLabel('搜索名称、地址、用户组').fill('*.app');
  await row(page, p.name).waitFor();
  await page.shut();
});

test('访问策略：端口和范围、改一处不丢其他内容、开关、删除', async () => {
  const page = await admin();
  await page.goto('/policies');
  await button(page, '新建访问策略').click();
  const d = dialog(page);
  await field(d, '名称').fill(`策略-${tag}`);
  await button(d, '新建').click();
  await d.getByText('请选择来源。').waitFor();
  await pick(page, '来源用户组');
  await pick(page, '目标用户组');
  await d.getByLabel('协议').selectOption({ label: 'TCP' });
  await d.getByLabel('端口').fill('22, 99999');
  await button(d, '新建').click();
  await d.locator('footer').getByText('99999').waitFor();
  await d.getByLabel('端口').fill('22, 8000-8100');
  await submit(page, '新建');
  const read = async () => (await get(page, '/api/policies')).find((x) => x.name.startsWith(`策略-${tag}`));
  const before = await read();
  equal(
    before.rules[0].port_ranges,
    [
      { start: 22, end: 22 },
      { start: 8000, end: 8100 },
    ],
    '端口',
  );
  await row(page, `策略-${tag}`).getByText(`策略-${tag}`).click();
  await field(dialog(page), '说明').fill('说明文字');
  await submit(page, '保存');
  const after = await read();
  equal(after.description, '说明文字', '说明');
  equal({ ...after.rules[0], id: 0 }, { ...before.rules[0], id: 0 }, '规则不变');
  await row(page, `策略-${tag}`).getByRole('switch').click();
  await toastText(page, '已停用');
  equal((await read()).enabled, false, '停用');
  await remove(page, `策略-${tag}`);
  await page.shut();
});

/** 只用来填表的 CA 证书，私钥没有留。 */
const TEST_CA = `-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUBfB4ECaNpX2XQmYznmY66/mmxTIwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLV1dHIHRlc3QgQ0EwIBcNMjYxMjI2MTkzOTM4WhgPMjEyNjEy
MDIxOTM5MzhaMBYxFDASBgNVBAMMC1dXRyB0ZXN0IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEUZ1R5CAhYAfrQCSIlHSsQ9Cn7nyd8Cdonqb90hvVsrVLI4UH
40aR/sx9J5hVm/DnT6AKVuhN2rF5OBiSnEvVc6NTMFEwHQYDVR0OBBYEFDolsWIy
FiONQbUyl2M42Pwkh0DbMB8GA1UdIwQYMBaAFDolsWIyFiONQbUyl2M42Pwkh0Db
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAMmVfqS7EAgd6kTd
M99oDVYYPbH/uVSqx624Ty9PDkGDAiAppKHWGT2SrlVk9K8mxz2LUK+ApxXl2ZNk
tEWc3EbJzw==
-----END CERTIFICATE-----`;

test('合规检查：几种要求一起保存，改了还在', async () => {
  const page = await admin();
  await page.goto('/posture-checks');
  await button(page, '新建合规检查').click();
  const d = dialog(page);
  await field(d, '名称').fill(`检查-${tag}`);
  await d.getByRole('switch', { name: 'WWG 版本' }).check();
  await d.getByLabel('最低版本', { exact: true }).fill('0.1.0');
  await d.getByRole('switch', { name: '系统版本' }).check();
  await d.getByLabel('Linux 内核 的最低版本').fill('6.1');
  await d.getByLabel('macOS 的最低版本').fill('15.0');
  const kinds = ['nb_version_check', 'os_version_check', 'peer_network_range_check'];
  const geo = await has(page, 'geo_check');
  equal(await d.getByRole('switch', { name: '所在地区' }).count(), geo ? 1 : 0, '按地区检查');
  // 没有下载地区数据的控制器上选不了国家。
  if (geo && (await get(page, '/api/wwg/geo')).installed) {
    await d.getByRole('switch', { name: '所在地区' }).check();
    await pick(page, '国家和地区');
    kinds.push('geo_location_check');
  }
  await d.getByRole('switch', { name: '所在网络' }).check();
  await field(d, '网段').fill('192.168.1.0/24');
  await d.getByRole('switch', { name: '正在运行的程序' }).check();
  await d.getByLabel('Linux 路径').fill('/usr/bin/clamd');
  kinds.push('process_check');
  if (await has(page, 'certificate_check')) {
    await d.getByRole('switch', { name: '设备证书' }).check();
    const box = field(d, 'CA 证书');
    await box.fill('-----BEGIN EC PRIVATE KEY-----');
    await button(d, '新建').click();
    await d.getByText('里面有私钥').waitFor();
    await box.fill(`${TEST_CA}\n`);
    await d.getByText('已识别 1 份证书').waitFor();
    kinds.push('certificate_check');
  }
  await submit(page, '新建');
  const read = async () => (await get(page, '/api/posture-checks')).find((x) => x.name === `检查-${tag}`);
  const before = await read();
  equal(Object.keys(before.checks).sort(), kinds.sort(), '检查项');
  await row(page, `检查-${tag}`).click();
  await submit(page, '保存');
  equal((await read()).checks, before.checks, '原样保存后不变');
  await remove(page, `检查-${tag}`);
  await page.shut();
});

test('按地区检查：下载数据，选国家和城市', async () => {
  if (!real) {
    const s = await start({ setup: true });
    try {
      const page = await setup(s.url);
      await page.goto('/posture-checks');
      await button(page, '新建合规检查').click();
      await dialog(page).getByRole('switch', { name: '所在地区' }).check();
      await dialog(page).getByText('先下载才能按地区检查').waitFor();
      await button(dialog(page), '下载').click();
      await dialog(page).locator('progress').waitFor();
      await field(dialog(page), '名称').fill('只到国家');
      await pick(page, '国家和地区', 'US');
      equal(await dialog(page).getByLabel('美国的城市').count(), 0, '数据只到国家时不能选城市');
      await submit(page, '新建');
      await page.getByText('只到国家').first().waitFor();
      await button(page, '更新或更换').click();
      await page.getByText('国家和城市', { exact: true }).click();
      await page.getByText('下载 60 MB').waitFor();
      await button(page, '下载最新的').click();
      await page.getByText(/已收到 .+，共 60.0 MB/).waitFor();
      await page.locator('.facts').getByText('国家和城市').waitFor();
      await page.shut();
    } finally {
      s.close();
    }
  }
  const page = await admin();
  if (!(await has(page, 'geo_check'))) {
    await page.shut();
    return '跳过';
  }
  await page.goto('/posture-checks');
  await page.getByRole('heading', { name: '地区数据库' }).waitFor();
  const { cities, credit } = await get(page, '/api/wwg/geo');
  if (credit) equal(await page.getByRole('link', { name: credit.text }).getAttribute('href'), credit.url, '数据来源');
  const all = await get(page, '/api/locations/countries');
  await button(page, '新建合规检查').click();
  const d = dialog(page);
  await field(d, '名称').fill(`地区-${tag}`);
  await d.getByRole('switch', { name: '所在地区' }).check();
  const codes = all.slice(0, 2).map((c) => c.country_code);
  // 名称由浏览器给出，与 Node 的不一定相同。
  const nameOf = (code) => page.evaluate((c) => new Intl.DisplayNames(['zh-Hans'], { type: 'region' }).of(c), code);
  for (const code of codes) await pick(page, '国家和地区', await nameOf(code));
  const want = [{ country_code: codes[1] }];
  if (cities) {
    const list = await get(page, `/api/locations/countries/${codes[0]}/cities`);
    const names = [...new Set(list.map((c) => c.city_name))].slice(0, 2);
    for (const name of names) await pick(page, `${await nameOf(codes[0])}的城市`, name);
    want.unshift(...names.map((city_name) => ({ country_code: codes[0], city_name })));
  } else want.unshift({ country_code: codes[0] });
  await submit(page, '新建');
  const read = async () => (await get(page, '/api/posture-checks')).find((x) => x.name === `地区-${tag}`).checks;
  equal(await read(), { geo_location_check: { action: 'allow', locations: want } }, '保存的地区');
  await row(page, `地区-${tag}`).click();
  await submit(page, '保存');
  equal(await read(), { geo_location_check: { action: 'allow', locations: want } }, '原样保存后不变');
  if (!real) {
    // 一个国家上万个城市时，只画出最前面的几十个。
    await row(page, `地区-${tag}`).click();
    await pick(page, '国家和地区', '美国');
    const box = dialog(page).getByRole('combobox', { name: '美国的城市' });
    await box.click();
    await dialog(page).getByText('还有 14941 个').waitFor();
    await box.fill('springf');
    await dialog(page).getByRole('option', { name: 'Springfield' }).click();
    await button(dialog(page), '取消').click();
  }
  await remove(page, `地区-${tag}`);
  await page.shut();
});

test('内网：加资源、放行、加转发设备', async () => {
  const page = await admin();
  await page.goto('/networks');
  await button(page, '新建内网').click();
  await field(dialog(page), '名称').fill(`内网-${tag}`);
  await submit(page, '新建');
  await page.waitForURL(/\/networks\/.+/);
  await button(page, '添加资源').click();
  let d = dialog(page);
  await field(d, '名称').fill(`主机-${tag}`);
  await field(d, '地址').fill('192.168.77.300');
  await button(d, '添加').click();
  await d.locator('footer').getByText('地址要写成').waitFor();
  await field(d, '地址').fill('192.168.77.30');
  await submit(page, '添加');
  // 接着自动打开“新建访问策略”，目标已经填好。
  await dialog(page).getByText('新建访问策略').waitFor();
  await pick(page, '来源用户组');
  await submit(page, '新建');
  await button(page, '添加转发设备').click();
  await pick(page, '设备');
  await submit(page, '添加');
  const n = (await get(page, '/api/networks')).find((x) => x.name === `内网-${tag}`);
  equal([n.resources.length, n.routing_peers_count, n.policies.length], [1, 1, 1], '资源、转发设备、策略');
  await page.goto('/policies');
  await remove(page, `访问主机-${tag}`);
  await page.goto('/networks');
  await remove(page, `内网-${tag}`);
  await page.shut();
});

test('出口：新建、放行、按网段指定', async () => {
  const page = await admin();
  await page.goto('/exits');
  await button(page, '新建出口').click();
  let d = dialog(page);
  await field(d, '名称').fill(`出口-${tag}`);
  await pick(page, '出口设备');
  await d.getByRole('combobox', { name: '出口设备' }).click();
  await d.locator('.pick-list [role=option]').nth(1).click();
  await d.locator('header h2').click();
  await d.locator('.mini input[type=number]').first().fill('5');
  await submit(page, '新建');
  await dialog(page).getByText('新建访问策略').waitFor();
  await button(dialog(page), '取消').click();
  const e = (await get(page, '/api/exit-nodes')).find((x) => x.name === `出口-${tag}`);
  equal([e.peers.length, e.peers[0].metric, e.auto_apply], [2, 5, true], '出口设备');
  await page.goto('/exits/routes');
  await button(page, '新建分流规则').click();
  d = dialog(page);
  await field(d, '名称').fill(`分流-${tag}`);
  await d.getByLabel('目的网段').fill('8.8.4.0/24\n2001:4860:77::/48');
  await d.getByLabel('走', { exact: true }).selectOption({ label: `出口 出口-${tag}` });
  await pick(page, '对哪些设备生效');
  await submit(page, '新建');
  const r = (await get(page, '/api/wwg/exit-routes')).find((x) => x.name === `分流-${tag}`);
  equal([r.networks, r.via], [['8.8.4.0/24', '2001:4860:77::/48'], e.id], '分流规则');
  await remove(page, `分流-${tag}`);
  await page.goto('/exits');
  await remove(page, `出口-${tag}`);
  await page.shut();
});

test('网络路由：网段、改成域名、停用', async () => {
  const page = await admin();
  await page.goto('/routes');
  await button(page, '新建网络路由').click();
  const d = dialog(page);
  await field(d, '名称').fill(`路由-${tag}`);
  await field(d, '网段').fill('10.77.0.0/16');
  await pick(page, '转发设备');
  await pick(page, '分发给');
  await submit(page, '新建');
  await row(page, `路由-${tag}`).getByText(`路由-${tag}`).click();
  await dialog(page).getByText('域名', { exact: true }).click();
  await field(dialog(page), '域名').fill('a.example.com\n*.b.example.com');
  await submit(page, '保存');
  const r = (await get(page, '/api/routes')).find((x) => x.network_id === `路由-${tag}`);
  equal(r.domains, ['a.example.com', '*.b.example.com'], '域名');
  await row(page, `路由-${tag}`).getByRole('switch').click();
  await toastText(page, '已停用');
  await remove(page, `路由-${tag}`);
  await page.shut();
});

test('DNS：服务器、自建域名和记录、不接管的组', async () => {
  const page = await admin();
  await page.goto('/dns');
  await button(page, '添加 DNS 服务器').click();
  let d = dialog(page);
  await button(d, 'Cloudflare').click();
  await field(d, '名称').fill(`服务器-${tag}`);
  await d.getByLabel('服务器地址').fill('1.1.1.1\n[2001:db8::53]:5353');
  await d.getByText('只有指定的').click();
  await field(d, '域名').fill('corp.example.com');
  await pick(page, '对哪些设备生效');
  await submit(page, '添加');
  const n = (await get(page, '/api/dns/nameservers')).find((x) => x.name === `服务器-${tag}`);
  equal(
    [n.nameservers, n.primary, n.domains],
    [
      [
        { ip: '1.1.1.1', ns_type: 'udp', port: 53 },
        { ip: '2001:db8::53', ns_type: 'udp', port: 5353 },
      ],
      false,
      ['corp.example.com'],
    ],
    'DNS 服务器',
  );
  await remove(page, `服务器-${tag}`);

  await page.goto('/dns/zones');
  await button(page, '新建域名').click();
  await field(dialog(page), '域名').fill(`z${tag}.test`);
  await pick(page, '对哪些设备生效');
  await submit(page, '新建');
  await page.waitForURL(/\/dns\/zones\/.+/);
  await button(page, '添加记录').click();
  d = dialog(page);
  await field(d, '名称').fill('nas');
  await d.getByLabel('指向').fill('192.168.77.1');
  await submit(page, '添加');
  await row(page, `nas.z${tag}.test`).click();
  await dialog(page).getByLabel('指向').fill('192.168.77.2');
  await submit(page, '保存');
  const z = (await get(page, '/api/dns/zones')).find((x) => x.domain === `z${tag}.test`);
  equal(
    z.records.map((r) => [r.name, r.type, r.content]),
    [[`nas.z${tag}.test`, 'A', '192.168.77.2']],
    '记录',
  );
  await remove(page, `nas.z${tag}.test`);
  await page.getByRole('button', { name: '更多操作' }).click();
  await page.getByRole('menuitem', { name: '删除' }).click();
  await submit(page, '删除');
  await page.waitForURL(/\/dns\/zones$/);

  await page.goto('/dns/settings');
  const before = await get(page, '/api/dns/settings');
  const box = page.getByRole('combobox', { name: '用户组' });
  await box.click();
  await page.locator('[role=option][aria-selected=false]').first().click();
  await toastText(page, '已保存');
  const after = await get(page, '/api/dns/settings');
  equal(after.disabled_management_groups.length, before.disabled_management_groups.length + 1, '不接管的组');
  await box.press('Backspace');
  await page.waitForFunction(
    (len) =>
      fetch('/api/dns/settings')
        .then((r) => r.json())
        .then((s) => s.disabled_management_groups.length === len),
    before.disabled_management_groups.length,
  );
  await page.shut();
});

test('用户：邀请、对方设密码登录、只看到该看的、停用、删除', async () => {
  const page = await admin();
  const who = `u${tag}@example.com`;
  await page.goto('/users');
  await button(page, '邀请用户').click();
  const d = dialog(page);
  await d.getByLabel('邮箱').fill(who);
  await d.getByLabel('姓名').fill(`用户-${tag}`);
  await submit(page, '生成邀请链接');
  const link = await dialog(page).locator('.secret code').innerText();
  await button(dialog(page), '完成').click();

  const guest = await open();
  await guest.goto(new URL(link).pathname);
  await guest.getByText(who).waitFor();
  await guest.getByLabel('密码').fill('guest-password');
  await button(guest, '建立账号').click();
  await guest.getByText('密码里还缺数字、大写字母').waitFor();
  await guest.getByLabel('密码').fill('Guest-password1');
  await button(guest, '建立账号').click();
  await guest.getByLabel('邮箱').waitFor();
  await login(guest, who, 'Guest-password1');
  await guest.locator('.page').waitFor();
  equal(await guest.getByRole('navigation', { name: '主菜单' }).getByText('设置').count(), 0, '普通用户看不到设置');
  await guest.goto('/me');
  await button(guest, '修改密码').click();
  await dialog(guest).getByLabel('现在的密码').fill('Guest-password1');
  await dialog(guest).getByLabel('新密码', { exact: true }).fill('New-password2');
  await dialog(guest).getByLabel('再输入一次新密码').fill('New-password2');
  await submit(guest, '修改');
  await guest.goto('/peers');
  await button(guest, '添加设备').first().click();
  await submit(guest, '生成加入密钥');
  const mine = await secrets(guest, 2);
  if (mine[1].length < 20) throw new Error(`普通用户没有拿到加入密钥：${mine}`);
  await guest.shut();

  await page.goto('/users');
  await row(page, who).click();
  await page.waitForURL(/\/users\/.+/);
  await button(page, '修改').click();
  await dialog(page).getByLabel('角色').selectOption({ label: '审计员' });
  await submit(page, '保存');
  await page.locator('.facts').getByText('审计员').waitFor();
  await page.getByRole('button', { name: '更多操作' }).click();
  await page.getByRole('menuitem', { name: '停用' }).click();
  await submit(page, '停用');
  await page.locator('.facts').getByText('已停用').waitFor();
  await page.getByRole('button', { name: '更多操作' }).click();
  await page.getByRole('menuitem', { name: '删除' }).click();
  await submit(page, '删除');
  await page.waitForURL(/\/users$/);
  await row(page, who).waitFor({ state: 'detached' });
  await page.shut();
});

test('邀请：重新生成后旧链接失效，撤回', async () => {
  const page = await admin();
  const who = `i${tag}@example.com`;
  await page.goto('/users/invites');
  await button(page, '邀请用户').click();
  await dialog(page).getByLabel('邮箱').fill(who);
  await dialog(page).getByLabel('姓名').fill(`邀请-${tag}`);
  await submit(page, '生成邀请链接');
  const old = await dialog(page).locator('.secret code').innerText();
  await button(dialog(page), '完成').click();
  await menu(page, who, '重新生成链接');
  await submit(page, '重新生成');
  const link = await dialog(page).locator('.secret code').innerText();
  if (link === old) throw new Error('重新生成后链接没有变');
  await button(dialog(page), '完成').click();
  const guest = await open();
  guest.expected.push(404);
  await guest.goto(new URL(old).pathname);
  await guest.locator('.notice').waitFor();
  await guest.shut();
  await menu(page, who, '撤回');
  await submit(page, '撤回');
  await row(page, who).waitFor({ state: 'detached' });
  await page.shut();
});

test('服务账号和访问令牌', async () => {
  const page = await admin();
  await page.goto('/users/service');
  await button(page, '新建服务账号').click();
  await field(dialog(page), '名称').fill(`服务-${tag}`);
  await submit(page, '新建');
  await page.waitForURL(/\/users\/[^/]+$/);
  await button(page, '新建令牌').click();
  await field(dialog(page), '名称').fill(`令牌-${tag}`);
  await submit(page, '新建');
  const token = await dialog(page).locator('.secret code').innerText();
  if (token.length < 20) throw new Error('没有显示令牌');
  await button(dialog(page), '已经保存').click();
  await remove(page, `令牌-${tag}`);
  await page.getByRole('button', { name: '更多操作' }).click();
  await page.getByRole('menuitem', { name: '删除' }).click();
  await submit(page, '删除');
  await page.waitForURL(/\/users\/service$/);
  await page.shut();
});

test('两步验证：开启、用验证码登录、关闭', async () => {
  // 真的服务端要按密钥算验证码，这里只在模拟服务上做。
  if (real) return '跳过';
  const page = await admin();
  await page.goto('/me');
  await button(page, '开启两步验证').click();
  await dialog(page).getByLabel('先确认密码').fill(password);
  await button(dialog(page), '下一步').click();
  await dialog(page).locator('.qr').waitFor();
  await dialog(page).getByLabel('验证器显示的 6 位数字').fill('123456');
  await button(dialog(page), '开启').click();
  await button(dialog(page), '已经保存').click();
  const other = await open();
  await login(other);
  await other.getByLabel('两步验证码').fill('000000');
  await button(other, '登录').click();
  await other.getByRole('alert').waitFor();
  await other.getByLabel('两步验证码').fill('123456');
  await button(other, '登录').click();
  await other.locator('.net').waitFor();
  await other.shut();
  await button(page, '关闭两步验证').click();
  await dialog(page).getByLabel('密码', { exact: true }).fill(password);
  await dialog(page).getByLabel('验证码或恢复码').fill('123456');
  await submit(page, '确认关闭');
  await page.getByText('没有开启').waitFor();
  await page.shut();
});

test('设置：改了才出现保存，保存后只变改过的', async () => {
  const page = await admin();
  const read = async () => (await get(page, '/api/accounts'))[0].settings;
  await page.goto('/settings');
  const before = await read();
  equal(await button(page, '保存').count(), 0, '没改时没有保存按钮');
  const sw = page.getByRole('switch', { name: '拒绝重名的设备' });
  await sw.click();
  await button(page, '保存').click();
  await toastText(page, '已保存');
  equal(await read(), { ...before, peer_hostname_collision_rejected: !before.peer_hostname_collision_rejected }, '账号设置');
  await sw.click();
  await button(page, '保存').click();
  await button(page, '保存').waitFor({ state: 'detached' });
  equal(await read(), before, '改回原样');

  await page.goto('/settings/network');
  await page.getByLabel('IPv4 网段').fill('100.92.0.0');
  await button(page, '保存').click();
  await page.getByText('IPv4 网段要写成').waitFor();
  await button(page, '放弃修改').click();
  equal(await page.getByLabel('IPv4 网段').inputValue(), before.network_range, '放弃后恢复');

  await page.goto('/settings/tunnel');
  const w = await get(page, '/api/wwg/settings');
  const days = page.getByLabel('自动更换间隔');
  await days.fill(String(w.rotate_days + 1));
  await button(page, '保存').click();
  await toastText(page, '已保存');
  equal((await get(page, '/api/wwg/settings')).rotate_days, w.rotate_days + 1, '更换间隔');
  await days.fill(String(w.rotate_days));
  await button(page, '保存').click();
  await button(page, '保存').waitFor({ state: 'detached' });
  await button(page, '立即更换').click();
  await submit(page, '更换');
  await toastText(page, '已更换网络密钥');
  await page.shut();
});

test('单点登录：添加身份服务、批准新用户、登录、删除', async () => {
  const page = await admin();
  if (!(await has(page, 'identity_providers'))) {
    await page.goto('/settings');
    await page.getByRole('switch').first().waitFor();
    equal(await page.getByRole('link', { name: '单点登录' }).count(), 0, '没有实现时不显示入口');
    await page.shut();
    return '跳过';
  }
  const idp = await fakeIdp();
  const name = `身份-${tag}`;
  await page.goto('/settings/sso');
  await button(page, '添加身份服务').click();
  const d = dialog(page);
  await d.getByText(`${base}/api/wwg/login/callback`).waitFor();
  await field(d, '名称').fill(name);
  await d.getByLabel('签发地址').fill(idp.issuer);
  await d.getByLabel('客户端编号').fill('wwg');
  await d.getByLabel('客户端密钥').fill('secret');
  await submit(page, '添加');
  const { id } = (await get(page, '/api/identity-providers')).find((x) => x.name === name);

  // 第一次登录要等批准，原因显示在登录页上，地址里不留。
  const guest = await open();
  const enter = guest.getByRole('link', { name: `用 ${name} 登录` });
  await guest.goto('/');
  await enter.click();
  await guest.locator('.notice.warn').waitFor();
  equal(new URL(guest.url()).hash, '', '地址里的说明已去掉');
  const who = (await get(page, '/api/users')).find((u) => u.idp_id === id);
  await page.goto('/users');
  await button(row(page, who.name), '批准').click();
  await toastText(page, '已批准');
  await enter.click();
  await guest.locator('.side').waitFor({ state: 'attached' });
  await guest.goto('/me');
  await guest.getByText('密码和两步验证请在那边设置').waitFor();
  equal(await button(guest, '修改密码').count(), 0, '没有密码可改');
  await guest.shut();

  // 不重填密钥也能改。
  await page.goto('/settings/sso');
  await row(page, name).click();
  await dialog(page).getByLabel('客户端编号').fill('wwg2');
  await submit(page, '保存');
  await remove(page, name);
  await page.goto(`/users/${who.id}`);
  await button(page, '更多操作').click();
  await page.getByRole('menuitem', { name: '删除', exact: true }).click();
  await submit(page, '删除');
  await page.shut();
  idp.close();
});

test('设备：修改、远程任务、即时线路', async () => {
  const page = await admin();
  const peers = await get(page, '/api/peers');
  // 测速那一项用的是前两台，这里改名要避开。
  const p = peers.findLast((x) => x.connected);
  await page.goto(`/peers/${p.id}/info`);
  await button(page, '修改').click();
  await field(dialog(page), '名称').fill(`设备-${tag}`);
  await submit(page, '保存');
  await page.getByRole('heading', { name: `设备-${tag}` }).waitFor();
  await button(page, '修改').click();
  await field(dialog(page), '名称').fill(p.name);
  await submit(page, '保存');
  const now = await get(page, `/api/peers/${p.id}`);
  equal([now.name, now.ip, now.groups.length], [p.name, p.ip, p.groups.length], '改回原样');
  await page.goto(`/peers/${p.id}`);
  await page.locator('.table tbody tr').nth(1).waitFor();
  await page.locator('.table tbody tr').first().locator('td').first().click();
  await page.locator('.link-detail .chart').first().waitFor();
  // 手机上改为单独打开，里面的表格也要放得下。
  await page.setViewportSize({ width: 360, height: 740 });
  const d = dialog(page);
  await d.locator('.chart').first().waitFor();
  await d.getByRole('tab', { name: '丢包和承载' }).click();
  await d.locator('.paths').waitFor();
  const cut = await d.locator('.table-scroll').evaluateAll((all) => Math.max(...all.map((t) => t.scrollWidth - t.clientWidth)));
  if (cut > 1) throw new Error(`线路详情在手机上被截掉 ${cut} 像素`);
  await d.getByRole('button', { name: '关闭' }).click();
  await d.waitFor({ state: 'detached' });
  await page.shut();
});

test('诊断资料：收集，下载，删除；没有允许时写出命令', async () => {
  const page = await admin();
  if (!(await has(page, 'remote_jobs'))) {
    await page.shut();
    return '跳过';
  }
  const peers = await get(page, '/api/peers');
  const allowed = (p) => p.local_flags?.remote_jobs_allowed;
  const closed = peers.find((p) => p.connected && !allowed(p));
  if (closed) {
    await page.goto(`/peers/${closed.id}/jobs`);
    await page.getByText('sudo wwg set remote_jobs=true').waitFor();
    equal(await button(page, '收集诊断资料').isDisabled(), true, '没有允许时不能收集');
  }
  const p = peers.find((x) => x.connected && allowed(x));
  if (!p) {
    await page.shut();
    if (!real) throw new Error('模拟数据里应有允许收集的设备');
    return;
  }
  await page.goto(`/peers/${p.id}/jobs`);
  await button(page, '收集诊断资料').click();
  await dialog(page).getByText('全部地址和名称').click();
  await dialog(page).getByLabel('日志', { exact: true }).selectOption({ label: '最近 5,000 行日志' });
  await submit(page, '开始收集');
  const r = page.locator('.table tbody tr').first();
  await r.getByText('进行中').waitFor();
  equal(await button(page, '收集诊断资料').isDisabled(), true, '一次只能收集一份');
  await r.getByText('地址和名称全部隐去').waitFor();
  const link = r.getByRole('link', { name: '下载' });
  await link.waitFor({ timeout: 30_000 });
  const [file] = await Promise.all([page.waitForEvent('download'), link.click()]);
  const zip = readFileSync(await file.path());
  equal([zip.subarray(0, 2).toString(), /\.zip$/.test(file.suggestedFilename())], ['PK', true], '下载的是 zip');
  const n = (await get(page, `/api/peers/${p.id}/jobs`)).length;
  await r.locator('.menu-btn, button').last().click();
  await page.getByRole('menuitem', { name: '删除' }).click();
  await submit(page, '删除');
  await toastText(page, '已删除');
  equal((await get(page, `/api/peers/${p.id}/jobs`)).length, n - 1, '删除之后');
  await page.shut();
});

test('登录过期的设备可以在网页上续期', async () => {
  const page = await admin();
  const p = (await get(page, '/api/peers')).find((x) => x.login_expired);
  if (!p) {
    await page.shut();
    return '跳过';
  }
  await page.goto(`/peers/${p.id}`);
  await button(page, '续期登录').click();
  await submit(page, '续期');
  await toastText(page, '已续期');
  equal((await get(page, `/api/peers/${p.id}`)).login_expired, false, '续期之后');
  await page.shut();
});

test('测速：选两台设备，跑完有结果，删除', async () => {
  const page = await admin();
  const peers = (await get(page, '/api/peers')).filter((x) => x.connected);
  await page.goto('/speedtests');
  for (const [label, p] of [
    ['从', peers[0]],
    ['到', peers[1]],
  ]) {
    const box = page.getByRole('combobox', { name: label, exact: true });
    await box.click();
    await box.fill(p.name);
    await page.locator('.pick-list [role=option]').first().click();
  }
  await page.getByText('只测去程').click();
  await page.getByLabel('每个方向').selectOption({ index: 0 });
  await button(page, '开始测速').click();
  await page.waitForURL(/\/speedtests\/.+/);
  const id = new URL(page.url()).pathname.split('/').pop();
  await page.getByText('99% 的包不超过').waitFor({ timeout: 30_000 });
  for (let i = 0; (await get(page, `/api/wwg/speedtests/${id}`)).status === 'running'; i++) {
    if (i > 60) throw new Error('测速一直没有结束');
    await sleep(500);
  }
  const t = await get(page, `/api/wwg/speedtests/${id}`);
  equal([t.status, t.error, !!t.up, t.down], ['done', null, true, null], '测速结果');
  problems.push(...contract.validate({ $ref: '#/components/schemas/SpeedTest' }, t).map((e) => `测速结果 ${e}`));
  await page.evaluate(
    (x) => fetch(x, { method: 'DELETE', headers: { 'X-WWG': '1' } }).then((r) => r.text()),
    `/api/wwg/speedtests/${id}`,
  );
  await page.shut();
});

test('没有连着的设备：写明原因，照样能测速；被拒绝时说清楚怎样允许', async () => {
  const page = await admin({ locale: 'en-US' });
  const peers = await get(page, '/api/peers');
  // 有流量才连接，所以在线的设备之间也可能没有连着。
  let me;
  let other;
  for (const p of peers.filter((x) => x.connected)) {
    const links = await page.evaluate(
      (u) =>
        new Promise((ok) => {
          const s = new EventSource(u);
          let n = 0;
          // 真的设备头两秒还没有报上来。
          s.addEventListener('tick', (e) => ++n > 2 && (s.close(), ok(JSON.parse(e.data).links)));
        }),
      `/api/wwg/live/peers/${p.id}`,
    );
    other = links.filter((l) => !l.up).map((l) => peers.find((x) => x.id === l.peer && x.connected))[0];
    me = p;
    if (other) break;
  }
  if (!other) {
    if (!real) throw new Error('模拟数据里应有没有连着的线路');
    return page.shut();
  }
  await page.goto(`/peers/${me.id}`);
  const row = page.locator('.table tbody tr').filter({ hasText: other.name }).first();
  await row.locator('small', { hasText: 'Not connected' }).waitFor();
  await row.click();
  await page.getByText(`Not connected to ${other.name} right now.`, { exact: false }).waitFor();
  equal(await row.getByRole('link', { name: 'Speed test' }).count(), 1, '没有连着也能测速');
  const id = 'refused';
  const t = { id, from: me.id, to: other.id, direction: 'both', seconds: 3, status: 'failed', started_by: '' };
  const at = new Date().toISOString();
  const none = { kind: null, carriers: null, relayed: null, idle: null, up: null, down: null, samples: [] };
  await page.route(`**/api/wwg/speedtests/${id}`, (r) =>
    r.fulfill({ json: { ...t, ...none, error: `${other.name} 不允许从控制台测速`, started_at: at, finished_at: at } }),
  );
  await page.goto(`/speedtests/${id}`);
  await page.getByText(`${other.name} doesn’t allow speed tests from the console.`, { exact: false }).waitFor();
  await page.getByText('To keep a device out of speed tests', { exact: false }).waitFor();
  await page.shut();
});

test('操作记录：筛选和导出', async () => {
  const page = await admin();
  await page.goto('/events');
  const rows = page.locator('.table tbody tr');
  await rows.first().waitFor();
  const all = await rows.count();
  await page.getByLabel('时间', { exact: true }).selectOption({ label: '最近一天' });
  if ((await rows.count()) > all) throw new Error('筛选后反而变多');
  const [file] = await Promise.all([page.waitForEvent('download'), button(page, '导出 CSV').click()]);
  if (!file.suggestedFilename().endsWith('.csv')) throw new Error(`导出的文件名是 ${file.suggestedFilename()}`);
  await page.shut();
});

test('流量记录：筛选，看一条的详情', async () => {
  const page = await admin();
  if (!(await has(page, 'network_traffic'))) return '跳过';
  await page.goto('/events');
  await page.getByRole('link', { name: '流量记录', exact: true }).click();
  const rows = page.locator('.table tbody tr');
  await rows.first().waitFor();
  const { data } = await get(page, '/api/events/network-traffic?page=1&page_size=200');
  /** 第 n 列每一行都是这样。 */
  const every = (n, pattern) =>
    page.waitForFunction(
      ([n, pattern]) => {
        const all = [...document.querySelectorAll('.table tbody tr')];
        return all.length > 0 && all.every((r) => new RegExp(pattern).test(r.cells[n].innerText));
      },
      [n, pattern],
    );
  const [TIME, , TO, RESULT, , BY] = [0, 1, 2, 3, 4, 5];

  await page.getByLabel('结果').selectOption({ label: '被拦下' });
  await every(RESULT, '^拦下 \\d+ 次$');
  await rows.first().click();
  const d = dialog(page);
  await d.getByText('对方连进来').waitFor();
  equal(await d.getByText('放行的策略').count(), 0, '被拦下的没有放行的策略');
  await button(d, '关闭').click();
  await page.getByLabel('结果').selectOption({ label: '全部结果' });

  await page.getByLabel('协议').selectOption({ label: 'UDP' });
  await every(TIME, 'UDP');
  await page.getByLabel('协议').selectOption({ label: '全部协议' });

  // 经转发设备的，去向都是内网里的资源。
  const names = [...new Set(data.filter((e) => e.destination.type !== 'PEER').map((e) => e.destination.name))];
  await page.getByLabel('走法').selectOption({ label: '经转发设备' });
  await every(TO, `^(${names.join('|')})`);
  await page.getByLabel('走法').selectOption({ label: '全部走法' });

  const to = data.find((e) => e.destination.type !== 'PEER').destination;
  await page.getByLabel('搜索名称、地址、用户').fill(to.address);
  await every(TO, to.address.replaceAll('.', '\\.'));

  // 从设备那里过来时，只看它报的。
  const peer = (await get(page, '/api/peers')).find((p) => data.some((e) => e.reporter_id === p.id));
  await page.goto(`/peers/${peer.id}`);
  await button(page, '更多操作').first().click();
  await page.getByRole('menuitem', { name: '流量记录' }).click();
  await every(BY, `^${peer.name}$`);
  equal(await page.getByLabel('记录的设备').inputValue(), peer.id, '带着设备过来');
  await page.shut();
});

test('流量记录和外发邮箱：在新的控制器上打开', async () => {
  if (real) return '跳过';
  const s = await start({ setup: true });
  try {
    const page = await setup(s.url);
    const extra = async () => (await get(page, '/api/accounts'))[0].settings.extra;
    await page.goto('/events/traffic');
    await page.getByText('还没有开始记录流量').waitFor();
    await button(page, '开始记录').click();
    await dialog(page).getByText('保留 7 天').waitFor();
    await pick(page, '只记录这些用户组', 'All');
    await submit(page, '开始记录');
    await page.getByText('连接结束后，过半分钟左右').waitFor();
    const on = await extra();
    equal([on.network_traffic_logs_enabled, on.network_traffic_packet_counter_enabled], [true, true], '开始记录');
    equal(on.network_traffic_logs_groups.length, 1, '只记录一个组');
    await button(page, '记录设置').click();
    await dialog(page).getByRole('switch', { name: '记录流量' }).click();
    await submit(page, '保存');
    await button(page, '开始记录').waitFor();
    equal({ ...(await extra()), network_traffic_logs_enabled: true }, on, '停下时其他设置不变');

    await page.goto('/integrations/events');
    await page.getByText('还没有往外发').waitFor();
    await button(page, '添加去处').click();
    await field(dialog(page), '地址').fill('https://logs.example.com/');
    await submit(page, '添加');
    await page.getByRole('switch', { name: '同时写上用户的邮箱' }).click();
    await toastText(page, '已保存');
    equal((await extra()).user_email_mapping_enabled, true, '外发时写上邮箱');

    await page.goto('/integrations');
    await page.getByText('还没有通知').waitFor();
    await button(page, '添加通知').click();
    equal(await field(dialog(page), '邮箱').inputValue(), 'first@example.com', '先填自己的邮箱');
    await submit(page, '添加');
    await page.getByText('还没有设置发信服务器，邮件发不出去').waitFor();
    await button(page, '设置发信服务器').click();
    const d = dialog(page);
    await field(d, '服务器').fill('smtp.example.com');
    await d.getByRole('radio', { name: 'STARTTLS' }).click();
    equal(await d.getByLabel('端口').inputValue(), '587', '端口跟着加密方式变');
    await button(d, '保存').click();
    await d.getByText('请填写发件人的邮箱').waitFor();
    await field(d, '发件人').fill('wwg@example.com');
    await d.getByLabel('密码').fill('secret');
    await submit(page, '保存');
    await page.getByText('smtp.example.com:587').waitFor();
    equal(await page.getByText('邮件发不出去').count(), 0, '设好以后不再提醒');
    equal((await get(page, '/api/wwg/mail')).password_set, true, '密码不读回来');
    await button(page, '发一封试试').click();
    await toastText(page, '已发到 first@example.com');
    await page.shut();
  } finally {
    s.close();
  }
});

test('通知：发到网址，请求头的值不读回来，停用，删除', async () => {
  const page = await admin();
  if (!(await has(page, 'notifications'))) return '跳过';
  // 另一项同时也在加通知，认地址才不会弄混。
  const at = `down.example.com/${tag}`;
  await page.goto('/integrations');
  await button(page, '添加通知').click();
  const d = dialog(page);
  await field(d, '邮箱').fill('不是邮箱');
  await button(d, '添加').click();
  await d.getByText('“不是邮箱”不是有效的邮箱').waitFor();
  await d.getByRole('radio', { name: '网址' }).click();
  // 没有这个主机，一定送不到。
  await field(d, '地址').fill(`https://down.example.com/${tag}`);
  await field(d, '额外的请求头').fill('没有冒号');
  await button(d, '添加').click();
  await d.getByText('请求头“没有冒号”要写成').waitFor();
  await field(d, '额外的请求头').fill('X-Key: 秘密-1\nAuthorization: Bearer a:b');
  await submit(page, '添加');
  const CHANNELS = '/api/integrations/notifications/channels';
  const find = async () => (await get(page, CHANNELS)).find((c) => c.target.url?.includes(tag));
  const made = await find();
  equal(made.target.headers, { 'X-Key': '****', Authorization: '****' }, '请求头的值不读回来');
  equal(made.event_types.sort(), Object.keys(await get(page, '/api/integrations/notifications/types')).sort(), '默认全部事件');
  for (let i = 0; !(await find()).last_error; i++) {
    if (i > 60) throw new Error('没有送到，却没有写明原因');
    await sleep(500);
  }
  await page.reload();
  await row(page, at).getByText('最近一次没有送到').waitFor();
  await page.getByText('没有送到的会隔一阵再试').waitFor();

  await row(page, at).locator('td').nth(1).click();
  await field(dialog(page), '地址').fill(`https://down.example.com/${tag}/2`);
  await dialog(page).locator('.pick .chip button, .pick [aria-label^="移除"]').first().click();
  await submit(page, '保存');
  const after = await find();
  equal(after.event_types.length, made.event_types.length - 1, '去掉一种事件');
  equal(after.target, { url: `https://down.example.com/${tag}/2`, headers: made.target.headers }, '只改了地址');
  await row(page, at).getByRole('switch').click();
  await toastText(page, '已停用');
  const still = ({ last_error: _, ...c }) => c;
  equal(still(await find()), { ...still(after), enabled: false }, '停用不影响其他内容');
  await remove(page, at);
  await page.shut();
});

test('通知：真的收到网址通知和邮件', async () => {
  // 模拟服务不往外发。
  if (!real) return '跳过';
  const page = await admin();
  if (!(await has(page, 'notifications'))) return '跳过';
  const got = [];
  const sink = createServer(async (req, res) => {
    let body = '';
    for await (const x of req) body += x;
    got.push({ key: req.headers['x-key'], ...JSON.parse(body) });
    res.end();
  });
  // 只会收信的发信服务器。
  const mails = [];
  const post = createTcp((s) => {
    let text = '';
    let data = false;
    s.on('error', () => {});
    s.write('220 test\r\n');
    s.on('data', (x) => {
      text += x;
      for (let i; (i = text.indexOf('\r\n')) >= 0; text = text.slice(i + 2)) {
        const line = text.slice(0, i);
        if (data) {
          if (line === '.') s.write('250 ok\r\n');
          else mails[mails.length - 1] += `${line}\n`;
          data = line !== '.';
        } else {
          data = line === 'DATA';
          if (data) mails.push('');
          s.write(data ? '354 go\r\n' : '250 ok\r\n');
        }
      }
    });
  });
  const listen = (s) => new Promise((ok) => s.listen(0, '127.0.0.1', () => ok(s.address().port)));
  const [web, smtp] = [await listen(sink), await listen(post)];
  const until = async (what, f) => {
    for (let i = 0; !f(); i++) {
      if (i > 60) throw new Error(`一直没有${what}`);
      await sleep(250);
    }
  };
  const d = dialog(page);
  try {
    await page.goto('/integrations');
    await page
      .getByRole('button', { name: /^(设置|修改)$/ })
      .last()
      .click();
    await field(d, '服务器').fill('127.0.0.1');
    await d.getByRole('radio', { name: '不加密' }).click();
    await d.getByLabel('端口').fill(String(smtp));
    await field(d, '发件人').fill('wwg@example.com');
    await submit(page, '保存');
    await button(page, '发一封试试').click();
    await toastText(page, '已发到');
    equal([mails.length, /^To: admin@example.com$/m.test(mails[0])], [1, true], '试发的邮件');

    await button(page, '添加通知').click();
    await field(d, '邮箱').fill(`ops-${tag}@example.com`);
    await submit(page, '添加');
    await button(page, '添加通知').click();
    await d.getByRole('radio', { name: '网址' }).click();
    await field(d, '地址').fill(`http://127.0.0.1:${web}/${tag}`);
    await field(d, '额外的请求头').fill('X-Key: k1');
    await submit(page, '添加');
    await until('收到网址通知', () => got.some((x) => x.code === 'integration.create'));
    const x = got.find((e) => e.code === 'integration.create');
    equal([x.key, x.meta.platform, typeof x.message], ['k1', 'webhook', 'string'], '网址通知的内容');
    await until('收到邮件通知', () => mails.some((m) => m.includes(`ops-${tag}@example.com`)));
    for (const x of [`ops-${tag}`, `127.0.0.1:${web}`])
      equal(await row(page, x).getByText('最近一次没有送到').count(), 0, '送到了');
    await remove(page, `ops-${tag}`);
    await remove(page, `127.0.0.1:${web}`);
    await page.locator('section', { hasText: '发信服务器' }).getByRole('button', { name: '修改' }).click();
    await field(d, '服务器').fill('');
    await submit(page, '保存');
    equal((await get(page, '/api/wwg/mail')).host, '', '不再发邮件');
    await page.shut();
  } finally {
    sink.close();
    post.close();
  }
});

test('事件外发：发到自己的网址，请求头的值不读回来', async () => {
  const page = await admin();
  if (!(await has(page, 'event_streaming'))) return '跳过';
  // 真的控制器保存时会发一个测试事件，要有人接着。
  const got = [];
  let answer = 200;
  const sink = createServer(async (req, res) => {
    let body = '';
    for await (const x of req) body += x;
    got.push({ path: req.url, sign: req.headers.authorization, body });
    res.statusCode = answer;
    res.end('{}');
  });
  await new Promise((ok) => sink.listen(0, '127.0.0.1', ok));
  const host = `http://127.0.0.1:${sink.address().port}`;
  const url = `${host}/${tag}`;
  try {
    await page.goto('/integrations/events');
    await button(page, '添加去处').click();
    const d = dialog(page);
    await button(d, '添加').click();
    await d.getByText('地址要以 https:// 或 http:// 开头').waitFor();
    if (!real) {
      page.expected.push(422);
      await field(d, '地址').fill('https://refuse.example.com');
      await button(d, '添加').click();
      await d.getByText('测试事件没有送到：对方答了 403').waitFor();
    }
    await field(d, '地址').fill(url);
    await field(d, '额外的请求头').fill('Authorization: Bearer x');
    await field(d, '内容模板').fill('{"text": "{{.Message}}"}');
    await submit(page, '添加');
    if (real)
      equal([got[0].path, got[0].sign, Object.keys(JSON.parse(got[0].body))], [`/${tag}`, 'Bearer x', ['text']], '测试事件');
    const find = async () => (await get(page, '/api/event-streaming')).find((s) => s.config.url === url);
    const made = await find();
    equal(made.config, { url, headers: 'Authorization: ****', body_template: '{"text": "{{.Message}}"}' }, '存下来的内容');
    await row(page, tag).getByRole('switch').click();
    await toastText(page, '已停用');
    equal((await find()).config, made.config, '停用不影响其他内容');
    if (real) {
      // 对方出了毛病，列表里要写明。
      await row(page, tag).getByRole('switch').click();
      await toastText(page, '已启用');
      answer = 503;
      // 随便做点什么，让它有事可报。
      await page.evaluate(async (name) => {
        const headers = { 'X-WWG': '1', 'content-type': 'application/json' };
        const r = await fetch('/api/groups', { method: 'POST', headers, body: JSON.stringify({ name }) });
        await fetch(`/api/groups/${(await r.json()).id}`, { method: 'DELETE', headers });
      }, `g-${tag}`);
      for (let i = 0; !(await find()).last_error; i++) {
        if (i > 60) throw new Error('没有送到，却没有写明原因');
        await sleep(500);
      }
      await page.reload();
      await row(page, tag).getByText('最近一次没有送到：对方答了 503').waitFor();
      answer = 200;
      // 换了主机要重新填写请求头的值，不然会被骗走。
      await row(page, tag).locator('td').nth(1).click();
      await field(d, '地址').fill('http://127.0.0.2:9');
      page.expected.push(422);
      await button(d, '保存').click();
      await d.getByText('但地址换了，请重新填写').waitFor();
      await button(d, '取消').click();
    }
    await remove(page, tag);
    await page.shut();
  } finally {
    sink.close();
  }
});

test('删除设备、拒绝用户、删除整个网络', async () => {
  // 都是收不回来的操作，只在用完就丢的模拟服务上做。
  if (real) return '跳过';
  const s = await start();
  try {
    const page = await open({}, s.url);
    await login(page);
    await page.locator('.side').waitFor();
    const d = dialog(page);

    await page.goto('/peers');
    await menu(page, '测试容器', '删除');
    await submit(page, '删除');
    await row(page, '测试容器').waitFor({ state: 'detached' });
    if ((await get(page, '/api/peers')).some((p) => p.name === '测试容器')) throw new Error('设备还在');

    const u = s.state.users.find((x) => x.name === '周宁');
    Object.assign(u, { pending_approval: true, is_blocked: true });
    await page.goto('/users');
    await row(page, '周宁').getByRole('button', { name: '拒绝' }).click();
    await submit(page, '拒绝');
    await row(page, '周宁').waitFor({ state: 'detached' });

    await page.goto('/settings/about');
    await button(page, '删除整个网络').click();
    equal(await button(d, '全部删除').isDisabled(), true, '要先输入一遍');
    await d.getByRole('textbox').fill('全部删除');
    const sent = page.waitForResponse((r) => r.request().method() === 'DELETE');
    await button(d, '全部删除').click();
    equal((await sent).status(), 200, '删除整个网络');
    await page.shut();
  } finally {
    s.close();
  }
});

test('打开再保存、停用再启用，内容都不变', async () => {
  const s = real ? null : await start();
  try {
    const page = await open({}, s?.url);
    await login(page);
    await page.locator('.side').waitFor();
    const first = async (path) => (await get(page, path))[0]?.id;
    const network = await first('/api/networks');
    const zone = await first('/api/dns/zones');
    const paths = [
      '/policies',
      '/groups',
      '/posture-checks',
      ...(network ? [`/networks/${network}`] : []),
      '/exits',
      '/exits/routes',
      '/routes',
      '/dns',
      ...(zone ? [`/dns/zones/${zone}`] : []),
      ...((await has(page, 'notifications')) ? ['/integrations'] : []),
      ...((await has(page, 'event_streaming')) ? ['/integrations/events'] : []),
    ];

    // 每次提交之前先记下那一类的全部内容，做完再比。
    let saved = null;
    await page.route(
      (u) => u.pathname.startsWith('/api/'),
      async (route, req) => {
        if (req.method() === 'PUT') {
          const list = new URL(req.url()).pathname.replace(/\/[^/]+$/, '');
          saved ??= { list, before: await (await page.request.get(list)).json() };
        }
        await route.continue();
      },
    );
    // 会自己变的不比；空对象和没有写是一回事。
    const passing = /_at$|^last_|^connected$|^status$|^meta$/;
    const lasting = (v) => JSON.parse(JSON.stringify(v, (k, x) => (passing.test(k) || (x && text(x) === '{}') ? undefined : x)));
    const same = async (what) => {
      if (!saved) throw new Error(`${what}：没有提交`);
      const { list, before } = saved;
      const now = [lasting(await get(page, list))].flat();
      const then = [lasting(before)].flat();
      equal(now.length, then.length, `${what}，条数`);
      now.forEach((x, i) => equal(x, then[i], what));
      saved = null;
    };

    for (const path of paths) {
      let done = 0;
      await page.goto(path);
      const rows = page.locator('.table tbody tr');
      await page.locator('.table tbody tr, .empty').first().waitFor();
      for (let i = 0; i < (await rows.count()); i++) {
        const r = rows.nth(i);
        // 没有“修改”的是只读的。
        const more = button(r, '更多操作');
        if (!(await more.count())) continue;
        const name = `${path} 第 ${i + 1} 行`;
        await more.click();
        const edit = page.getByRole('menuitem', { name: '修改', exact: true });
        if (!(await edit.count())) {
          await page.keyboard.press('Escape');
          continue;
        }
        await edit.click();
        await submit(page, '保存');
        await same(`${name}打开再保存`);
        done++;
        const flip = r.getByRole('switch');
        if (!(await flip.count()) || (await flip.isDisabled())) continue;
        for (let k = 0; k < 2; k++) {
          const sent = page.waitForResponse((x) => x.request().method() === 'PUT');
          await flip.click();
          await sent;
        }
        await same(`${name}停用再启用`);
      }
      if (!real && done === 0) throw new Error(`${path} 一样也没有试到`);
    }
    await page.shut();
  } finally {
    s?.close();
  }
});

test('即时指标的推送', async () => {
  const page = await admin();
  const peers = await get(page, '/api/peers');
  // 测速那一项用的是前两台，这里改名要避开。
  const p = peers.findLast((x) => x.connected);
  const read = (url, n) =>
    page.evaluate(
      ([u, count]) =>
        new Promise((ok, no) => {
          const got = [];
          const s = new EventSource(u);
          const stop = (f, v) => (s.close(), f(v));
          s.addEventListener('tick', (e) => got.push([Date.now(), JSON.parse(e.data)]) >= count && stop(ok, got));
          s.onerror = () => stop(no, new Error(`${u} 断开`));
          setTimeout(() => stop(no, new Error(`${u} 5 秒内只收到 ${got.length} 次`)), 5000);
        }),
      [url, n],
    );
  const schema = (name) => ({ $ref: `#/components/schemas/${name}` });
  const [net, peer] = await Promise.all([read('/api/wwg/live?peers=1', 3), read(`/api/wwg/live/peers/${p.id}`, 3)]);
  // 没有流量的两台设备不连接，也就没有 paths。
  const other = peer[2][1].links.find((l) => l.up)?.peer;
  const detail = other && (await read(`/api/wwg/live/peers/${p.id}?detail=${other}`, 3));
  for (const [, x] of net) problems.push(...contract.validate(schema('NetTick'), x).map((e) => `/api/wwg/live ${e}`));
  for (const [, x] of peer) problems.push(...contract.validate(schema('PeerTick'), x).map((e) => `/api/wwg/live/peers ${e}`));
  if (!net[0][1].peers) problems.push('/api/wwg/live?peers=1 没有给 peers');
  if (detail && !detail[2][1].links.find((l) => l.peer === other)?.paths) problems.push('?detail= 没有给出那条线路的 paths');
  const gap = peer[2][0] - peer[1][0];
  if (gap < 700 || gap > 1500) problems.push(`两次推送隔了 ${gap} 毫秒，应为 1 秒左右`);
  await page.shut();
});

test('外观：选深色后刷新仍是深色', async () => {
  const page = await admin();
  const theme = page.getByTitle('切换外观');
  await theme.click();
  await theme.click();
  await page.reload();
  await page.getByTitle('切换外观').getByText('深色').waitFor();
  equal(await page.evaluate(() => document.documentElement.dataset.theme), 'dark', '外观');
  await page.shut();
});

test('语言：跟着浏览器，配不上用英文，自己选过的优先', async () => {
  const title = (page, id) =>
    page.waitForFunction((t) => document.querySelector('h1')?.textContent === t, locales[id].login.sign_in);
  for (const [browserLang, id] of [
    ['zh-SG', 'zh-Hans'],
    ['zh-TW', 'zh-Hant'],
    ['zh-HK', 'zh-Hant'],
    ['en-GB', 'en'],
    ['ja-JP', 'ja'],
    ['fr-FR', 'en'],
  ]) {
    const page = await open({ locale: browserLang });
    await page.goto('/');
    await title(page, id);
    equal(await page.locator('html').getAttribute('lang'), id, `${browserLang} 的语言`);
    await page.shut();
  }

  const page = await admin();
  await button(page, '语言').click();
  const items = page.getByRole('menuitem');
  equal((await items.allInnerTexts()).length, Object.keys(locales).length, '可选语言');
  const spill = await page.evaluate(() => {
    const right = (s) => document.querySelector(s).getBoundingClientRect().right;
    return right('.side .menu') - right('.side');
  });
  if (spill > 0) throw new Error(`语言菜单被边栏切掉 ${spill} 像素`);
  await items.filter({ hasText: '日本語' }).click();
  await page.getByRole('heading', { level: 1, name: locales.ja.common.overview }).waitFor();
  await page.reload();
  await page.getByRole('heading', { level: 1, name: locales.ja.common.overview }).waitFor();

  // 控制器的提示只有中文，要显示成所选的语言。
  await page.evaluate(() => fetch('/api/wwg/logout', { method: 'POST', headers: { 'X-WWG': '1' } }));
  await login(page, email, 'wrong password');
  const alert = await page.getByRole('alert').innerText();
  equal(alert, locales.ja.server['邮箱或密码不对。'], '登录失败的提示');
  await page.shut();
});

test('首次使用：建立管理员后直接进入', async () => {
  if (real) return '跳过';
  const s = await start({ setup: true });
  try {
    const page = await setup(s.url);
    await page.shut();
  } finally {
    s.close();
  }
});

// ---- 运行 ----

// 开关两步验证会影响别的登录，放在最后单独跑；其余互不相干，同时跑几项。
// 逐个比对全部内容的那一项，对着真的控制器时与别的项共用一个，也要单独跑。
const chosen = tests.filter((t) => only.length === 0 || only.some((w) => t.name.includes(w)));
const alone = chosen.filter((t) => t.name.startsWith('两步验证') || (real && t.name.startsWith('打开再保存')));
let failed = 0;
async function run(t) {
  const at = Date.now();
  try {
    const note = await t.run();
    console.log(`${note ?? '通过'}  ${t.name}（${((Date.now() - at) / 1000).toFixed(1)} 秒）`);
  } catch (e) {
    failed++;
    console.log(`失败  ${t.name}\n      ${String(e.message).split('\n').slice(0, 6).join('\n      ')}`);
  }
}
const queue = chosen.filter((t) => !alone.includes(t));
await Promise.all(
  Array.from({ length: 4 }, async () => {
    for (let t; (t = queue.shift());) await run(t);
  }),
);
for (const t of alone) await run(t);

const unique = [...new Set(problems.map((p) => p.replace(/\[\d+\]/g, '[]')))];
if (unique.length) {
  console.log(`\n与接口定义不符或页面报错，共 ${unique.length} 处：`);
  for (const p of unique.slice(0, 60)) console.log(`  ${p}`);
}
const core = contract.ops.filter((o) => !o.wwg);
console.log(
  `\n${chosen.length - failed}/${chosen.length} 项通过；用到 NetBird 接口 ${core.filter((o) => contract.seen.has(o.key)).length} 个、WWG 接口 ${contract.ops.filter((o) => o.wwg && contract.seen.has(o.key)).length} 个。`,
);
await browser.close();
close();
// 失败的那几项可能留下没关的连接，不等它们。
process.exit(failed || unique.length ? 1 : 0);
