// 模拟的控制器，供开发和测试网页用，数据全是编造的，重启即还原。
//
//   node mock/server.mjs                 监听 127.0.0.1:8088，同时提供 dist 里的网页
//   PORT=9000 node mock/server.mjs
//   SETUP=1 node mock/server.mjs         从“建立管理员”开始
//
// 登录用 admin@example.com / password。

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApiFail, File, createState, createRoutes, SETUP_CODE } from './api.mjs';

const dist = fileURLToPath(new URL('../dist', import.meta.url));
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};
const csp =
  "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/**
 * 启动模拟服务，返回地址、内部状态和关闭函数。
 */
export async function start({ port = 0, setup = false } = {}) {
  const state = createState({ setup });
  const routes = createRoutes(state);
  const timer = setInterval(() => state.step(Date.now()), 1000);
  state.step(Date.now());

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (!url.pathname.startsWith('/api/')) return page(url, res);
    try {
      await handle(req, res, url);
    } catch (e) {
      const status = e instanceof ApiFail ? e.status : 500;
      if (!(e instanceof ApiFail)) console.error(e);
      send(res, status, { message: e.message, code: status, ...(e.extra ?? {}) });
    }
  });

  async function handle(req, res, url) {
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = r.re.exec(url.pathname);
      if (!m) continue;
      const user = state.sessions.get(/(?:^|; )wwg=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]);
      if (!r.open && !user) throw new ApiFail(401, '请先登录。');
      if (req.method !== 'GET' && req.headers['x-wwg'] !== '1') throw new ApiFail(403, '缺少 X-WWG 请求头。');
      let body;
      if (req.method !== 'GET') {
        let text = '';
        for await (const chunk of req) text += chunk;
        try {
          body = text ? JSON.parse(text) : undefined;
        } catch {
          throw new ApiFail(400, '请求内容不是有效的 JSON。');
        }
      }
      const ctx = { user, body, query: url.searchParams, params: m.slice(1).map(decodeURIComponent), req, res };
      if (r.stream) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
        const emit = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        const stop = r.run(ctx, emit, () => res.end());
        req.on('close', () => stop?.());
        return;
      }
      const out = await r.run(ctx);
      return send(res, r.status ?? 200, out);
    }
    throw new ApiFail(404, '没有这个接口。');
  }

  function send(res, status, out) {
    if (out === undefined) {
      res.writeHead(status);
      return res.end();
    }
    if (out instanceof File) {
      res.writeHead(status, { 'Content-Type': out.type, 'Content-Disposition': `attachment; filename="${out.name}"` });
      return res.end(out.data);
    }
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(out));
  }

  async function page(url, res) {
    const path = normalize(url.pathname);
    let file = join(dist, path);
    let data;
    try {
      data = await readFile(file);
    } catch {
      file = join(dist, 'index.html');
      try {
        data = await readFile(file);
      } catch {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('还没有构建网页，请先运行 npm run build。');
      }
    }
    const ext = extname(file);
    res.writeHead(200, {
      'Content-Type': types[ext] ?? 'application/octet-stream',
      'Cache-Control': path.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
      'Content-Security-Policy': csp,
      'Referrer-Policy': 'no-referrer',
    });
    res.end(data);
  }

  await new Promise((ok) => server.listen(port, '127.0.0.1', ok));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    state,
    close: () => {
      clearInterval(timer);
      server.closeAllConnections();
      server.close();
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const s = await start({ port: Number(process.env.PORT ?? 8088), setup: !!process.env.SETUP });
  console.log(
    process.env.SETUP
      ? `模拟控制器：${s.url}/setup#code=${SETUP_CODE}`
      : `模拟控制器：${s.url}  登录：admin@example.com / password`,
  );
}
