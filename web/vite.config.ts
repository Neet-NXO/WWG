import { defineConfig } from 'vite';

// 开发时把接口转给模拟服务，或者用 WWG_API 指向真实的 wwg-ctl。
const api = process.env.WWG_API ?? 'http://127.0.0.1:8088';

export default defineConfig({
  oxc: { jsx: { runtime: 'automatic', importSource: 'preact' } },
  server: { proxy: { '/api': { target: api, changeOrigin: true } } },
  build: {
    target: 'es2022',
    // 不内联资源：内容安全策略只允许从同源加载。
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
});
