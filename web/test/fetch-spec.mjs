// 取得 NetBird 公开的接口定义（BSD-3-Clause 的 shared 目录），存到 .cache，不提交进仓库。
// 内容用摘要核对，版本升级时改这里的两个常量。

import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

export const VERSION = 'v0.86.0';
const SHA256 = 'b47f25dc9e41286108fe02018c44be066d08038839b37bfa21d2cac188562deb';
const url = `https://raw.githubusercontent.com/netbirdio/netbird/${VERSION}/shared/management/http/api/openapi.yml`;
const dir = fileURLToPath(new URL('../.cache/', import.meta.url));
const file = `${dir}netbird-${VERSION}.yml`;

const good = (text) => createHash('sha256').update(text).digest('hex') === SHA256;

/** 返回接口定义的文字。已经下载过就不再联网。 */
export async function spec() {
  const old = await readFile(file, 'utf8').catch(() => '');
  if (old && good(old)) return old;
  const r = await fetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`下载接口定义失败：HTTP ${r.status}`);
  const text = await r.text();
  if (!good(text)) throw new Error('下载到的接口定义与记录的摘要不一致。');
  await mkdir(dir, { recursive: true });
  await writeFile(file, text);
  return text;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await spec();
  console.log(file);
}
