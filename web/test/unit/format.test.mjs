import assert from 'node:assert/strict';
import { test } from 'node:test';
import './zh.mjs';
import { csvCell } from '../../src/lib/csv.ts';
import { ago, bytes, dateTime, duration, ms, pct, rate } from '../../src/lib/format.ts';
import { passwordProblem } from '../../src/lib/password.ts';

test('速率和字节：没有数据与零分开，边界不出现 1000', () => {
  const cases = {
    0: '0 bps',
    999: '999 bps',
    1500: '1.50 kbps',
    999_400: '999 kbps',
    999_600: '1.00 Mbps',
    45_600_000: '45.6 Mbps',
    2.5e9: '2.50 Gbps',
  };
  for (const [v, s] of Object.entries(cases)) assert.equal(rate(Number(v)), s);
  assert.equal(rate(null), '—');
  assert.equal(bytes(0), '0 B');
  assert.equal(bytes(999_600), '1.00 MB');
  assert.equal(bytes(undefined), '—');
});

test('很小的丢包不能显示成 0', () => {
  assert.deepEqual([0, 0.004, 0.2, 3.14, 25, null].map(pct), ['0%', '<0.01%', '0.20%', '3.1%', '25%', '—']);
  assert.deepEqual([0.4, 99.94, 250.4].map(ms), ['0.4 ms', '99.9 ms', '250 ms']);
});

test('时间', () => {
  const now = Date.parse('2026-12-26T12:00:00Z');
  assert.equal(ago('2026-12-26T11:59:50Z', now), '刚刚');
  assert.equal(ago('2026-12-26T11:00:00Z', now), '1 小时前');
  assert.equal(ago('2026-12-28T12:00:00Z', now), '2 天后');
  // 接口用公元 1 年表示从未发生。
  assert.equal(ago('0001-01-01T00:00:00Z', now), '从未');
  assert.equal(dateTime(null), '从未');
  assert.deepEqual([86400 * 7, 7200, 90].map(duration), ['7 天', '2 小时', '90 秒']);
});

test('导出的表格里，内容不会被当成公式', () => {
  assert.equal(csvCell('普通'), '普通');
  assert.equal(csvCell('a,"b"'), '"a,""b"""');
  assert.equal(csvCell('=1+1'), "'=1+1");
  assert.equal(csvCell('@SUM(A1,A2)'), `"'@SUM(A1,A2)"`);
});

test('新密码的要求与控制器一致', () => {
  assert.equal(passwordProblem('Abcdef1!'), null);
  assert.equal(passwordProblem('Ab1!'), '密码至少 8 个字符。');
  assert.equal(passwordProblem('abcdefgh'), '密码里还缺数字、大写字母、符号。');
  assert.equal(passwordProblem('Abcdefg1'), '密码里还缺符号。');
});
