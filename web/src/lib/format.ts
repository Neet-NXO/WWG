import { lang, tr } from './i18n.ts';
// 数字和时间的显示。所有页面用同一套，表格里才能上下对得齐。

const NONE = '—';

function sig(v: number): string {
  if (v >= 100) return v.toFixed(0);
  if (v >= 10) return v.toFixed(1);
  return v.toFixed(2);
}

/** 拆成数字和单位，方便大小不同地排版。 */
export function rateParts(bps: number | null | undefined): [string, string] {
  if (bps === null || bps === undefined) return [NONE, ''];
  if (bps < 1) return ['0', 'bps'];
  if (bps < 1e3) return [bps.toFixed(0), 'bps'];
  // 边界按四舍五入后的值取，免得出现 1000 kbps。
  if (bps < 999.5e3) return [sig(bps / 1e3), 'kbps'];
  if (bps < 999.5e6) return [sig(bps / 1e6), 'Mbps'];
  return [sig(bps / 1e9), 'Gbps'];
}

export function rate(bps: number | null | undefined): string {
  const [n, u] = rateParts(bps);
  return u ? `${n} ${u}` : n;
}

export function mbps(v: number | null | undefined): string {
  return v === null || v === undefined ? NONE : rate(v * 1e6);
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return NONE;
  if (n < 1000) return `${n} B`;
  const units = ['kB', 'MB', 'GB', 'TB', 'PB'];
  let v = n / 1000;
  let i = 0;
  while (v >= 999.5 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${sig(v)} ${units[i]}`;
}

export function ms(v: number | null | undefined): string {
  if (v === null || v === undefined) return NONE;
  if (v >= 100) return `${v.toFixed(0)} ms`;
  return `${v.toFixed(1)} ms`;
}

/** 百分比。很小但不是零的值写成“<0.01%”，不能显示成 0。 */
export function pct(v: number | null | undefined): string {
  if (v === null || v === undefined) return NONE;
  if (v === 0) return '0%';
  if (v < 0.01) return '<0.01%';
  if (v < 1) return `${v.toFixed(2)}%`;
  if (v < 10) return `${v.toFixed(1)}%`;
  return `${v.toFixed(0)}%`;
}

export function count(n: number | null | undefined): string {
  return n === null || n === undefined ? NONE : n.toLocaleString(lang);
}

/** 接口用公元 1 年表示“从未发生”。 */
export function isNever(t: string | null | undefined): boolean {
  return !t || t.startsWith('0001-');
}

const pad = (n: number) => String(n).padStart(2, '0');

export function dateTime(t: string | null | undefined): string {
  if (isNever(t)) return tr('common.never');
  const d = new Date(t!);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function clock(t: number): string {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** “3 分钟前”或“2 天后”。 */
export function ago(t: string | null | undefined, now = Date.now()): string {
  if (isNever(t)) return tr('common.never');
  const s = (now - new Date(t!).getTime()) / 1000;
  const abs = Math.abs(s);
  const past = s >= 0;
  if (abs < 45) return past ? tr('format.just_now') : tr('format.in_a_moment');
  let n = Math.max(1, Math.round(abs / 60));
  if (abs < 3600) return past ? tr('format.minutes_ago', { n }) : tr('format.in_minutes', { n });
  n = Math.round(abs / 3600);
  if (abs < 86400) return past ? tr('format.hours_ago', { n }) : tr('format.in_hours', { n });
  n = Math.round(abs / 86400);
  if (abs < 86400 * 60) return past ? tr('format.days_ago', { n }) : tr('format.in_days', { n });
  n = Math.round(abs / 86400 / 30);
  if (abs < 86400 * 730) return past ? tr('format.months_ago', { n }) : tr('format.in_months', { n });
  n = Math.round(abs / 86400 / 365);
  return past ? tr('format.years_ago', { n }) : tr('format.in_years', { n });
}

/** 秒数写成“12 小时”“7 天”。 */
export function duration(s: number): string {
  if (s % 86400 === 0) return tr('format.days', { n: s / 86400 });
  if (s % 3600 === 0) return tr('format.hours', { n: s / 3600 });
  if (s % 60 === 0) return tr('format.minutes', { n: s / 60 });
  return tr('common.s', { s });
}

/** 中继的地址只留主机名：“udp://203.0.113.10:4433”写成“203.0.113.10”。 */
export function relayHost(r: string | null | undefined): string {
  return (r ?? tr('format.relay')).replace(/^[a-z]+:\/\//, '').replace(/:\d+$/, '');
}
