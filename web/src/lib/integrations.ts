import { tr } from './i18n.ts';

// “对接”各页共用的路径和小函数。

export const CHANNELS = '/api/integrations/notifications/channels';
export const EVENT_TYPES = '/api/integrations/notifications/types';
export const MAIL = '/api/wwg/mail';
export const STREAMS = '/api/event-streaming';

/** 去掉开头的 https://，列表里短一些。 */
export const bare = (url: string) => url.replace(/^https?:\/\//, '').replace(/\/$/, '');

export const isUrl = (s: string) => /^https?:\/\/[^/\s]+/.test(s);

/** 请求头写成每行一个。 */
export const headerText = (h: Record<string, string> = {}) =>
  Object.entries(h)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');

/** “名称: 值”，每行一个。格式不对时返回那一行。 */
export function parseHeaders(text: string): Record<string, string> | string {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const m = /^\s*([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*:\s*(.*?)\s*$/.exec(line);
    if (!m) return line.trim();
    out[m[1]!] = m[2]!;
  }
  return out;
}

/** 请求头写错时的说明。 */
export function headerProblem(text: string): string | null {
  const h = parseHeaders(text);
  return typeof h === 'string' ? tr('integrations.header_line_is_wrong', { line: h }) : null;
}
