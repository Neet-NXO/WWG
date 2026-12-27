import { tr } from './i18n.ts';
// 表单里的地址检查。只为了当场指出写错的地方，最终以控制器的检查为准。

export function isIPv4(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return !!m && m.slice(1).every((x) => Number(x) <= 255 && String(Number(x)) === x);
}

export function isIPv6(s: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(':')) return false;
  try {
    new URL(`http://[${s}]/`);
    return true;
  } catch {
    return false;
  }
}

export function isIP(s: string): boolean {
  return isIPv4(s) || isIPv6(s);
}

export function isCidr(s: string): boolean {
  const i = s.lastIndexOf('/');
  if (i < 0) return false;
  const ip = s.slice(0, i);
  const len = s.slice(i + 1);
  if (!/^\d{1,3}$/.test(len)) return false;
  return isIPv4(ip) ? Number(len) <= 32 : isIPv6(ip) && Number(len) <= 128;
}

/** 域名，允许开头一个 `*.`。 */
export function isDomain(s: string): boolean {
  const d = s.startsWith('*.') ? s.slice(2) : s;
  return (
    d.length <= 253 &&
    /^(?:[a-zA-Z0-9\u0080-\uffff](?:[a-zA-Z0-9\u0080-\uffff-]{0,61}[a-zA-Z0-9\u0080-\uffff])?\.)*[a-zA-Z0-9\u0080-\uffff](?:[a-zA-Z0-9\u0080-\uffff-]{0,61}[a-zA-Z0-9\u0080-\uffff])?$/.test(
      d,
    ) &&
    !/^[\d.]+$/.test(d)
  );
}

export interface PortSpec {
  ports: string[];
  ranges: { start: number; end: number }[];
}

/** 解析“22, 80, 8000-9000”。格式不对时返回说明文字。 */
export function parsePorts(text: string): PortSpec | string {
  const out: PortSpec = { ports: [], ranges: [] };
  for (const raw of text.split(/[,，、\s]+/)) {
    if (!raw) continue;
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(raw);
    const a = m ? Number(m[1]) : 0;
    const b = m?.[2] ? Number(m[2]) : a;
    if (!m || a < 1 || b > 65535 || a > b) return tr('net.isnt_a_valid_port_enter_a_number_or', { raw });
    if (a === b) out.ports.push(String(a));
    else out.ranges.push({ start: a, end: b });
  }
  return out;
}

/** 接口规定 ports 和 port_ranges 只能给一个；混用时把单个端口也写成范围。 */
export function portFields(p: PortSpec): { ports?: string[]; port_ranges?: { start: number; end: number }[] } {
  if (p.ranges.length === 0) return { ports: p.ports };
  return {
    port_ranges: [...p.ports.map((x) => ({ start: Number(x), end: Number(x) })), ...p.ranges],
  };
}

export function portText(r: { ports?: string[] | null; port_ranges?: { start: number; end: number }[] | null }): string {
  return [
    ...(r.ports ?? []),
    ...(r.port_ranges ?? []).map((x) => (x.start === x.end ? `${x.start}` : `${x.start}-${x.end}`)),
  ].join(', ');
}

/** 控制器地址，例如 udp://203.0.113.10:4433。 */
export function isCtlAddr(s: string): boolean {
  const m = /^(udp|tcp|tls|raw):\/\/(\[[0-9a-fA-F:.]+\]|[^\s:[\]/]+):(\d{1,5})$/.exec(s);
  if (!m) return false;
  const host = m[2]!;
  const port = Number(m[3]);
  return port >= 1 && port <= 65535 && (host.startsWith('[') ? isIPv6(host.slice(1, -1)) : isIPv4(host) || isDomain(host));
}

/** 每行或逗号分开的多个值。 */
export function splitList(text: string): string[] {
  return [...new Set(text.split(/[,，\s]+/).filter(Boolean))];
}

/** “1.1.1.1”“1.1.1.1:5353”“[2001:db8::1]:5353”。 */
export function parseServer(s: string): { ip: string; ns_type: 'udp'; port: number } | null {
  const m = /^\[(.+)\](?::(\d+))?$/.exec(s) ?? /^([\d.]+)(?::(\d+))?$/.exec(s) ?? [s, s];
  const ip = m[1]!;
  const port = m[2] ? Number(m[2]) : 53;
  return isIP(ip) && port >= 1 && port <= 65535 ? { ip, ns_type: 'udp', port } : null;
}

export function serverText(x: { ip: string; port: number }): string {
  if (x.port === 53) return x.ip;
  return x.ip.includes(':') ? `[${x.ip}]:${x.port}` : `${x.ip}:${x.port}`;
}
