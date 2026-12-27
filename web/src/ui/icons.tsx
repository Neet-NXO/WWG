import type { SVGAttributes } from 'preact';
import { listText, tr } from '../lib/i18n.ts';

function icon(d: string, extra: Partial<SVGAttributes<SVGSVGElement>> = {}) {
  return (
    <svg
      class="icon"
      viewBox="0 0 16 16"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      stroke-width="1.5"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
      {...extra}
    >
      <path d={d} />
    </svg>
  );
}

export const Close = () => icon('M4 4l8 8M12 4l-8 8');
export const Check = () => icon('M3 8.5l3.2 3L13 4.5', { 'stroke-width': 2 });
export const Search = () => icon('M7 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zM10.5 10.5L14 14');
export const Chevron = () => icon('M4 6l4 4 4-4');
export const Menu = () => icon('M2 4h12M2 8h12M2 12h12');
export const Globe = () =>
  icon('M8 1.75a6.25 6.25 0 1 0 0 12.5a6.25 6.25 0 1 0 0-12.5M1.75 8h12.5M8 1.75c-4 3.6-4 8.900 0 12.5c4-3.6 4-8.900 0-12.5');
export const More = () => icon('M3.5 8h.01M8 8h.01M12.5 8h.01', { 'stroke-width': 2.5 });
export const Copy = () => icon('M5.5 5.5h7v8h-7zM3.5 10.5v-8h7');
export const Swap = () => icon('M2.5 5.5h10M10 3l2.5 2.5L10 8M13.5 10.5h-10M6 8l-2.5 2.5L6 13');
export const Alert = () => icon('M8 2.5l6 11H2zM8 6.8v3M8 11.6v.01');
export const Back = () => icon('M10 3L5 8l5 5');
export const Help = () => icon('M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM6.4 6.4a1.6 1.6 0 1 1 2.3 1.5c-.5.3-.7.6-.7 1.1M8 11v.01');
export const Trash = () => icon('M3 4.5h10M6 4.5v-2h4v2M4.5 4.5l.5 9h6l.5-9');

export type PathKind = 'direct' | 'relay' | 'idle' | 'down';

/** 直连：两点一线。经中继：中间多一个空心点。没有连着：点线。断开：线断开。 */
export function PathGlyph({ kind }: { kind: PathKind }) {
  const label = {
    direct: tr('common.direct'),
    relay: tr('common.relayed'),
    idle: tr('common.not_connected'),
    down: tr('common.down'),
  }[kind];
  return (
    <svg class={`path-glyph ${kind}`} viewBox="0 0 36 12" width="36" height="12" role="img" aria-label={label}>
      <title>{label}</title>
      {kind === 'direct' && <path d="M5 6h26" />}
      {kind === 'idle' && <path d="M9 6h20" stroke-dasharray="2 3" />}
      {kind === 'relay' && <path d="M5 6h9M22 6h9" />}
      {kind === 'down' && <path d="M5 6h7M24 6h7" />}
      {kind === 'relay' && <circle class="hop" cx="18" cy="6" r="3" />}
      {kind === 'down' && <path d="M16 4l4 4M20 4l-4 4" />}
      <circle cx="4" cy="6" r="3" />
      <circle cx="32" cy="6" r="3" />
    </svg>
  );
}

/** 访问方向：单向、双向，或者拒绝。 */
export function FlowArrow({ both, drop }: { both: boolean; drop: boolean }) {
  const label = listText([drop ? tr('common.deny') : tr('common.allow'), both ? tr('common.both_ways') : tr('icons.one_way')]);
  return (
    <svg class={`flow-arrow ${drop ? 'drop' : ''}`} viewBox="0 0 34 12" width="34" height="12" role="img" aria-label={label}>
      <title>{label}</title>
      <path d={`M${both ? 3 : 1} 6H31M27 2l4 4-4 4${both ? 'M7 2L3 6l4 4' : ''}`} />
      {drop && <path class="cross" d="M13.5 2l7 8M20.5 2l-7 8" />}
    </svg>
  );
}
