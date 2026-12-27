import type { Link, Pair } from '../api/types.ts';
import { ms, pct, rateParts } from '../lib/format.ts';
import { cx, type Tone } from './core.tsx';
import { PathGlyph, type PathKind } from './icons.tsx';
import { tr } from '../lib/i18n.ts';

// 线路状况的显示。总览、设备列表和设备详情共用。

export const kindNames: Record<string, string> = { udp: 'UDP', tcp: 'TCP', tls: 'TLS', raw: tr('link.raw_ip') };

export function carrierText(l: { kind: string | null; carriers: number | null }): string {
  if (!l.kind) return '—';
  const name = kindNames[l.kind] ?? l.kind;
  return l.carriers && l.carriers > 1 ? `${name} × ${l.carriers}` : name;
}

const cipherNames: Record<string, string> = { aes: 'AES-256-GCM', chacha: 'ChaCha20-Poly1305' };

export function cipherText(cipher: string | null): string {
  return cipher ? (cipherNames[cipher] ?? cipher) : '—';
}

export function pathKind(l: { up: boolean; relayed: boolean | null }): PathKind {
  return !l.up ? 'idle' : l.relayed ? 'relay' : 'direct';
}

export function Glyph({ link }: { link: Link }) {
  return <PathGlyph kind={pathKind(link)} />;
}

/** 两个方向里较差的一个；都没有数据时为 null。 */
export function worst(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

/** 线上丢包超过 0.2% 会开始纠错，超过 5% 属于很差。 */
export function lossTone(v: number | null): Tone {
  if (v === null || v <= 0.2) return 'plain';
  return v > 5 ? 'bad' : 'warn';
}

/** 最终没补回来的丢包，有一点就值得注意。 */
export function residualTone(v: number | null): Tone {
  if (v === null || v < 0.01) return 'plain';
  return v > 0.5 ? 'bad' : 'warn';
}

/** 上下两行：发出在上，收到在下，与流量带的方向一致。 */
export function TxRx({ tx, rx }: { tx: number | null | undefined; rx: number | null | undefined }) {
  return (
    <span class="txrx">
      <Rate bps={tx} class="tx" label={tr('common.sent')} />
      <Rate bps={rx} class="rx" label={tr('common.received')} />
    </span>
  );
}

export function Rate({ bps, class: cls, label }: { bps: number | null | undefined; class?: string; label?: string }) {
  const [n, u] = rateParts(bps);
  return (
    <span class={cx('rate', cls)} title={label}>
      <b>{n}</b>
      {/* 发出和收到分三列对齐，没有数据时也要占住单位那一列。 */}
      {(u || label) && <small>{u}</small>}
    </span>
  );
}

/** 线上丢包在上，最终丢包在下。 */
export function Loss({ link }: { link: Link | Pair }) {
  const raw = worst(link.loss, link.tx_loss);
  const left = worst(link.residual, link.tx_residual);
  if (raw === null) return <span class="muted">—</span>;
  if (raw === 0 && !left) return <span class="muted">0%</span>;
  return (
    <span class="two">
      <span class={`tone ${lossTone(raw)}`}>
        <small>{tr('common.raw')}</small> {pct(raw)}
      </span>
      <span class={`tone ${residualTone(left)}`}>
        <small>{tr('common.final')}</small> {pct(left)}
      </span>
    </span>
  );
}

export function Delay({ link }: { link: Link }) {
  if (link.rtt_ms === null) return <span class="muted">—</span>;
  return (
    <span class="two">
      <span>{ms(link.rtt_ms)}</span>
      <small>{tr('link.lowest', { ms: ms(link.min_rtt_ms) })}</small>
    </span>
  );
}
