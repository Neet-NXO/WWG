import { useEffect, useRef, useState } from 'preact/hooks';
import { clock } from '../lib/format.ts';
import { cx } from './core.tsx';
import { listText, tr } from '../lib/i18n.ts';

export type Num = number | null | undefined;

/** 元素的当前宽度。 */
export function useWidth<E extends HTMLElement>(): [{ current: E | null }, number] {
  const ref = useRef<E>(null);
  const [w, setW] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const o = new ResizeObserver(([e]) => setW(Math.round(e!.contentRect.width)));
    o.observe(el);
    return () => o.disconnect();
  }, []);
  return [ref, w];
}

/** 数据断开的地方线也断开，不用直线连过去。 */
function segments(xs: number[], ys: (number | null)[]): [number, number][][] {
  const out: [number, number][][] = [];
  let cur: [number, number][] = [];
  for (let i = 0; i < xs.length; i++) {
    const y = ys[i];
    if (y === null || y === undefined) {
      if (cur.length) out.push(cur);
      cur = [];
    } else cur.push([xs[i]!, y]);
  }
  if (cur.length) out.push(cur);
  return out;
}

const f1 = (n: number) => n.toFixed(1);
const linePath = (segs: [number, number][][]) =>
  segs.map((s) => 'M' + (s.length === 1 ? [s[0]!, s[0]!] : s).map(([x, y]) => `${f1(x)} ${f1(y)}`).join('L')).join('');
const areaPath = (segs: [number, number][][], base: number) =>
  segs
    .filter((s) => s.length > 1)
    .map(
      (s) =>
        `M${f1(s[0]![0])} ${f1(base)}L${s.map(([x, y]) => `${f1(x)} ${f1(y)}`).join('L')}L${f1(s[s.length - 1]![0])} ${f1(base)}Z`,
    )
    .join('');

/**
 * 流量带：中线以上是发出，以下是收到。
 * 列表里每一行共用同一个上限 max，才能直接比较粗细。
 */
export function Ribbon({
  points,
  now,
  span,
  max,
  width = 132,
  height = 30,
}: {
  points: { t: number; tx: number | null; rx: number | null }[];
  now: number;
  span: number;
  max: number;
  width?: number;
  height?: number;
}) {
  const mid = height / 2;
  const top = Math.max(max, 1);
  const recent = points.filter((p) => p.t >= now - span);
  const xs = recent.map((p) => width - ((now - p.t) / span) * width);
  const amp = mid - 1.5;
  const up = segments(
    xs,
    recent.map((p) => (p.tx === null ? null : mid - 0.5 - Math.min(1, p.tx / top) * amp)),
  );
  const down = segments(
    xs,
    recent.map((p) => (p.rx === null ? null : mid + 0.5 + Math.min(1, p.rx / top) * amp)),
  );
  return (
    <svg class="ribbon" viewBox={`0 0 ${width} ${height}`} width={width} height={height} aria-hidden="true">
      <path class="axis" d={`M0 ${mid}H${width}`} />
      <path class="tx" d={areaPath(up, mid - 0.5)} />
      <path class="rx" d={areaPath(down, mid + 0.5)} />
    </svg>
  );
}

/** 曲线的时间窗口：刚打开时是 1 分钟，随着数据变多逐渐加长。 */
export function growingSpan(first: number | undefined, now: number, longest: number): number {
  return Math.min(longest, Math.max(60_000, now - (first ?? now)));
}

export interface Series {
  id: string;
  label: string;
  /** 样式表里的颜色变量名，例如 "tx"。 */
  color: string;
  values: Num[];
  area?: boolean;
  /** 参考线，画成虚线。 */
  dash?: boolean;
  /** 画在中线以下。 */
  below?: boolean;
}

function niceMax(v: number): number {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 1.5, 2, 3, 4, 5, 6, 8, 10]) if (v <= m * p * 1.0001) return m * p;
  return 10 * p;
}

/**
 * 随时间变化的曲线，右端是现在。
 * hover 由外面保存，上下几张图就能一起指到同一时刻。
 */
export function TimeChart({
  title,
  times,
  series,
  span,
  now,
  height = 132,
  format,
  floor = 0,
  hover,
  onHover,
  axis = 'ago',
}: {
  title: string;
  times: number[];
  series: Series[];
  span: number;
  now: number;
  height?: number;
  format: (v: Num) => string;
  /** 纵轴上限至少这么大，免得把微小波动放大。 */
  floor?: number;
  hover?: number | null;
  onHover?: (t: number | null) => void;
  axis?: 'ago' | 'elapsed';
}) {
  const [box, w] = useWidth<HTMLDivElement>();
  const [own, setOwn] = useState<number | null>(null);
  const at = onHover ? (hover ?? null) : own;
  const setAt = onHover ?? setOwn;
  const start = now - span;
  const mirrored = series.some((s) => s.below);
  let peak = floor;
  for (const s of series) for (const v of s.values) if (v !== null && v !== undefined && v > peak) peak = v;
  const max = niceMax(peak);
  // 最上面留一行给刻度文字，免得压住曲线。
  const top = 18;
  const plot = height - top - 1;
  const base = mirrored ? top + plot / 2 : top + plot;
  const amp = mirrored ? plot / 2 : plot;
  const x = (t: number) => ((t - start) / span) * w;
  const y = (v: Num, below?: boolean) =>
    v === null || v === undefined ? null : base + (below ? 1 : -1) * (Math.min(v, max) / max) * amp;
  const xs = times.map(x);
  const tick = (v: number) => format(v).replace(/\.0+(?=\D|$)/, '');

  let i = -1;
  if (at !== null && times.length) {
    let best = Infinity;
    for (let k = 0; k < times.length; k++) {
      const d = Math.abs(times[k]! - at);
      if (d < best) {
        best = d;
        i = k;
      }
    }
  }
  const step = span <= 90_000 ? (span <= 35_000 ? 5_000 : 15_000) : 60_000;
  const ticks: number[] = [];
  // 太靠边的刻度文字会伸出图外，不显示。
  for (let d = step; d < span; d += step) {
    const left = (axis === 'elapsed' ? d / span : 1 - d / span) * w;
    if (left > 28 && left < w - 24) ticks.push(d);
  }
  const move = (e: PointerEvent) => {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setAt(start + ((e.clientX - r.left) / r.width) * span);
  };
  const keys = (e: KeyboardEvent) => {
    if ((e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') || times.length === 0) return;
    e.preventDefault();
    const k = i < 0 ? times.length - 1 : Math.max(0, Math.min(times.length - 1, i + (e.key === 'ArrowLeft' ? -1 : 1)));
    setAt(times[k]!);
  };
  const tickText = (d: number) => {
    const s = d / 1000;
    if (axis === 'elapsed') return tr('common.s', { s });
    return s % 60 === 0 ? tr('chart.min_ago', { n: s / 60 }) : tr('chart.s_ago', { s });
  };
  // 没有指着某一刻时，即时曲线显示最新值；已经测完的曲线不显示。
  const shown = i >= 0 ? i : axis === 'ago' ? times.length - 1 : -1;

  return (
    <figure class="chart">
      <figcaption>
        <span class="chart-title">{title}</span>
        <ul class="legend">
          {series.map((s) => (
            <li key={s.id}>
              {series.length > 1 && (
                <>
                  <i class={cx('key', s.dash && 'dash', `c-${s.color}`)} />
                  <span>{s.label}</span>
                </>
              )}
              {shown >= 0 && <b>{format(s.values[shown])}</b>}
            </li>
          ))}
        </ul>
        {i >= 0 && (
          <time>{axis === 'ago' ? clock(times[i]!) : tr('chart.s', { s: ((times[i]! - start) / 1000).toFixed(1) })}</time>
        )}
      </figcaption>
      <div
        class="plot"
        ref={box}
        tabIndex={0}
        role="img"
        aria-label={listText([title, ...series.map((s) => `${s.label} ${format(s.values[s.values.length - 1])}`)])}
        onPointerMove={move}
        onPointerLeave={() => setAt(null)}
        onKeyDown={keys}
        onBlur={() => setAt(null)}
      >
        {w > 0 && (
          <svg width={w} height={height} aria-hidden="true">
            <path
              class="grid"
              d={`M0 ${top + 0.5}H${w}${mirrored ? `M0 ${height - 0.5}H${w}` : `M0 ${f1(top + plot / 2)}H${w}`}`}
            />
            <path class="base" d={`M0 ${base + (mirrored ? 0 : 0.5)}H${w}`} />
            {series.map((s) => {
              const segs = segments(
                xs,
                s.values.map((v) => y(v, s.below)),
              );
              return (
                <g key={s.id} class={`c-${s.color}`}>
                  {s.area && <path class="area" d={areaPath(segs, base)} />}
                  <path class={cx('line', s.dash && 'dash')} d={linePath(segs)} />
                </g>
              );
            })}
            {i >= 0 && (
              <g>
                <path class="cross" d={`M${f1(xs[i]!)} ${top}V${height}`} />
                {series.map((s) => {
                  const v = y(s.values[i], s.below);
                  return v === null ? null : <circle key={s.id} class={`dot c-${s.color}`} cx={xs[i]} cy={v} r="4" />;
                })}
              </g>
            )}
          </svg>
        )}
        <span class="ytick">{tick(max)}</span>
      </div>
      <div class="xticks" aria-hidden="true">
        {ticks.map((d) => (
          <span key={d} style={{ left: `${(axis === 'elapsed' ? d / span : 1 - d / span) * 100}%` }}>
            {tickText(d)}
          </span>
        ))}
        {axis === 'ago' && <span class="now">{tr('common.now')}</span>}
      </div>
    </figure>
  );
}
