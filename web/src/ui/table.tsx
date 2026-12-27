import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { count } from '../lib/format.ts';
import { Button, type Children, cx } from './core.tsx';
import { usePhone } from './fold.tsx';
import { Chevron, Search } from './icons.tsx';
import { lang, tr } from '../lib/i18n.ts';

export interface Column<T> {
  id: string;
  title: string;
  cell: (row: T) => Children;
  /** 给出后可以按这一列排序。 */
  sort?: (row: T) => string | number;
  num?: boolean;
  /** 窄屏时隐藏，点开那一行仍能看到。 */
  wide?: boolean;
  class?: string;
  hint?: string;
}

export interface TableProps<T> {
  rows: T[];
  columns: Column<T>[];
  id: (row: T) => string;
  /** 参与搜索的文字。不给就不显示搜索框。 */
  search?: (row: T) => string;
  searchLabel?: string;
  /** 搜索框右边的筛选。 */
  filters?: Children;
  empty: Children;
  onRow?: (row: T) => void;
  /** 行下面展开的内容。返回 null 表示没有展开。 */
  detail?: (row: T) => Children | null;
  dim?: (row: T) => boolean;
  initialSort?: { id: string; desc?: boolean };
  /** 筛选条件变了就回到第一页。 */
  filterKey?: string;
  label: string;
}

/** 手机上每页的行数，连同标题和搜索框正好一屏。 */
export const PHONE_ROWS = 8;

/** 只有一页时不显示。页码从 0 开始。 */
export function Pager({
  page,
  size,
  total,
  onChange,
}: {
  page: number;
  size: number;
  total: number;
  onChange: (page: number) => void;
}) {
  if (total <= size) return null;
  const from = page * size;
  return (
    <nav class="pager" aria-label={tr('table.pages')}>
      <span class="muted">
        {tr('table.of', { from: count(from + 1), to: count(Math.min(total, from + size)), total: count(total) })}
      </span>
      <Button disabled={page <= 0} onClick={() => onChange(page - 1)}>
        {tr('table.previous_page')}
      </Button>
      <Button disabled={from + size >= total} onClick={() => onChange(page + 1)}>
        {tr('table.next_page')}
      </Button>
    </nav>
  );
}

const collator = new Intl.Collator(lang, { numeric: true });

function compare(a: string | number, b: string | number): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return collator.compare(String(a), String(b));
}

export function Table<T>(p: TableProps<T>) {
  const [q, setQ] = useState('');
  const [sort, setSort] = useState(p.initialSort);
  const size = usePhone() ? PHONE_ROWS : 50;
  const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [q, sort, p.filterKey]);

  const rows = useMemo(() => {
    let out = p.rows;
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length && p.search) {
      const text = p.search;
      out = out.filter((r) => {
        const t = text(r).toLowerCase();
        return words.every((w) => t.includes(w));
      });
    }
    const col = sort && p.columns.find((c) => c.id === sort.id);
    if (col?.sort) {
      const f = col.sort;
      const dir = sort!.desc ? -1 : 1;
      out = [...out].sort((a, b) => dir * compare(f(a), f(b)));
    }
    return out;
  }, [p.rows, p.columns, p.search, q, sort]);

  // 数据每秒都在变，鼠标停在表格上时保持原来的顺序，免得正要点的那一行跑掉。
  const hovering = useRef(false);
  const order = useRef<string[]>([]);
  let shown = rows;
  if (hovering.current && order.current.length) {
    const at = new Map(order.current.map((k, i) => [k, i]));
    shown = [...rows].sort((a, b) => (at.get(p.id(a)) ?? 1e9) - (at.get(p.id(b)) ?? 1e9));
  } else order.current = rows.map(p.id);
  // 行数变少时，原来那一页可能已经没有了。
  const at = Math.min(page, Math.max(0, Math.ceil(rows.length / size) - 1));
  shown = shown.slice(at * size, (at + 1) * size);
  return (
    <div class="table-box">
      {(p.search || p.filters) && (
        <div class="toolbar">
          {p.search && (
            <label class="search">
              <Search />
              <input
                type="search"
                placeholder={p.searchLabel ?? tr('table.search')}
                aria-label={p.searchLabel ?? tr('table.search')}
                value={q}
                onInput={(e) => setQ(e.currentTarget.value)}
              />
            </label>
          )}
          {p.filters}
        </div>
      )}
      {shown.length === 0 ? (
        p.rows.length > 0 ? (
          <p class="empty">{tr('table.nothing_matches', { q })}</p>
        ) : (
          p.empty
        )
      ) : (
        <div class="table-scroll">
          <table class="table" aria-label={p.label}>
            <thead>
              <tr>
                {p.columns.map((c) => {
                  const on = sort?.id === c.id;
                  return (
                    <th
                      key={c.id}
                      scope="col"
                      class={cx(c.num && 'num', c.wide && 'wide', c.class)}
                      title={c.hint}
                      aria-sort={on ? (sort!.desc ? 'descending' : 'ascending') : undefined}
                    >
                      {c.sort ? (
                        <button
                          type="button"
                          class={cx('sort', on && (sort!.desc ? 'desc' : 'asc'))}
                          onClick={() => setSort({ id: c.id, desc: on ? !sort!.desc : !!c.num })}
                        >
                          {c.title}
                          <Chevron />
                        </button>
                      ) : (
                        c.title
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody
              onPointerEnter={(e) => {
                hovering.current = e.pointerType === 'mouse';
              }}
              onPointerLeave={() => {
                hovering.current = false;
              }}
            >
              {shown.map((r) => {
                const key = p.id(r);
                const detail = p.detail?.(r) ?? null;
                return [
                  <tr
                    key={key}
                    class={cx(p.onRow && 'click', p.dim?.(r) && 'dim', !!detail && 'open')}
                    onClick={
                      p.onRow &&
                      (() => {
                        // 正在选中文字时不当作点击。
                        if (!window.getSelection()?.toString()) p.onRow!(r);
                      })
                    }
                  >
                    {p.columns.map((c) => (
                      <td key={c.id} class={cx(c.num && 'num', c.wide && 'wide', c.class)}>
                        {c.cell(r)}
                      </td>
                    ))}
                  </tr>,
                  detail && (
                    <tr key={`${key}/detail`} class="detail">
                      <td colSpan={p.columns.length}>{detail}</td>
                    </tr>
                  ),
                ];
              })}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={at} size={size} total={rows.length} onChange={setPage} />
    </div>
  );
}
