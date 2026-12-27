import { useEffect, useRef, useState } from 'preact/hooks';
import { type Query, useQuery } from '../api/query.ts';
import type { Paged } from '../api/types.ts';
import { type Children, cx, Load } from './core.tsx';
import { usePhone } from './fold.tsx';
import { Search } from './icons.tsx';
import { Pager, PHONE_ROWS } from './table.tsx';
import { tr } from '../lib/i18n.ts';

// 记录可能有几十万条，搜索和分页都交给服务端做，新的在前。

export interface PagedColumn<T> {
  id: string;
  title: string;
  cell: (row: T) => Children;
  num?: boolean;
  wide?: boolean;
  class?: string;
}

/** 停止输入一会儿之后才更新，免得每个字母都去查一次。 */
export function useSettled<T>(value: T, ms = 300): T {
  const [out, setOut] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setOut(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return out;
}

export function SearchBox({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) {
  return (
    <label class="search">
      <Search />
      <input
        type="search"
        placeholder={label}
        aria-label={label}
        value={value}
        onInput={(e) => onChange(e.currentTarget.value)}
      />
    </label>
  );
}

export function PagedTable<T>({
  label,
  path,
  params,
  columns,
  id,
  empty,
  filtered,
  onRow,
}: {
  label: string;
  path: string;
  /** 筛选条件，空的不发。 */
  params: Record<string, string>;
  columns: PagedColumn<T>[];
  id: (row: T) => string;
  empty: Children;
  /** 正在筛选时，没有结果要换一种说法。 */
  filtered: boolean;
  onRow?: (row: T) => void;
}) {
  const size = usePhone() ? PHONE_ROWS : 50;
  const [page, setPage] = useState(1);
  const view = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
  // 筛选变了就回到第一页。
  const last = useRef(view);
  const at = last.current === view ? page : 1;
  useEffect(() => {
    last.current = view;
    setPage(at);
  }, [view]);
  const q = useQuery<Paged<T>>(`${path}?page=${at}&page_size=${size}${view && `&${view}`}`);
  // 换页时先留着原来的内容，新的到了再换。
  const kept = useRef<Paged<T> | undefined>(undefined);
  if (q.data) kept.current = q.data;
  const shown: Query<Paged<T>> = { ...q, data: q.error ? undefined : (q.data ?? kept.current) };
  return (
    <Load q={shown}>
      {(d) =>
        d.data.length === 0 ? (
          filtered ? (
            <p class="empty">{tr('common.no_matching_entries')}</p>
          ) : (
            empty
          )
        ) : (
          <div class="table-box" aria-busy={!q.data}>
            <div class="table-scroll">
              <table class="table" aria-label={label}>
                <thead>
                  <tr>
                    {columns.map((c) => (
                      <th key={c.id} scope="col" class={cx(c.num && 'num', c.wide && 'wide', c.class)}>
                        {c.title}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {d.data.map((r) => (
                    <tr
                      key={id(r)}
                      class={cx(onRow && 'click')}
                      onClick={onRow && (() => !window.getSelection()?.toString() && onRow(r))}
                    >
                      {columns.map((c) => (
                        <td key={c.id} class={cx(c.num && 'num', c.wide && 'wide', c.class)}>
                          {c.cell(r)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={d.page - 1} size={d.page_size} total={d.total_records} onChange={(x) => setPage(x + 1)} />
          </div>
        )
      }
    </Load>
  );
}
