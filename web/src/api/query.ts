import { useCallback, useEffect, useState } from 'preact/hooks';
import { api, ApiError } from './client.ts';

// 很小的读取缓存：同一个路径只取一次，多个组件共用；改动之后按路径前缀作废。

interface Entry {
  data?: unknown;
  error?: ApiError;
  inflight?: Promise<void>;
  /** 作废次数。取数途中又被作废时，要再取一次。 */
  epoch: number;
  subs: Set<() => void>;
}

const cache = new Map<string, Entry>();

function entry(path: string): Entry {
  let e = cache.get(path);
  if (!e) cache.set(path, (e = { epoch: 0, subs: new Set() }));
  return e;
}

function load(path: string): Promise<void> {
  const e = entry(path);
  if (e.inflight) return e.inflight;
  const epoch = e.epoch;
  e.inflight = api<unknown>('GET', path)
    .then(
      (data) => {
        e.data = data;
        e.error = undefined;
      },
      (err: ApiError) => {
        e.error = err;
        if (err.status === 404 || err.status === 403) e.data = undefined;
      },
    )
    .then(() => {
      e.inflight = undefined;
      for (const f of [...e.subs]) f();
      if (e.epoch !== epoch && e.subs.size > 0) return load(path);
    });
  return e.inflight;
}

export interface Query<T> {
  data: T | undefined;
  error: ApiError | undefined;
  /** 还没有任何结果。重新读取时保留旧内容，不算 loading。 */
  loading: boolean;
  reload: () => void;
}

export function useQuery<T>(path: string | null, refreshMs?: number): Query<T> {
  const [, bump] = useState(0);
  useEffect(() => {
    if (!path) return;
    const e = entry(path);
    const f = () => bump((n) => n + 1);
    e.subs.add(f);
    if (e.data === undefined || e.error) void load(path);
    else f();
    let timer: number | undefined;
    if (refreshMs) {
      timer = window.setInterval(() => {
        if (!document.hidden) void load(path);
      }, refreshMs);
    }
    return () => {
      e.subs.delete(f);
      window.clearInterval(timer);
    };
  }, [path, refreshMs]);
  const reload = useCallback(() => {
    if (path) void load(path);
  }, [path]);
  const e = path ? cache.get(path) : undefined;
  return {
    data: e?.data as T | undefined,
    error: e?.error,
    loading: !!path && e?.data === undefined && !e?.error,
    reload,
  };
}

/** 让以这些前缀开头的缓存作废：正在显示的马上重取，其余删掉。 */
export async function invalidate(...prefixes: string[]): Promise<void> {
  const waits: Promise<void>[] = [];
  for (const [path, e] of cache) {
    if (!prefixes.some((p) => path.startsWith(p))) continue;
    e.epoch++;
    if (e.subs.size > 0) waits.push(load(path));
    else if (!e.inflight) cache.delete(path);
  }
  await Promise.all(waits);
}

export function clearCache() {
  cache.clear();
}

/** 列表按编号查找。 */
export function byId<T extends { id?: string }>(list: T[] | undefined): Map<string, T> {
  return new Map((list ?? []).map((x) => [x.id ?? '', x]));
}
