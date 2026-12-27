import { useEffect, useRef, useState } from 'preact/hooks';
import { api } from './client.ts';

export type LiveState = 'connecting' | 'open' | 'lost';

/**
 * 接收服务器推送。页面切到后台就断开，设备随即停止上报；切回来再连。
 * handlers 按事件名给出，返回 false 表示结束，不再重连。
 */
export function useLive(url: string | null, handlers: Record<string, (data: never) => void | boolean>): LiveState {
  const [state, setState] = useState<LiveState>('connecting');
  const latest = useRef(handlers);
  latest.current = handlers;

  useEffect(() => {
    if (!url) return;
    let source: EventSource | undefined;
    let retry: number | undefined;
    let done = false;
    let failures = 0;

    const close = () => {
      window.clearTimeout(retry);
      source?.close();
      source = undefined;
    };
    const open = () => {
      if (done || source || document.hidden) return;
      const s = (source = new EventSource(url));
      s.onopen = () => {
        failures = 0;
        setState('open');
      };
      for (const name of Object.keys(latest.current)) {
        s.addEventListener(name, (ev) => {
          const more = latest.current[name]?.(JSON.parse((ev as MessageEvent).data) as never);
          if (more === false) {
            done = true;
            close();
          }
        });
      }
      s.onerror = () => {
        if (done) return;
        setState('lost');
        // 浏览器自己会重连；只有服务器明确拒绝时才会停在 CLOSED。
        if (s.readyState !== EventSource.CLOSED) return;
        close();
        failures++;
        // 顺便确认登录还有效，失效时会跳到登录页。
        void api('GET', '/api/users/current').catch(() => {});
        retry = window.setTimeout(open, Math.min(30_000, 1000 * 2 ** failures));
      };
    };
    const onVisibility = () => {
      if (document.hidden) close();
      else open();
    };
    setState('connecting');
    open();
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      done = true;
      close();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [url]);

  return state;
}

/** 固定时长的采样记录，供曲线使用。 */
export class History<T extends { t: number }> {
  readonly span: number;
  points: T[] = [];
  constructor(spanMs: number) {
    this.span = spanMs;
  }
  push(p: T) {
    const last = this.points[this.points.length - 1];
    if (last && p.t <= last.t) return;
    this.points.push(p);
    const from = p.t - this.span;
    let drop = 0;
    while (this.points[drop] && this.points[drop]!.t < from) drop++;
    if (drop) this.points = this.points.slice(drop);
  }
}
