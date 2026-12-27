import type { ApiErrorBody } from './types.ts';
import { say, tr } from '../lib/i18n.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly body: Partial<ApiErrorBody>;
  constructor(status: number, body: Partial<ApiErrorBody>) {
    super(body.message ? say(body.message) : fallback(status));
    this.status = status;
    this.body = body;
  }
}

function fallback(status: number): string {
  if (status === 0) return tr('client.cant_reach_the_controller_check');
  if (status === 401) return tr('client.your_session_has_ended_sign_in');
  if (status === 403) return tr('client.your_role_doesnt_allow_this');
  if (status === 404) return tr('client.not_found_it_may_have_been_deleted');
  if (status === 429) return tr('client.too_many_attempts_try_again_in_a');
  return tr('client.the_controller_returned_an_error', { status });
}

let onUnauthorized: () => void = () => {};
/** 会话失效时调用一次，由应用外壳切到登录页。 */
export function setUnauthorizedHandler(f: () => void) {
  onUnauthorized = f;
}

export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';

/** 调用接口。失败时抛出 ApiError，它的 message 可以直接给用户看。 */
export async function api<T = void>(method: Method, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-WWG'] = '1';
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, {});
  }
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = undefined;
  }
  if (!res.ok) {
    const err = new ApiError(res.status, (data ?? {}) as Partial<ApiErrorBody>);
    if (res.status === 401 && !path.startsWith('/api/wwg/login')) onUnauthorized();
    throw err;
  }
  return data as T;
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
