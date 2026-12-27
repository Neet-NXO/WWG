import { api } from '../api/client.ts';
import { invalidate } from '../api/query.ts';
import type { Account, AccountSettings } from '../api/types.ts';

export const ACCOUNTS = '/api/accounts';

/** 账号设置要整份提交，只读的字段去掉。 */
export async function saveAccount(id: string, v: AccountSettings): Promise<Account> {
  const { embedded_idp_enabled: _, local_auth_disabled: __, ...settings } = v;
  const out = await api<Account>('PUT', `${ACCOUNTS}/${id}`, { settings });
  await invalidate(ACCOUNTS);
  return out;
}
