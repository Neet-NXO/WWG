import { createContext } from 'preact';
import { useContext, useMemo } from 'preact/hooks';
import { api } from './api/client.ts';
import { byId, invalidate, type Query, useQuery } from './api/query.ts';
import type { Group, Op, Peer, User } from './api/types.ts';
import type { PickItem } from './ui/form.tsx';
import { lang, tr } from './lib/i18n.ts';

/** 权限模块的名字，见 web/API.md。 */
export type Module =
  | 'accounts'
  | 'settings'
  | 'peers'
  | 'setup_keys'
  | 'groups'
  | 'policies'
  | 'posture_checks'
  | 'networks'
  | 'routes'
  | 'exit_nodes'
  | 'exit_routes'
  | 'dns'
  | 'nameservers'
  | 'users'
  | 'pats'
  | 'events'
  | 'identity_providers'
  | 'remote_jobs'
  | 'notifications'
  | 'event_streaming'
  | 'speedtests';

/** 服务端可能还没有实现的功能。它在 permissions.features 里列出已经做好的，其余的页面上不出现。 */
export type Feature =
  | 'identity_providers'
  | 'remote_jobs'
  | 'network_traffic'
  | 'notifications'
  | 'event_streaming'
  | 'geo_check'
  | 'certificate_check'
  | 'auto_update'
  | 'metrics_push'
  | 'lazy_connection'
  | 'routing_dns'
  | 'delete_account';
const optional: Module[] = ['identity_providers', 'remote_jobs', 'notifications', 'event_streaming'];

export interface Session {
  user: User;
  can: (module: Module, op?: Op) => boolean;
  has: (feature: Feature) => boolean;
}

export const SessionContext = createContext<Session | null>(null);

export function makeSession(user: User): Session {
  const has = (f: string) => !!user.permissions?.features?.includes(f);
  return {
    user,
    has,
    can: (module, op = 'read') => !!user.permissions?.modules[module]?.[op] && (!optional.includes(module) || has(module)),
  };
}

export function useSession(): Session {
  const s = useContext(SessionContext);
  if (!s) throw new Error('useSession: no SessionContext');
  return s;
}

export function usePeers(refreshMs?: number): Query<Peer[]> & { map: Map<string, Peer> } {
  const q = useQuery<Peer[]>('/api/peers', refreshMs);
  const map = useMemo(() => byId(q.data), [q.data]);
  return { ...q, map };
}

export function useGroups(): Query<Group[]> & { map: Map<string, Group>; items: PickItem[]; name: (id: string) => string } {
  const { can } = useSession();
  const q = useQuery<Group[]>(can('groups') ? '/api/groups' : null);
  const map = useMemo(() => byId(q.data), [q.data]);
  const items = useMemo(
    () =>
      [...(q.data ?? [])]
        .sort((a, b) => a.name.localeCompare(b.name, lang))
        .map((g) => ({ id: g.id, label: g.name, note: tr('session.devices', { n: g.peers_count }) })),
    [q.data],
  );
  return { ...q, map, items, name: (id) => map.get(id)?.name ?? (q.data ? id : '…') };
}

/** 在挑选用户组的地方直接新建一个。 */
export async function createGroup(name: string): Promise<string> {
  const g = await api<Group>('POST', '/api/groups', { name, peers: [], resources: [] });
  await invalidate('/api/groups');
  return g.id;
}
