import { useMemo, useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { useLive } from '../api/live.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { NetTick, Peer, User } from '../api/types.ts';
import { ago, dateTime } from '../lib/format.ts';
import { navigate, setQuery, useLocation } from '../lib/router.ts';
import { usePeers, useSession } from '../session.tsx';
import { A, Button, confirm, CopyButton, Empty, Load, MenuButton, Page, Status, Tags, toast } from '../ui/core.tsx';
import { Filter } from '../ui/form.tsx';
import { leave } from '../ui/item.tsx';
import { TxRx } from '../ui/link.tsx';
import { type Column, Table } from '../ui/table.tsx';
import { AddPeer } from './add-peer.tsx';
import { tr } from '../lib/i18n.ts';

type Show = 'all' | 'online' | 'offline' | 'waiting' | 'expired';

export function peerStatus(p: Peer) {
  if (p.approval_required) return <Status tone="warn">{tr('common.waiting_for_approval')}</Status>;
  if (p.login_expired) return <Status tone="warn">{tr('common.sign_in_expired')}</Status>;
  return p.connected ? <Status tone="good">{tr('common.online')}</Status> : <Status tone="off">{tr('common.offline')}</Status>;
}

/** 修改设备时，接口要求带上全部必填字段。 */
export function peerUpdate(p: Peer, patch: Partial<Peer>) {
  const v = { ...p, ...patch };
  return api<Peer>('PUT', `/api/peers/${p.id}`, {
    name: v.name,
    ssh_enabled: v.ssh_enabled,
    login_expiration_enabled: v.login_expiration_enabled,
    inactivity_expiration_enabled: v.inactivity_expiration_enabled,
    approval_required: v.approval_required,
    ...(patch.ip ? { ip: patch.ip } : {}),
    ...(patch.ipv6 ? { ipv6: patch.ipv6 } : {}),
  });
}

export async function approvePeer(p: Peer) {
  const ok = await confirm({
    title: tr('peers.approve', { name: p.name }),
    danger: false,
    action: tr('common.approve'),
    body: (
      <>
        <p>{tr('peers.the_name_was_chosen_by_the_device')}</p>
        <p>
          <code>{p.id}</code>
        </p>
      </>
    ),
    run: () => peerUpdate(p, { approval_required: false }),
  });
  if (ok) {
    toast(tr('peers.approved', { name: p.name }));
    await invalidate('/api/peers');
  }
}

export async function deletePeer(p: Peer, next?: string): Promise<boolean> {
  const ok = await confirm({
    title: tr('peers.delete', { name: p.name }),
    action: tr('common.delete'),
    body: <p>{tr('peers.it_disconnects_at_once_and_leaves')}</p>,
    run: () => api('DELETE', `/api/peers/${p.id}`),
  });
  if (ok) {
    toast(tr('peers.deleted', { name: p.name }));
    if (next) await leave(next);
    await invalidate('/api/peers', '/api/groups');
  }
  return ok;
}

/** 登录过期的设备，确认是本人的之后重新计时，不用到设备上操作。 */
export async function renewPeer(p: Peer): Promise<void> {
  const ok = await confirm({
    title: tr('peers.renew_the_sign_in_of', { name: p.name }),
    action: tr('peers.renew'),
    danger: false,
    body: <p>{tr('peers.it_can_reconnect_at_once_and_its')}</p>,
    run: () => api('POST', `/api/wwg/peers/${p.id}/login`),
  });
  if (!ok) return;
  toast(tr('peers.renewed_the_sign_in_of', { name: p.name }));
  await invalidate('/api/peers');
}

export function PeersPage() {
  const { can, user } = useSession();
  const peers = usePeers(15_000);
  const users = useQuery<User[]>(can('users') ? '/api/users' : null);
  const show = (useLocation().query.get('show') ?? 'all') as Show;
  const [adding, setAdding] = useState(false);
  const [rates, setRates] = useState<Record<string, [number, number]>>({});
  useLive('/api/wwg/live?peers=1', { tick: (d: NetTick) => setRates(d.peers ?? {}) });

  const owner = useMemo(() => new Map((users.data ?? []).map((u) => [u.id, u.name || u.email])), [users.data]);
  const columns: Column<Peer>[] = [
    {
      id: 'name',
      title: tr('common.device'),
      sort: (p) => p.name,
      cell: (p) => (
        <span class="two">
          <A class="strong" href={`/peers/${p.id}`}>
            {p.name}
          </A>
          <small class="clip">{owner.get(p.user_id) ?? p.dns_label}</small>
        </span>
      ),
    },
    {
      id: 'status',
      title: tr('common.status'),
      sort: (p) => (p.approval_required ? 0 : p.login_expired ? 1 : p.connected ? 2 : 3),
      cell: peerStatus,
    },
    {
      id: 'rate',
      title: tr('peers.live_traffic'),
      num: true,
      sort: (p) => (rates[p.id]?.[0] ?? 0) + (rates[p.id]?.[1] ?? 0),
      cell: (p) => (p.connected ? <TxRx tx={rates[p.id]?.[0]} rx={rates[p.id]?.[1]} /> : <span class="muted">—</span>),
    },
    {
      id: 'ip',
      title: tr('common.address'),
      wide: true,
      sort: (p) => p.ip,
      cell: (p) => (
        <span class="addr">
          {p.ip}
          <CopyButton text={p.ip} label={tr('peers.copy_address')} />
        </span>
      ),
    },
    {
      id: 'groups',
      title: tr('common.groups'),
      wide: true,
      cell: (p) => <Tags items={p.groups.map((g) => g.name).filter((g) => g !== 'All')} max={2} none="" />,
    },
    {
      id: 'os',
      title: tr('common.os'),
      wide: true,
      sort: (p) => p.os,
      cell: (p) => (
        <span class="two">
          <span>{p.os || '—'}</span>
          {p.version && <small>WWG {p.version}</small>}
        </span>
      ),
    },
    {
      id: 'seen',
      title: tr('common.last_seen'),
      wide: true,
      sort: (p) => (p.connected ? Number.MAX_SAFE_INTEGER : new Date(p.last_seen).getTime()),
      cell: (p) => <span title={dateTime(p.last_seen)}>{p.connected ? tr('common.now') : ago(p.last_seen)}</span>,
    },
    {
      id: 'menu',
      title: '',
      class: 'tight',
      cell: (p) => (
        <MenuButton
          items={[
            p.approval_required && can('peers', 'update') && { label: tr('common.approve'), run: () => void approvePeer(p) },
            p.login_expired &&
              (can('peers', 'update') || p.user_id === user.id) && {
                label: tr('common.renew_sign_in'),
                run: () => void renewPeer(p),
              },
            { label: tr('peers.view_links'), run: () => navigate(`/peers/${p.id}`) },
            { label: tr('common.edit'), run: () => navigate(`/peers/${p.id}/info`) },
            can('peers', 'delete') && { label: tr('common.delete'), danger: true, run: () => void deletePeer(p) },
          ]}
        />
      ),
    },
  ];

  return (
    <Page
      title={tr('common.devices')}
      actions={
        <Button kind="primary" onClick={() => setAdding(true)}>
          {tr('common.add_device')}
        </Button>
      }
    >
      <Load q={peers}>
        {(all) => {
          const tests: Record<Show, (p: Peer) => boolean> = {
            all: () => true,
            online: (p) => p.connected,
            offline: (p) => !p.connected && !p.approval_required,
            waiting: (p) => p.approval_required,
            expired: (p) => p.login_expired,
          };
          const labels: [Show, string][] = [
            ['all', tr('peers.all')],
            ['online', tr('common.online')],
            ['offline', tr('common.offline')],
            ['waiting', tr('common.waiting_for_approval')],
            ['expired', tr('common.sign_in_expired')],
          ];
          return (
            <Table
              label={tr('common.devices')}
              rows={all.filter(tests[show] ?? tests.all)}
              columns={columns}
              id={(p) => p.id}
              initialSort={{ id: 'name' }}
              search={(p) =>
                [
                  p.name,
                  p.hostname,
                  p.dns_label,
                  ...p.extra_dns_labels,
                  p.ip,
                  p.ipv6,
                  p.os,
                  owner.get(p.user_id),
                  ...p.groups.map((g) => g.name),
                ].join(' ')
              }
              searchLabel={tr('peers.search_name_address_or_group')}
              filters={
                <Filter
                  label={tr('common.filter')}
                  value={show}
                  onChange={(v) => setQuery({ show: v === 'all' ? null : v })}
                  options={labels
                    .map(([value, label]) => ({ value, n: all.filter(tests[value]).length, label }))
                    .filter((o) => o.value === 'all' || o.value === show || o.n > 0)
                    .map((o) => ({ value: o.value, label: `${o.label} ${o.n}` }))}
                />
              }
              filterKey={show}
              onRow={(p) => navigate(`/peers/${p.id}`)}
              dim={(p) => !p.connected && !p.approval_required}
              empty={
                <Empty title={show === 'all' ? tr('common.no_devices_in_the_network_yet') : tr('peers.no_devices_like_this')}>
                  {show === 'all' && tr('peers.choose_add_device_and_run_two')}
                </Empty>
              }
            />
          );
        }}
      </Load>
      {adding && <AddPeer onClose={() => setAdding(false)} />}
    </Page>
  );
}
