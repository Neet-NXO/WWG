import { useMemo, useRef, useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { History, useLive } from '../api/live.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { AccessiblePeer, Link, Peer, PeerTick, Route, User } from '../api/types.ts';
import { ago, bytes, dateTime, mbps, ms, pct, rate, relayHost } from '../lib/format.ts';
import { isIP } from '../lib/net.ts';
import { navigate, setQuery, useLocation } from '../lib/router.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import { growingSpan, Ribbon, TimeChart } from '../ui/chart.tsx';
import {
  A,
  Button,
  Dialog,
  Empty,
  Facts,
  LinkButton,
  Load,
  MenuButton,
  Mono,
  Notice,
  Page,
  Section,
  Status,
  Tabs,
  Tags,
  toast,
} from '../ui/core.tsx';
import { countryName } from '../ui/countries.tsx';
import { Folds, PaneTabs, usePhone } from '../ui/fold.tsx';
import { FormDialog, PickField, SwitchField, TextField } from '../ui/form.tsx';
import { GeoCredit } from '../ui/geo.tsx';
import { carrierText, cipherText, Delay, Glyph, kindNames, Loss, TxRx, worst } from '../ui/link.tsx';
import { type Column, Table } from '../ui/table.tsx';
import { approvePeer, deletePeer, peerStatus, peerUpdate, renewPeer } from './peers.tsx';
import { Jobs } from './jobs.tsx';
import { listText, rich, tr } from '../lib/i18n.ts';

type Tab = 'links' | 'info' | 'reach' | 'jobs';

export function PeerPage({ id, tab = 'links' }: { id: string; tab?: Tab }) {
  const { can, has, user } = useSession();
  const q = useQuery<Peer>(`/api/peers/${id}`, 15_000);
  const p = q.data;
  const base = `/peers/${id}`;
  return (
    <Page
      title={p?.name ?? tr('common.device')}
      back={{ href: '/peers', label: tr('common.devices') }}
      lead={
        p && (
          <span class="peer-lead">
            {peerStatus(p)}
            <Mono copy>{p.ip}</Mono>
            <span>{p.os}</span>
            {!p.connected && !p.approval_required && <span>{tr('peer.last_seen', { ago: ago(p.last_seen) })}</span>}
          </span>
        )
      }
      actions={
        p && (
          <>
            {p.approval_required && can('peers', 'update') && (
              <Button kind="primary" onClick={() => void approvePeer(p)}>
                {tr('common.approve')}
              </Button>
            )}
            {p.login_expired && (can('peers', 'update') || p.user_id === user.id) && (
              <Button kind="primary" onClick={() => void renewPeer(p)}>
                {tr('common.renew_sign_in')}
              </Button>
            )}
            {can('speedtests', 'create') && p.connected && (
              <LinkButton href={`/speedtests?from=${id}`}>{tr('common.speed_test')}</LinkButton>
            )}
            <MenuButton
              items={[
                has('network_traffic') &&
                  can('events') && {
                    label: tr('traffic.traffic_log'),
                    run: () => navigate(`/events/traffic?device=${id}`),
                  },
                can('peers', 'delete') && {
                  label: tr('peer.delete_device'),
                  danger: true,
                  run: () => void deletePeer(p, '/peers'),
                },
              ]}
            />
          </>
        )
      }
    >
      <Tabs
        current={tab}
        items={[
          { id: 'links', label: tr('common.links'), href: base },
          { id: 'info', label: tr('peer.details'), href: `${base}/info` },
          { id: 'reach', label: tr('peer.reachable_devices'), href: `${base}/reach` },
          ...(can('remote_jobs') ? [{ id: 'jobs', label: tr('jobs.diagnostics'), href: `${base}/jobs` }] : []),
        ]}
      />
      <Load q={q}>
        {(peer) =>
          tab === 'info' ? (
            <Info peer={peer} />
          ) : tab === 'reach' ? (
            <Reach id={id} />
          ) : tab === 'jobs' ? (
            <Jobs peer={peer} />
          ) : (
            <Links peer={peer} />
          )
        }
      </Load>
    </Page>
  );
}

// ---- 线路 ----

const SPAN = 5 * 60_000;
const ROW_SPAN = 60_000;

interface Point {
  t: number;
  tx: number | null;
  rx: number | null;
  rtt: number | null;
  min: number | null;
  loss: number | null;
  left: number | null;
}

function Links({ peer }: { peer: Peer }) {
  const { can } = useSession();
  const peers = usePeers();
  const open = useLocation().query.get('link');
  const phone = usePhone();
  const [tick, setTick] = useState<PeerTick | null>(null);
  const hist = useRef(new Map<string, History<Point>>()).current;
  const url = `/api/wwg/live/peers/${peer.id}${open ? `?detail=${encodeURIComponent(open)}` : ''}`;
  const live = useLive(peer.approval_required ? null : url, {
    tick: (d: PeerTick) => {
      for (const l of d.links ?? []) {
        let h = hist.get(l.peer);
        if (!h) hist.set(l.peer, (h = new History(SPAN)));
        h.push({
          t: d.t,
          tx: l.tx_bps,
          rx: l.rx_bps,
          rtt: l.rtt_ms,
          min: l.min_rtt_ms,
          loss: worst(l.loss, l.tx_loss),
          left: worst(l.residual, l.tx_residual),
        });
      }
      setTick(d);
    },
  });

  if (peer.approval_required) {
    return (
      <Empty title={tr('peer.this_device_isnt_approved_yet_so_it')}>
        {rich('peer.check_that_its_id_matches_what_wwg', { id: peer.id }, { code: (x) => <code>{x}</code> })}
      </Empty>
    );
  }
  if (!tick) return <p class="loading">{tr('peer.waiting_for_to_report', { name: peer.name })}</p>;
  if (!tick.links) {
    return (
      <Empty title={tr('peer.is_offline_so_theres_no_live_data', { name: peer.name })}>
        {tr('peer.data_appears_here_once_it', { ago: ago(peer.last_seen) })}
      </Empty>
    );
  }
  const now = tick.t;
  let max = 0;
  for (const h of hist.values()) for (const x of h.points) if (x.t >= now - ROW_SPAN) max = Math.max(max, x.tx ?? 0, x.rx ?? 0);
  const name = (id: string) => peers.map.get(id)?.name ?? tr('common.unknown_device');
  // 没有流量就不连接，所以没有连着的也可能是好的，照样可以测速。
  const online = (id: string) => !!peers.map.get(id)?.connected;
  // 按最近 10 秒的平均排序，流量稍有起伏时各行不会来回跳。
  const steady = (l: Link) => {
    if (!l.up) return -1;
    const pts = (hist.get(l.peer)?.points ?? []).filter((x) => x.t > now - 10_000);
    return pts.reduce((sum, x) => sum + (x.tx ?? 0) + (x.rx ?? 0), 0) / Math.max(1, pts.length);
  };

  const detail = (l: Link) => (
    <LinkDetail
      link={l}
      points={hist.get(l.peer)?.points ?? []}
      now={now}
      self={peer.name}
      other={name(l.peer)}
      online={online(l.peer)}
    />
  );
  // 手机上展开在行里会把后面的行推得很远，改为单独打开。
  const opened = phone && tick.links.find((l) => l.peer === open);

  const columns: Column<Link>[] = [
    {
      id: 'name',
      title: tr('common.to'),
      sort: (l) => name(l.peer),
      cell: (l) => (
        <span class="link-name">
          <Glyph link={l} />
          <span class="two">
            <span class="strong">{name(l.peer)}</span>
            <small>
              {!l.up
                ? online(l.peer)
                  ? tr('common.not_connected')
                  : tr('common.offline')
                : !l.relayed
                  ? tr('common.direct')
                  : phone
                    ? tr('common.relayed')
                    : tr('peer.via', { relayHost: relayHost(l.relay) })}
            </small>
          </span>
        </span>
      ),
    },
    {
      id: 'flow',
      title: tr('peer.last_minute'),
      wide: true,
      class: 'flow',
      hint: tr('peer.sent_is_above_the_centre_line'),
      cell: (l) => l.up && <Ribbon points={hist.get(l.peer)?.points ?? []} now={now} span={ROW_SPAN} max={max} />,
    },
    {
      id: 'rate',
      title: tr('common.speed'),
      num: true,
      hint: tr('peer.sent_above_received_below'),
      sort: steady,
      cell: (l) => (l.up ? <TxRx tx={l.tx_bps} rx={l.rx_bps} /> : <span class="muted">—</span>),
    },
    { id: 'rtt', title: tr('peer.latency'), num: true, sort: (l) => l.rtt_ms ?? 1e9, cell: (l) => <Delay link={l} /> },
    {
      id: 'loss',
      title: tr('common.loss'),
      num: true,
      sort: (l) => worst(l.loss, l.tx_loss) ?? -1,
      cell: (l) => <Loss link={l} />,
    },
    {
      id: 'fec',
      title: tr('peer.fec_overhead'),
      num: true,
      wide: true,
      hint: tr('peer.fec_starts_when_raw_loss_passes_0_2'),
      sort: (l) => l.redundancy ?? -1,
      cell: (l) => (l.fec ? pct(l.redundancy) : <span class="muted">{l.up ? tr('peer.off') : '—'}</span>),
    },
    {
      id: 'carrier',
      title: tr('common.transport'),
      wide: true,
      sort: (l) => l.kind ?? '',
      cell: (l) => (
        <span class="two">
          <span>{carrierText(l)}</span>
          {l.mtu !== null && <small>MTU {l.mtu}</small>}
        </span>
      ),
    },
    {
      id: 'test',
      title: '',
      class: 'tight wide',
      cell: (l) =>
        online(l.peer) &&
        can('speedtests', 'create') && (
          <A class="btn quiet" href={`/speedtests?from=${peer.id}&to=${l.peer}`}>
            {tr('common.speed_test')}
          </A>
        ),
    },
  ];

  return (
    <>
      {live === 'lost' && <Notice kind="warn">{tr('peer.the_connection_to_the_controller')}</Notice>}
      <Table
        label={tr('peer.links_from_to_its_peers', { name: peer.name })}
        rows={tick.links}
        columns={columns}
        id={(l) => l.peer}
        initialSort={{ id: 'rate', desc: true }}
        search={tick.links.length > 8 ? (l) => name(l.peer) : undefined}
        searchLabel={tr('peer.search_peers')}
        onRow={(l) => setQuery({ link: open === l.peer ? null : l.peer })}
        dim={(l) => !l.up}
        detail={(l) => (l.peer === open && !phone ? detail(l) : null)}
        empty={
          <Empty title={tr('peer.it_has_no_peers_to_connect_to_yet')}>{tr('peer.no_access_policy_allows_any_device')}</Empty>
        }
      />
      {opened && (
        <Dialog
          side
          title={tr('peer.to', { name: name(opened.peer) })}
          onClose={() => setQuery({ link: null })}
          footer={
            can('speedtests', 'create') &&
            online(opened.peer) && (
              <LinkButton href={`/speedtests?from=${peer.id}&to=${opened.peer}`}>{tr('common.speed_test')}</LinkButton>
            )
          }
        >
          {detail(opened)}
        </Dialog>
      )}
      <p class="footnote wide">{tr('peer.devices_report_this_only_while_the')}</p>
    </>
  );
}

function LinkDetail({
  link,
  points,
  now,
  self,
  other,
  online,
}: {
  link: Link;
  points: Point[];
  now: number;
  self: string;
  other: string;
  online: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const phone = usePhone();
  const [pane, setPane] = useState<'curves' | 'numbers'>('curves');
  const times = points.map((p) => p.t);
  const shared = { times, span: growingSpan(times[0], now, SPAN), now, hover, onHover: setHover, height: 120 };
  if (!link.up) {
    return <p class="muted pad">{tr(online ? 'peer.connects_when_there_is_traffic' : 'peer.other_is_offline', { other })}</p>;
  }
  return (
    <div class="link-detail">
      {phone && (
        <PaneTabs
          label={tr('peer.link_content')}
          value={pane}
          onChange={setPane}
          items={[
            { id: 'curves', label: tr('common.charts') },
            { id: 'numbers', label: tr('peer.loss_and_transports') },
          ]}
        />
      )}
      <div class="charts" hidden={phone && pane !== 'curves'}>
        <TimeChart
          {...shared}
          title={tr('common.speed')}
          format={rate}
          floor={1e5}
          series={[
            { id: 'tx', label: tr('common.sent'), color: 'tx', values: points.map((p) => p.tx), area: true },
            { id: 'rx', label: tr('common.received'), color: 'rx', values: points.map((p) => p.rx), area: true, below: true },
          ]}
        />
        <TimeChart
          {...shared}
          title={tr('common.round_trip_time')}
          format={ms}
          floor={5}
          series={[
            { id: 'min', label: tr('peer.lowest'), color: 'ref', values: points.map((p) => p.min), dash: true },
            { id: 'rtt', label: tr('peer.current'), color: 'rtt', values: points.map((p) => p.rtt) },
          ]}
        />
        <TimeChart
          {...shared}
          title={tr('common.loss')}
          format={pct}
          floor={1}
          series={[
            { id: 'loss', label: tr('common.raw'), color: 'raw', values: points.map((p) => p.loss) },
            { id: 'left', label: tr('common.final'), color: 'fixed', values: points.map((p) => p.left) },
          ]}
        />
      </div>
      <div class="link-tables" hidden={phone && pane !== 'numbers'}>
        <div class="table-scroll">
          <table class="mini">
            <thead>
              <tr>
                <th scope="col">{tr('common.direction')}</th>
                <th scope="col">{tr('common.raw_loss')}</th>
                <th scope="col">{tr('common.after_fec')}</th>
                <th scope="col">{tr('common.after_resends')}</th>
                <th scope="col">{tr('peer.total')}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">
                  <i class="key c-tx" />
                  <span class="wide">{tr('peer.to_2', { self, other })}</span>
                  <span class="phone">{tr('common.sent')}</span>
                </th>
                <td>{pct(link.tx_loss)}</td>
                <td>{pct(link.tx_after_fec)}</td>
                <td>{pct(link.tx_residual)}</td>
                <td>{bytes(link.tx_total)}</td>
              </tr>
              <tr>
                <th scope="row">
                  <i class="key c-rx" />
                  <span class="wide">{tr('peer.to_3', { other, self })}</span>
                  <span class="phone">{tr('common.received')}</span>
                </th>
                <td>{pct(link.loss)}</td>
                <td>{pct(link.after_fec)}</td>
                <td>{pct(link.residual)}</td>
                <td>{bytes(link.rx_total)}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <Facts
          items={[
            [tr('peer.estimated_capacity'), mbps(link.capacity_mbps)],
            [tr('peer.sent_on_the_wire_headers_and_fec'), rate(link.wire_bps)],
            [tr('peer.encryption'), cipherText(link.cipher)],
          ]}
        />
      </div>
      {link.paths && link.paths.length > 0 && (
        <div class="table-scroll" hidden={phone && pane !== 'numbers'}>
          <table class="mini paths">
            <thead>
              <tr>
                <th scope="col">{tr('common.transport')}</th>
                <th scope="col">{tr('peer.path')}</th>
                <th scope="col">{tr('common.status')}</th>
                <th scope="col">{tr('peer.latency')}</th>
                <th scope="col" class="wide">
                  {tr('peer.lowest')}
                </th>
                <th scope="col" class="wide">
                  {tr('peer.estimate')}
                </th>
              </tr>
            </thead>
            <tbody>
              {link.paths.map((p, i) => (
                <tr key={i}>
                  <td>
                    <span class="two">
                      <span>{kindNames[p.kind] ?? p.kind}</span>
                      <small>MTU {p.mtu}</small>
                    </span>
                  </td>
                  <td>{p.relay ? tr('peer.via', { relayHost: relayHost(p.relay) }) : tr('common.direct')}</td>
                  <td>
                    {p.dead ? (
                      <Status tone="bad">{tr('peer.dead')}</Status>
                    ) : p.active ? (
                      <Status tone="good">{tr('peer.in_use')}</Status>
                    ) : (
                      <Status tone="off">{tr('peer.standby')}</Status>
                    )}
                  </td>
                  <td>{ms(p.rtt_ms)}</td>
                  <td class="wide">{ms(p.min_ms)}</td>
                  <td class="wide">{mbps(p.mbps)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ---- 概况 ----

function Info({ peer }: { peer: Peer }) {
  const { can } = useSession();
  const [editing, setEditing] = useState(false);
  const users = useQuery<User[]>(can('users') ? '/api/users' : null);
  const routes = useQuery<Route[]>(can('routes') ? '/api/routes' : null);
  const owner = users.data?.find((u) => u.id === peer.user_id);
  const mine = useMemo(() => {
    const groups = new Set(peer.groups.map((g) => g.id));
    return (routes.data ?? []).filter((r) => r.peer === peer.id || r.peer_groups?.some((g) => groups.has(g)));
  }, [routes.data, peer]);
  // 附加的名称不带域名后缀，接上设备自己那个域名的。
  const suffix = /\..*$/.exec(peer.dns_label)?.[0] ?? '';
  const f = peer.local_flags ?? {};
  const flags = [
    f.remote_jobs_allowed && tr('peer.remote_jobs_allowed'),
    f.disable_client_routes && tr('peer.doesnt_use_others_private_networks'),
    f.disable_server_routes && tr('peer.doesnt_forward_for_others'),
    f.disable_dns && tr('peer.dns_not_managed'),
    f.disable_firewall && tr('peer.firewall_not_managed'),
    f.block_lan_access && tr('peer.forwarded_traffic_cant_enter_its'),
    f.block_inbound && tr('peer.all_inbound_blocked'),
  ].filter((x): x is string => !!x);
  return (
    <Folds>
      <Section
        title={tr('peer.details')}
        actions={can('peers', 'update') && <Button onClick={() => setEditing(true)}>{tr('common.edit')}</Button>}
      >
        <Facts
          items={[
            [tr('peer.device_id'), <Mono copy>{peer.id}</Mono>],
            [
              tr('peer.tunnel_address'),
              <span class="stack">
                {[peer.ip, peer.ipv6].filter(Boolean).map((x) => (
                  <Mono copy>{x!}</Mono>
                ))}
              </span>,
            ],
            [
              tr('common.domain'),
              <span class="stack">
                {[peer.dns_label, ...peer.extra_dns_labels.map((x) => x + suffix)].filter(Boolean).map((x) => (
                  <Mono copy>{x}</Mono>
                ))}
              </span>,
            ],
            [tr('peer.public_address'), peer.connection_ip || '—'],
            [
              tr('peer.location'),
              listText([peer.country_code && countryName(peer.country_code), peer.city_name]) || tr('peer.unknown'),
            ],
            [
              tr('peer.owner'),
              owner ? <A href={`/users/${owner.id}`}>{owner.name || owner.email}</A> : tr('peer.joined_with_a_setup_key'),
            ],
            [tr('common.groups'), <Tags items={peer.groups.map((g) => g.name)} max={20} />],
          ]}
        />
        {peer.country_code && <GeoCredit />}
      </Section>
      <Section title={tr('peer.system_and_dates')}>
        <Facts
          items={[
            [
              tr('common.os'),
              peer.os ? tr('peer.kernel', { os: peer.os, kernel: peer.kernel_version || tr('peer.unknown') }) : '—',
            ],
            [tr('peer.hostname'), peer.hostname || '—'],
            [tr('peer.serial_number'), peer.serial_number || '—'],
            [tr('common.wwg_version'), peer.version || '—'],
            [tr('peer.joined'), dateTime(peer.created_at)],
            [tr('common.last_sign_in'), dateTime(peer.last_login)],
            [tr('common.last_seen'), peer.connected ? tr('common.now') : dateTime(peer.last_seen)],
          ]}
        />
      </Section>
      <Section title={tr('peer.sign_in_and_access')}>
        <Facts
          items={[
            [
              tr('peer.sign_in_expiry'),
              peer.login_expiration_enabled ? tr('peer.follows_account_settings') : tr('common.never_expires'),
            ],
            [
              tr('peer.inactivity'),
              peer.inactivity_expiration_enabled ? tr('peer.follows_account_settings') : tr('common.never_expires'),
            ],
            [tr('common.ephemeral'), peer.ephemeral ? tr('peer.yes_deleted_after_going_offline') : tr('common.no')],
            [tr('peer.set_on_the_device'), <Tags items={flags} max={8} none={tr('peer.none')} />],
          ]}
        />
      </Section>
      {can('routes') && (
        <Section title={tr('peer.network_routes_it_forwards')} lead={mine.length === 0 ? tr('peer.none_2') : undefined}>
          {mine.length > 0 && (
            <ul class="plain-list">
              {mine.map((r) => (
                <li key={r.id}>
                  <A href="/routes">{r.network_id}</A> <span class="muted">{r.network || listText(r.domains ?? [])}</span>
                </li>
              ))}
            </ul>
          )}
        </Section>
      )}
      {(peer.network_addresses?.length ?? 0) > 0 && (
        <Section title={tr('peer.local_interfaces')}>
          <table class="mini">
            <thead>
              <tr>
                <th scope="col">{tr('common.address')}</th>
                <th scope="col">MAC</th>
              </tr>
            </thead>
            <tbody>
              {peer.network_addresses!.map((n) => (
                <tr key={n.net_ip}>
                  <td>{n.net_ip}</td>
                  <td>{n.mac}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {editing && <EditPeer peer={peer} onClose={() => setEditing(false)} />}
    </Folds>
  );
}

function EditPeer({ peer, onClose }: { peer: Peer; onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [name, setName] = useState(peer.name);
  const [ip, setIp] = useState(peer.ip);
  const [login, setLogin] = useState(peer.login_expiration_enabled);
  const [idle, setIdle] = useState(peer.inactivity_expiration_enabled);
  const [picked, setPicked] = useState(peer.groups.map((g) => g.id));
  const allId = groups.data?.find((g) => g.name === 'All')?.id;
  // 只有用户登录加入的设备才有登录过期这回事。
  const byUser = !!peer.user_id;
  return (
    <FormDialog
      title={tr('peer.edit', { name: peer.name })}
      action={tr('common.save')}
      onClose={onClose}
      validate={() =>
        !name.trim() ? tr('common.enter_a_name') : !isIP(ip.trim()) ? tr('peer.the_tunnel_address_isnt_a_valid_ip') : null
      }
      submit={async () => {
        await peerUpdate(peer, {
          name: name.trim(),
          login_expiration_enabled: login,
          inactivity_expiration_enabled: idle,
          ...(ip.trim() !== peer.ip ? { ip: ip.trim() } : {}),
        });
        // 用户组的成员记在用户组上，逐个改动有变化的组。
        const before = new Set(peer.groups.map((g) => g.id));
        const after = new Set(picked);
        for (const id of new Set([...before, ...after])) {
          const g = groups.map.get(id);
          if (!g || before.has(id) === after.has(id)) continue;
          const members = (g.peers ?? []).map((x) => x.id).filter((x) => x !== peer.id);
          if (after.has(id)) members.push(peer.id);
          await api('PUT', `/api/groups/${id}`, { name: g.name, peers: members, resources: g.resources ?? [] });
        }
        toast(tr('common.saved'));
        await invalidate('/api/peers', '/api/groups');
      }}
    >
      <TextField label={tr('common.name')} hint={tr('peer.the_domain_changes_with_the_name')} value={name} onChange={setName} />
      <TextField label={tr('peer.tunnel_address')} value={ip} onChange={setIp} />
      {can('groups', 'update') && (
        <PickField
          label={tr('common.groups')}
          items={groups.items.filter((g) => g.id !== allId)}
          value={picked.filter((g) => g !== allId)}
          onChange={(v) => setPicked(allId && picked.includes(allId) ? [allId, ...v] : v)}
          onCreate={can('groups', 'create') ? createGroup : undefined}
          createLabel={tr('common.new_group')}
        />
      )}
      <SwitchField
        label={tr('peer.sign_in_expires')}
        hint={byUser ? tr('peer.its_user_has_to_sign_in_again') : tr('peer.devices_that_joined_with_a_setup')}
        disabled={!byUser}
        checked={login}
        onChange={setLogin}
      />
      <SwitchField
        label={tr('peer.expires_when_inactive')}
        hint={tr('peer.must_sign_in_again_after_being')}
        disabled={!byUser}
        checked={idle}
        onChange={setIdle}
      />
    </FormDialog>
  );
}

// ---- 能访问的设备 ----

function Reach({ id }: { id: string }) {
  const q = useQuery<AccessiblePeer[]>(`/api/peers/${id}/accessible-peers`);
  return (
    <Load q={q}>
      {(all) => (
        <Table
          label={tr('peer.reachable_devices')}
          rows={all}
          id={(p) => p.id}
          initialSort={{ id: 'name' }}
          search={(p) => `${p.name} ${p.ip} ${p.dns_label} ${p.os}`}
          onRow={(p) => navigate(`/peers/${p.id}`)}
          dim={(p) => !p.connected}
          empty={
            <Empty
              title={tr('peer.no_access_policy_allows_any_device_2')}
              action={<LinkButton href="/policies">{tr('peer.view_access_policies')}</LinkButton>}
            />
          }
          columns={[
            {
              id: 'name',
              title: tr('common.device'),
              sort: (p) => p.name,
              cell: (p) => (
                <span class="two">
                  <A class="strong" href={`/peers/${p.id}`}>
                    {p.name}
                  </A>
                  <small class="clip">{p.dns_label}</small>
                </span>
              ),
            },
            {
              id: 'status',
              title: tr('common.status'),
              sort: (p) => (p.connected ? 0 : 1),
              cell: (p) => (
                <Status tone={p.connected ? 'good' : 'off'}>{p.connected ? tr('common.online') : tr('common.offline')}</Status>
              ),
            },
            { id: 'ip', title: tr('common.address'), cell: (p) => <Mono copy>{p.ip}</Mono> },
            { id: 'os', title: tr('common.os'), wide: true, sort: (p) => p.os, cell: (p) => p.os || '—' },
            {
              id: 'seen',
              title: tr('common.last_seen'),
              wide: true,
              cell: (p) => (p.connected ? tr('common.now') : ago(p.last_seen)),
            },
          ]}
        />
      )}
    </Load>
  );
}
