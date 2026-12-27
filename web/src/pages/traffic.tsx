import { useState } from 'preact/hooks';
import { invalidate, useQuery } from '../api/query.ts';
import type { Account, TrafficEndpoint, TrafficFlow } from '../api/types.ts';
import { ACCOUNTS, saveAccount } from '../lib/account.ts';
import { bytes, count, dateTime } from '../lib/format.ts';
import { setQuery, useLocation } from '../lib/router.ts';
import { useGroups, usePeers, useSession } from '../session.tsx';
import { A, Button, type Children, Dialog, Empty, Facts, Status, toast, When } from '../ui/core.tsx';
import { countryName } from '../ui/countries.tsx';
import { FormDialog, PickField, Select, SwitchField } from '../ui/form.tsx';
import { GeoCredit } from '../ui/geo.tsx';
import { PagedTable, SearchBox, useSettled } from '../ui/paged.tsx';
import { EventPage } from './events.tsx';
import { listText, rich, tr } from '../lib/i18n.ts';

const FLOWS = '/api/events/network-traffic';

const protocols: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6', 132: 'SCTP' };
const protocolName = (n: number) => protocols[n] ?? tr('traffic.protocol_n', { n });
const isIcmp = (e: TrafficFlow) => e.protocol === 1 || e.protocol === 58;

/** 发起的一端不知道对方有没有拦下，收到回应才算放行。 */
const outcome = (e: TrafficFlow) =>
  e.num_of_drops === 0 ? (
    e.direction === 'EGRESS' && e.rx_packets === 0 ? (
      <Status tone="off">{tr('traffic.tried')}</Status>
    ) : (
      <Status tone="good">{tr('common.allow')}</Status>
    )
  ) : (
    <Status tone={e.num_of_starts > e.num_of_drops ? 'warn' : 'bad'}>
      <span class="nowrap">{tr('traffic.blocked_n', { n: e.num_of_drops })}</span>
    </Status>
  );

/** “TCP 443”。 */
const service = (e: TrafficFlow) => {
  const port = e.protocol === 6 || e.protocol === 17 ? /:(\d+)$/.exec(e.destination.address)?.[1] : undefined;
  return port ? `${protocolName(e.protocol)} ${port}` : protocolName(e.protocol);
};

const nameOf = (x: TrafficEndpoint) => x.name || x.dns_label || x.address;

/** 名称在上，地址在下；没有名称的只写地址。 */
const endpoint = (x: TrafficEndpoint, note?: Children) => (
  <span class="two">
    <span class="strong">{nameOf(x)}</span>
    {nameOf(x) !== x.address && <small class={note ? 'wide' : undefined}>{x.address}</small>}
    {note}
  </span>
);

export function Traffic() {
  const { can } = useSession();
  const accounts = useQuery<Account[]>(can('accounts') ? ACCOUNTS : null);
  const account = accounts.data?.[0];
  const on = account?.settings.extra?.network_traffic_logs_enabled;
  const edit = !!account && can('accounts', 'update');
  const [setting, setSetting] = useState(false);
  return (
    <EventPage
      tab="traffic"
      lead={tr('traffic.which_device_reached_what')}
      actions={
        edit &&
        (on ? (
          <Button onClick={() => setSetting(true)}>{tr('traffic.recording_settings')}</Button>
        ) : (
          <Button kind="primary" onClick={() => setSetting(true)}>
            {tr('traffic.start_recording')}
          </Button>
        ))
      }
    >
      <Flows
        off={on === false}
        empty={
          on === false ? (
            <Empty title={tr('traffic.recording_is_off')}>{tr('traffic.what_is_recorded')}</Empty>
          ) : (
            <Empty title={tr('traffic.nothing_recorded_yet')}>{tr('traffic.connections_show_up_shortly')}</Empty>
          )
        }
      />
      {setting && account && <RecordingSettings a={account} onClose={() => setSetting(false)} />}
    </EventPage>
  );
}

const spans: Record<string, number> = { hour: 3600_000, day: 86400_000, week: 7 * 86400_000 };

function Flows({ off, empty }: { off: boolean; empty: Children }) {
  const loc = useLocation();
  const [text, setText] = useState('');
  const search = useSettled(text.trim());
  const [open, setOpen] = useState<TrafficFlow | null>(null);
  const peers = usePeers();
  const pick = (k: string) => loc.query.get(k) ?? 'all';
  const only = (k: string) => (pick(k) === 'all' ? '' : pick(k));
  const set = (k: string) => (v: string) => setQuery({ [k]: v === 'all' ? null : v });
  // 起点取整到分钟，免得每画一次就算作换了条件。
  const span = spans[pick('time')];
  const start = span ? new Date(Math.floor((Date.now() - span) / 60_000) * 60_000).toISOString() : '';
  const params = {
    search,
    reporter_id: only('device'),
    protocol: only('protocol'),
    type: only('result') === 'blocked' ? 'TYPE_DROP' : '',
    connection_type: only('route'),
    start_date: start,
  };
  const filtered = Object.values(params).some((v) => v);
  const reporter = (id: string) => peers.map.get(id)?.name ?? (peers.data ? tr('common.deleted_device') : '…');
  // 没有开始记录，以前也没有留下的，就不用摆出筛选。
  const bare = off && !filtered;
  return (
    <>
      {!bare && (
        <div class="toolbar two-up">
          <SearchBox label={tr('traffic.search_name_address_or_user')} value={text} onChange={setText} />
          <Select
            label={tr('traffic.reported_by')}
            value={pick('device')}
            onChange={set('device')}
            options={[
              { value: 'all', label: tr('traffic.all_devices') },
              ...(peers.data ?? []).map((p) => ({ value: p.id, label: p.name })),
            ]}
          />
          <Select
            label={tr('traffic.protocol')}
            value={pick('protocol')}
            onChange={set('protocol')}
            options={[
              { value: 'all', label: tr('traffic.all_protocols') },
              ...['6', '17', '1'].map((n) => ({ value: n, label: protocolName(Number(n)) })),
            ]}
          />
          <Select
            label={tr('services.result')}
            value={pick('result')}
            onChange={set('result')}
            options={[
              { value: 'all', label: tr('services.all_results') },
              { value: 'blocked', label: tr('traffic.blocked') },
            ]}
          />
          <Select
            label={tr('traffic.route')}
            value={pick('route')}
            onChange={set('route')}
            options={[
              { value: 'all', label: tr('traffic.any_route') },
              { value: 'P2P', label: tr('traffic.between_devices') },
              { value: 'ROUTED', label: tr('traffic.through_a_routing_device') },
            ]}
          />
          <Select
            label={tr('common.time')}
            value={pick('time')}
            onChange={set('time')}
            options={[
              { value: 'all', label: tr('events.all_time') },
              { value: 'hour', label: tr('traffic.last_hour') },
              { value: 'day', label: tr('events.last_day') },
              { value: 'week', label: tr('events.last_week') },
            ]}
          />
        </div>
      )}
      <PagedTable<TrafficFlow>
        label={tr('traffic.traffic_log')}
        path={FLOWS}
        params={params}
        filtered={filtered}
        id={(e) => `${e.reporter_id}/${e.flow_id}`}
        onRow={setOpen}
        empty={empty}
        columns={[
          {
            id: 'time',
            title: tr('common.time'),
            cell: (e) => (
              <span class="two">
                <When t={e.window_start} />
                <small>{service(e)}</small>
              </span>
            ),
          },
          { id: 'from', title: tr('traffic.from'), wide: true, cell: (e) => endpoint(e.source) },
          {
            id: 'to',
            title: tr('traffic.to'),
            cell: (e) =>
              endpoint(e.destination, <small class="phone">{tr('traffic.from_name', { name: nameOf(e.source) })}</small>),
          },
          { id: 'result', title: tr('services.result'), cell: outcome },
          {
            id: 'bytes',
            title: tr('traffic.sent_received'),
            num: true,
            wide: true,
            cell: (e) => (
              <span class="two">
                <span>{bytes(e.tx_bytes)}</span>
                <small>{bytes(e.rx_bytes)}</small>
              </span>
            ),
          },
          { id: 'by', title: tr('traffic.reported_by'), wide: true, cell: (e) => reporter(e.reporter_id) },
        ]}
      />
      {open && <FlowDetail e={open} reporter={reporter(open.reporter_id)} onClose={() => setOpen(null)} />}
    </>
  );
}

const directions: Record<string, string> = { INGRESS: tr('traffic.incoming'), EGRESS: tr('traffic.outgoing') };
const moments: Record<string, string> = {
  TYPE_START: tr('traffic.started'),
  TYPE_END: tr('traffic.ended'),
  TYPE_DROP: tr('traffic.blocked'),
};

function FlowDetail({ e, reporter, onClose }: { e: TrafficFlow; reporter: string; onClose: () => void }) {
  const { can } = useSession();
  const side = (x: TrafficEndpoint) => (
    <span class="two">
      <span>{x.type === 'PEER' && x.id ? <A href={`/peers/${x.id}`}>{nameOf(x)}</A> : nameOf(x)}</span>
      {[
        nameOf(x) !== x.address && x.address,
        x.dns_label !== nameOf(x) && x.dns_label,
        listText([x.os, x.geo_location.country_code && countryName(x.geo_location.country_code), x.geo_location.city_name]),
      ].map((line) => line && <small key={line}>{line}</small>)}
    </span>
  );
  const moved = (b: number, n: number) => tr('traffic.bytes_in_packets', { bytes: bytes(b), n: count(n) });
  return (
    <Dialog title={tr('traffic.from_to', { from: nameOf(e.source), to: nameOf(e.destination) })} side onClose={onClose}>
      <Facts
        items={[
          [tr('common.time'), tr('traffic.start_to_end', { start: dateTime(e.window_start), end: dateTime(e.window_end) })],
          [tr('traffic.from'), side(e.source)],
          [tr('traffic.to'), side(e.destination)],
          ...((e.user.id ? [[tr('traffic.user'), e.user.name || e.user.email]] : []) as [string, string][]),
          [
            tr('traffic.protocol'),
            isIcmp(e)
              ? tr('traffic.icmp_type_code', { name: protocolName(e.protocol), type: e.icmp.type, code: e.icmp.code })
              : protocolName(e.protocol),
          ],
          [
            tr('traffic.reported_by'),
            <>
              {reporter}
              {directions[e.direction] && <span class="muted"> {directions[e.direction]}</span>}
            </>,
          ],
          ...((e.policy.id
            ? [[tr('traffic.policy'), can('policies') ? <A href="/policies">{e.policy.name}</A> : e.policy.name]]
            : []) as [string, Children][]),
          [tr('common.sent'), moved(e.tx_bytes, e.tx_packets)],
          [tr('common.received'), moved(e.rx_bytes, e.rx_packets)],
          [
            tr('traffic.connections'),
            listText([
              tr('traffic.started_n', { n: e.num_of_starts }),
              tr('traffic.ended_n', { n: e.num_of_ends }),
              e.num_of_drops > 0 && tr('traffic.blocked_n', { n: e.num_of_drops }),
            ]),
          ],
        ]}
      />
      {e.events.length > 0 && (
        <table class="mini uses">
          <thead>
            <tr>
              <th>{tr('common.time')}</th>
              <th>{tr('traffic.what_happened')}</th>
            </tr>
          </thead>
          <tbody>
            {e.events.map((x, i) => (
              <tr key={i}>
                <th scope="row">{dateTime(x.timestamp)}</th>
                <td>{moments[x.type] ?? tr('events.other')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {(e.source.geo_location.country_code || e.destination.geo_location.country_code) && <GeoCredit />}
    </Dialog>
  );
}

function RecordingSettings({ a, onClose }: { a: Account; onClose: () => void }) {
  const extra = a.settings.extra!;
  const groups = useGroups();
  const [on, setOn] = useState(true);
  const [which, setWhich] = useState(extra.network_traffic_logs_groups);
  const [counter, setCounter] = useState(
    // 第一次打开时默认统计流量，不然记录里没有用量。
    extra.network_traffic_logs_enabled ? extra.network_traffic_packet_counter_enabled : true,
  );
  return (
    <FormDialog
      title={tr('traffic.recording_settings')}
      action={extra.network_traffic_logs_enabled ? tr('common.save') : tr('traffic.start_recording')}
      center
      onClose={onClose}
      submit={async () => {
        await saveAccount(a.id, {
          ...a.settings,
          extra: {
            ...extra,
            network_traffic_logs_enabled: on,
            network_traffic_logs_groups: which,
            network_traffic_packet_counter_enabled: counter,
          },
        });
        toast(tr('common.saved'));
        await invalidate(FLOWS);
      }}
    >
      {extra.network_traffic_logs_enabled ? (
        <SwitchField label={tr('traffic.record_traffic')} hint={tr('traffic.what_is_recorded')} checked={on} onChange={setOn} />
      ) : (
        <p class="hint">{tr('traffic.what_is_recorded')}</p>
      )}
      <p class="hint">{rich('traffic.what_isnt_recorded_and_for_how', {}, { code: (x) => <code>{x}</code> })}</p>
      {on && (
        <>
          <PickField
            label={tr('traffic.only_devices_in')}
            items={groups.items}
            value={which}
            onChange={setWhich}
            placeholder={tr('traffic.all_devices')}
          />
          <SwitchField
            label={tr('traffic.count_bytes_and_packets')}
            hint={tr('traffic.uses_a_little_more_cpu')}
            checked={counter}
            onChange={setCounter}
          />
        </>
      )}
    </FormDialog>
  );
}
