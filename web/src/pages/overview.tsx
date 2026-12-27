import { useMemo, useRef, useState } from 'preact/hooks';
import { useQuery } from '../api/query.ts';
import { History, useLive } from '../api/live.ts';
import type { AuditEvent, NetTick, Pair } from '../api/types.ts';
import { ago, count, pct, rate, rateParts } from '../lib/format.ts';
import { navigate } from '../lib/router.ts';
import { usePeers, useSession } from '../session.tsx';
import { growingSpan, Ribbon, TimeChart } from '../ui/chart.tsx';
import { A, Button, Empty, Load, Notice, Page, Section } from '../ui/core.tsx';
import { PaneTabs, usePhone } from '../ui/fold.tsx';
import { carrierText, Glyph, Loss, TxRx } from '../ui/link.tsx';
import { AddPeer } from './add-peer.tsx';
import { listText, rich, say, tr } from '../lib/i18n.ts';

const SPAN = 5 * 60_000;
const ROW_SPAN = 60_000;

interface Point {
  t: number;
  bps: number | null;
  loss: number | null;
  residual: number | null;
}
interface PairPoint {
  t: number;
  tx: number | null;
  rx: number | null;
}

export function Overview() {
  const { can } = useSession();
  const peers = usePeers(30_000);
  const [tick, setTick] = useState<NetTick | null>(null);
  const net = useRef(new History<Point>(SPAN)).current;
  const pairs = useRef(new Map<string, History<PairPoint>>()).current;
  const [hover, setHover] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const phone = usePhone();
  const [pane, setPane] = useState<'flow' | 'loss' | 'recent'>('flow');

  const live = useLive('/api/wwg/live', {
    tick: (d: NetTick) => {
      net.push({ t: d.t, bps: d.bps, loss: d.loss, residual: d.residual });
      const seen = new Set<string>();
      for (const p of [...d.busiest, ...d.lossy]) {
        const k = pairKey(p);
        if (seen.has(k)) continue;
        seen.add(k);
        let h = pairs.get(k);
        if (!h) pairs.set(k, (h = new History(ROW_SPAN)));
        h.push({ t: d.t, tx: p.tx_bps, rx: p.rx_bps });
      }
      for (const [k, h] of pairs) if ((h.points.at(-1)?.t ?? 0) < d.t - ROW_SPAN) pairs.delete(k);
      setTick(d);
    },
  });

  const list = peers.data ?? [];
  const online = list.filter((p) => p.connected).length;
  const waiting = list.filter((p) => p.approval_required);
  const expired = list.filter((p) => p.login_expired);
  const now = tick?.t ?? Date.now();
  const [n, unit] = rateParts(tick?.bps);
  const pts = net.points;
  const span = growingSpan(pts[0]?.t, now, SPAN);
  const name = (id: string) => peers.map.get(id)?.name ?? tr('common.unknown_device');

  if (peers.data && peers.data.length === 0) {
    return (
      <Page title={tr('common.overview')}>
        <Empty
          title={tr('common.no_devices_in_the_network_yet')}
          action={
            <Button kind="primary" onClick={() => setAdding(true)}>
              {tr('overview.add_the_first_device')}
            </Button>
          }
        >
          {tr('overview.install_wwg_on_each_device_with_the')}
        </Empty>
        {adding && <AddPeer onClose={() => setAdding(false)} />}
      </Page>
    );
  }

  const chart = { times: pts.map((p) => p.t), span, now, hover, onHover: setHover };
  const speed = (
    <TimeChart
      {...chart}
      title={tr('common.speed')}
      series={[{ id: 'bps', label: tr('overview.delivered'), color: 'rx', values: pts.map((p) => p.bps), area: true }]}
      height={phone ? 110 : 150}
      floor={1e6}
      format={rate}
    />
  );
  const loss = (
    <TimeChart
      {...chart}
      title={tr('common.loss')}
      series={[
        { id: 'loss', label: tr('common.raw'), color: 'raw', values: pts.map((p) => p.loss) },
        { id: 'left', label: tr('overview.after_fec_and_resends'), color: 'fixed', values: pts.map((p) => p.residual) },
      ]}
      height={phone ? 110 : 72}
      floor={1}
      format={pct}
    />
  );
  const table = { histories: pairs, now, name };
  // 刚打开时设备还没有报上来，这时说“没有流量”是错的。
  const heard = tick && tick.bps !== null ? tick : null;
  const busiest = (
    <PairTable {...table} rows={phone ? heard?.busiest.slice(0, 4) : heard?.busiest} none={tr('overview.no_traffic_right_now')} />
  );
  const lossy = (
    <PairTable
      {...table}
      rows={phone ? heard?.lossy.slice(0, 4) : heard?.lossy}
      none={tr('overview.no_link_is_losing_more_than_0_2')}
      loss
    />
  );

  return (
    <Page title={tr('common.overview')}>
      <section class="net" aria-label={tr('overview.network_traffic')}>
        <div class="net-now">
          <p class="hero">
            <b>{n}</b>
            <span>{unit}</span>
          </p>
          <p class="hero-label">
            {live === 'lost' ? tr('overview.connection_lost_reconnecting') : tr('overview.moving_across_the_network')}
          </p>
          <dl class="net-facts">
            <div>
              <dt>{tr('overview.devices_online')}</dt>
              <dd>
                {peers.data ? online : '—'}
                <small> / {peers.data ? list.length : '—'}</small>
              </dd>
            </div>
            <div>
              <dt>{tr('overview.links_up')}</dt>
              <dd>{count(tick?.links_up)}</dd>
            </div>
            <div>
              <dt>{tr('overview.relayed')}</dt>
              <dd>{count(tick?.links_relayed)}</dd>
            </div>
            <div>
              <dt>{tr('overview.used_on_the_wire')}</dt>
              <dd>{rate(tick?.wire_bps)}</dd>
            </div>
          </dl>
        </div>
        {!phone && (
          <div class="net-charts">
            {speed}
            {loss}
          </div>
        )}
      </section>

      {(waiting.length > 0 || expired.length > 0) && can('peers', 'update') && (
        <Notice kind="warn">
          {waiting.length > 0 && (
            <p>
              {rich(
                'overview.devices_are_waiting_for_approval',
                {
                  n: waiting.length,
                  list: listText(waiting.slice(0, 3).map((p) => p.name)),
                  more: waiting.length > 3 ? '…' : '',
                },
                { a: (x) => <A href="/peers?show=waiting">{x}</A> },
              )}
            </p>
          )}
          {expired.length > 0 && (
            <p>
              {rich(
                'overview.devices_sign_ins_have_expired_renew',
                { n: expired.length },
                { a: (x) => <A href="/peers?show=expired">{x}</A> },
              )}
            </p>
          )}
        </Notice>
      )}

      {phone ? (
        <>
          <PaneTabs
            label={tr('overview.overview_content')}
            value={pane}
            onChange={setPane}
            items={[
              { id: 'flow', label: tr('overview.traffic') },
              { id: 'loss', label: tr('common.loss') },
              ...(can('events') ? [{ id: 'recent' as const, label: tr('overview.recent_activity') }] : []),
            ]}
          />
          {pane === 'flow' && (
            <>
              {speed}
              <Section title={tr('overview.busiest_links')}>{busiest}</Section>
            </>
          )}
          {pane === 'loss' && (
            <>
              {loss}
              <Section title={tr('overview.links_with_high_loss')}>{lossy}</Section>
            </>
          )}
          {pane === 'recent' && <Recent />}
        </>
      ) : (
        <>
          <div class="halves">
            <Section title={tr('overview.busiest_links')}>{busiest}</Section>
            <Section title={tr('overview.links_with_high_loss')}>{lossy}</Section>
          </div>
          {can('events') && <Recent />}
        </>
      )}
    </Page>
  );
}

const pairKey = (p: Pair) => `${p.from}/${p.peer}`;

function PairTable({
  rows,
  histories,
  now,
  name,
  none,
  loss,
}: {
  rows: Pair[] | undefined;
  histories: Map<string, History<PairPoint>>;
  now: number;
  name: (id: string) => string;
  none: string;
  loss?: boolean;
}) {
  const max = useMemo(() => {
    let m = 0;
    for (const p of rows ?? []) for (const h of histories.get(pairKey(p))?.points ?? []) m = Math.max(m, h.tx ?? 0, h.rx ?? 0);
    return m;
  }, [rows, histories]);
  if (!rows) return <p class="loading">{tr('overview.waiting_for_devices_to_report')}</p>;
  if (rows.length === 0) return <p class="muted pad">{none}</p>;
  return (
    <table class="table pairs">
      <tbody>
        {rows.map((p) => (
          <tr key={pairKey(p)} class="click" onClick={() => navigate(`/peers/${p.from}?link=${p.peer}`)}>
            <td>
              <A class="pair" href={`/peers/${p.from}?link=${p.peer}`}>
                <span>{name(p.from)}</span>
                <Glyph link={p} />
                <span>{name(p.peer)}</span>
              </A>
            </td>
            <td class="wide flow">
              {loss ? (
                <span class="two">
                  <span>{carrierText(p)}</span>
                  <small>{p.fec ? tr('overview.fec_overhead', { pct: pct(p.redundancy) }) : tr('overview.fec_off')}</small>
                </span>
              ) : (
                <Ribbon points={histories.get(pairKey(p))?.points ?? []} now={now} span={ROW_SPAN} max={max} width={96} />
              )}
            </td>
            <td class="num">{loss ? <Loss link={p} /> : <TxRx tx={p.tx_bps} rx={p.rx_bps} />}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Recent() {
  const q = useQuery<AuditEvent[]>('/api/events/audit', 60_000);
  return (
    <Section title={tr('overview.recent_activity')} actions={<A href="/events">{tr('overview.view_all')}</A>}>
      <Load q={q}>
        {(all) =>
          all.length === 0 ? (
            <p class="muted pad">{tr('overview.no_activity_yet')}</p>
          ) : (
            <ul class="log">
              {all.slice(0, 6).map((e) => (
                <li key={e.id}>
                  <time title={e.timestamp}>{ago(e.timestamp)}</time>
                  <span>
                    {tr(e.meta.name ? 'overview.who_did_what_to' : 'overview.who_did_what', {
                      who: e.initiator_name || e.initiator_email || tr('common.system'),
                      what: say(e.activity),
                      target: e.meta.name,
                    })}
                  </span>
                </li>
              ))}
            </ul>
          )
        }
      </Load>
    </Section>
  );
}
