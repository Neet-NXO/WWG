import { useEffect, useMemo, useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { useLive } from '../api/live.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { DelayStats, SpeedDirection, SpeedResult, SpeedSample, SpeedTest } from '../api/types.ts';
import { ago, dateTime, mbps, ms, pct } from '../lib/format.ts';
import { navigate, useLocation } from '../lib/router.ts';
import { usePeers, useSession } from '../session.tsx';
import { type Num, TimeChart } from '../ui/chart.tsx';
import {
  A,
  Button,
  confirm,
  cx,
  Empty,
  IconButton,
  LinkButton,
  Load,
  MenuButton,
  Notice,
  Page,
  Section,
  Status,
  toast,
} from '../ui/core.tsx';
import { PaneTabs, usePhone } from '../ui/fold.tsx';
import { PickField, Segmented, Select } from '../ui/form.tsx';
import { PathGlyph, Swap } from '../ui/icons.tsx';
import { carrierText, Rate } from '../ui/link.tsx';
import { Table } from '../ui/table.tsx';
import { lang, listText, rich, say, tr } from '../lib/i18n.ts';

const LIST = '/api/wwg/speedtests';

type Name = (id: string) => string;

export function SpeedTests({ id }: { id?: string }) {
  const { can } = useSession();
  const peers = usePeers(30_000);
  const list = useQuery<SpeedTest[]>(LIST);
  const name: Name = (x) => peers.map.get(x)?.name ?? tr('speedtests.deleted_device');

  const phone = usePhone();
  const shown = list.data?.find((t) => t.id === id);

  // 手机上结果单独一页，不和表单、以前的结果排在一起。
  if (phone && id) {
    return (
      <Page
        title={tr('speedtests.speed_test_result')}
        back={{ href: '/speedtests', label: tr('common.speed_test') }}
        actions={
          can('speedtests', 'create') &&
          shown &&
          shown.status !== 'running' && (
            <LinkButton href={`/speedtests?from=${shown.from}&to=${shown.to}`}>{tr('speedtests.test_again')}</LinkButton>
          )
        }
      >
        <Result key={id} id={id} name={name} all={list.data ?? []} />
      </Page>
    );
  }
  return (
    <Page title={tr('common.speed_test')} lead={tr('speedtests.two_devices_send_data_straight_to')}>
      {can('speedtests', 'create') && <Start selected={shown} />}
      {id && <Result key={id} id={id} name={name} all={list.data ?? []} />}
      <Section title={tr('speedtests.earlier_results')}>
        <Load q={list}>
          {(all) => (
            <Table
              label={tr('speedtests.speed_test_result')}
              rows={all}
              id={(t) => t.id}
              initialSort={{ id: 'at', desc: true }}
              search={(t) => `${name(t.from)} ${name(t.to)}`}
              searchLabel={tr('speedtests.search_devices')}
              onRow={(t) => navigate(`/speedtests/${t.id}`)}
              empty={<Empty title={tr('speedtests.no_tests_yet')}>{tr('speedtests.pick_two_online_devices_above_and')}</Empty>}
              columns={[
                {
                  id: 'pair',
                  title: tr('common.devices'),
                  cell: (t) => (
                    <A class={cx('pair', t.id === id && 'strong')} href={`/speedtests/${t.id}`}>
                      <span>{name(t.from)}</span>
                      <PathGlyph kind={t.status === 'failed' ? 'down' : t.relayed ? 'relay' : 'direct'} />
                      <span>{name(t.to)}</span>
                    </A>
                  ),
                },
                {
                  id: 'up',
                  title: tr('speedtests.forward'),
                  num: true,
                  sort: (t) => t.up?.rate ?? -1,
                  cell: (t) => <RateCell t={t} r={t.up} />,
                },
                {
                  id: 'down',
                  title: tr('speedtests.return'),
                  num: true,
                  sort: (t) => t.down?.rate ?? -1,
                  cell: (t) => <RateCell t={t} r={t.down} />,
                },
                {
                  id: 'idle',
                  title: tr('speedtests.idle_latency'),
                  num: true,
                  wide: true,
                  sort: (t) => t.idle?.mean ?? 1e9,
                  cell: (t) => ms(t.idle?.mean),
                },
                {
                  id: 'loss',
                  title: tr('common.raw_loss'),
                  num: true,
                  wide: true,
                  sort: (t) => Math.max(t.up?.loss ?? 0, t.down?.loss ?? 0),
                  cell: (t) => (t.up || t.down ? pct(Math.max(t.up?.loss ?? 0, t.down?.loss ?? 0)) : '—'),
                },
                { id: 'carrier', title: tr('common.transport'), wide: true, cell: carrierText },
                {
                  id: 'at',
                  title: tr('common.time'),
                  wide: true,
                  sort: (t) => new Date(t.started_at).getTime(),
                  cell: (t) => <span title={dateTime(t.started_at)}>{ago(t.started_at)}</span>,
                },
                {
                  id: 'menu',
                  title: '',
                  class: 'tight',
                  cell: (t) => (
                    <MenuButton
                      items={[
                        { label: tr('speedtests.view'), run: () => navigate(`/speedtests/${t.id}`) },
                        can('speedtests', 'delete') &&
                          t.status !== 'running' && {
                            label: tr('speedtests.delete_result'),
                            danger: true,
                            run: () =>
                              void confirm({
                                title: tr('speedtests.delete_this_result'),
                                body: (
                                  <p>
                                    {tr('speedtests.and', {
                                      name: name(t.from),
                                      name2: name(t.to),
                                      dateTime: dateTime(t.started_at),
                                    })}
                                  </p>
                                ),
                                action: tr('common.delete'),
                                run: () => api('DELETE', `${LIST}/${t.id}`),
                              }).then((ok) => {
                                if (!ok) return;
                                toast(tr('common.deleted'));
                                if (t.id === id) navigate('/speedtests');
                                void invalidate(LIST);
                              }),
                          },
                      ]}
                    />
                  ),
                },
              ]}
            />
          )}
        </Load>
      </Section>
    </Page>
  );
}

function RateCell({ t, r }: { t: SpeedTest; r: SpeedResult | null }) {
  if (r) return <Rate bps={r.rate * 1e6} />;
  if (t.status === 'running') return <span class="muted">{tr('common.in_progress')}</span>;
  if (t.status === 'failed') return <span class="tone bad">{tr('speedtests.failed')}</span>;
  return <span class="muted">{t.status === 'canceled' ? tr('speedtests.stopped') : tr('speedtests.not_tested')}</span>;
}

function Start({ selected }: { selected?: SpeedTest }) {
  const peers = usePeers();
  const q = useLocation().query;
  const [from, setFrom] = useState(q.get('from') ?? '');
  const [to, setTo] = useState(q.get('to') ?? '');
  const [direction, setDirection] = useState<SpeedDirection>('both');
  const [seconds, setSeconds] = useState('10');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    // 打开以前的结果时，把那两台设备填好，方便再测一次。
    if (!selected) return;
    setFrom(selected.from);
    setTo(selected.to);
  }, [selected?.id]);

  const items = (peers.data ?? [])
    .filter((p) => p.connected && !p.approval_required)
    .sort((a, b) => a.name.localeCompare(b.name, lang))
    .map((p) => ({ id: p.id, label: p.name, note: p.ip }));
  const running = selected?.status === 'running';

  const start = async () => {
    setError('');
    if (!from || !to) return setError(tr('speedtests.choose_two_devices'));
    if (from === to) return setError(tr('speedtests.choose_two_different_devices'));
    setBusy(true);
    try {
      const t = await api<SpeedTest>('POST', LIST, { from, to, direction, seconds: Number(seconds) });
      await invalidate(LIST);
      navigate(`/speedtests/${t.id}`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      class="start"
      onSubmit={(e) => {
        e.preventDefault();
        void start();
      }}
    >
      <PickField
        label={tr('speedtests.from')}
        multiple={false}
        placeholder={tr('common.select_a_device')}
        items={items.filter((i) => i.id !== to)}
        value={from ? [from] : []}
        onChange={(v) => setFrom(v[0] ?? '')}
      />
      <IconButton
        label={tr('speedtests.swap_devices')}
        onClick={() => {
          setFrom(to);
          setTo(from);
        }}
      >
        <Swap />
      </IconButton>
      <PickField
        label={tr('common.to')}
        multiple={false}
        placeholder={tr('common.select_a_device')}
        items={items.filter((i) => i.id !== from)}
        value={to ? [to] : []}
        onChange={(v) => setTo(v[0] ?? '')}
      />
      <div class="field">
        <span class="label">{tr('common.direction')}</span>
        <Segmented
          label={tr('common.direction')}
          value={direction}
          onChange={setDirection}
          options={[
            { value: 'both', label: tr('speedtests.both') },
            { value: 'up', label: tr('speedtests.forward_only') },
            { value: 'down', label: tr('speedtests.return_only') },
          ]}
        />
      </div>
      <div class="field">
        <span class="label">{tr('speedtests.each_direction')}</span>
        <Select
          label={tr('speedtests.time_for_each_direction')}
          value={seconds}
          onChange={setSeconds}
          options={['3', '5', '10', '20', '30'].map((s) => ({ value: s, label: tr('common.s', { s }) }))}
        />
      </div>
      <Button kind="primary" type="submit" busy={busy} disabled={running}>
        {running ? tr('speedtests.test_in_progress') : tr('speedtests.start_test')}
      </Button>
      <p class="hint">{rich('speedtests.a_device_can_refuse', {}, { code: (x) => <code>{x}</code> })}</p>
      {error && <Notice kind="bad">{error}</Notice>}
    </form>
  );
}

// ---- 一次测速 ----

function Result({ id, name, all }: { id: string; name: Name; all: SpeedTest[] }) {
  const { can } = useSession();
  const q = useQuery<SpeedTest>(`${LIST}/${id}`);
  const [samples, setSamples] = useState<SpeedSample[]>([]);
  const running = q.data?.status === 'running';
  useLive(running ? `${LIST}/${id}/live` : null, {
    sample: (s: SpeedSample) => setSamples((old) => (old.some((o) => o.phase === s.phase && o.t === s.t) ? old : [...old, s])),
    end: () => {
      void invalidate(LIST);
      return false;
    },
  });
  return (
    <Load q={q}>
      {(t) => (
        <ResultView
          t={t}
          name={name}
          samples={running ? samples : (t.samples ?? samples)}
          before={all.filter((o) => o.id !== t.id && o.status === 'done' && o.started_at < t.started_at && samePair(o, t))}
          onCancel={
            running && can('speedtests', 'create')
              ? () =>
                  void api('POST', `${LIST}/${id}/cancel`).then(
                    () => invalidate(LIST),
                    (e) => toast(errorText(e), 'bad'),
                  )
              : undefined
          }
        />
      )}
    </Load>
  );
}

function samePair(a: SpeedTest, b: SpeedTest) {
  return (a.from === b.from && a.to === b.to) || (a.from === b.to && a.to === b.from);
}

/** 换个方向看，让旧结果与这一次的“从、到”对齐。 */
function aligned(o: SpeedTest, t: SpeedTest): SpeedTest {
  return o.from === t.from ? o : { ...o, from: o.to, to: o.from, up: o.down, down: o.up };
}

function ResultView({
  t,
  name,
  samples,
  before,
  onCancel,
}: {
  t: SpeedTest;
  name: Name;
  samples: SpeedSample[];
  before: SpeedTest[];
  onCancel?: () => void;
}) {
  const [base, setBase] = useState<string>('');
  const [hover, setHover] = useState<number | null>(null);
  const phone = usePhone();
  const [pane, setPane] = useState<'curves' | 'numbers'>('curves');
  const done = !!(t.up || t.down);
  const old = useMemo(() => {
    const o = before.find((x) => x.id === base);
    return o && aligned(o, t);
  }, [base, before, t]);

  // 三个阶段首尾相接，排在同一条时间轴上。
  const { rows, total } = useMemo(() => {
    const rows: { at: number; s: SpeedSample }[] = [];
    let offset = 0;
    for (const phase of ['idle', 'up', 'down'] as const) {
      const part = samples.filter((s) => s.phase === phase).sort((a, b) => a.t - b.t);
      if (part.length === 0) continue;
      for (const s of part) rows.push({ at: offset + s.t, s });
      offset += part[part.length - 1]!.t;
    }
    return { rows, total: offset };
  }, [samples]);
  const planned = 2000 + t.seconds * 1000 * (t.direction === 'both' ? 2 : 1);
  const span = t.status === 'running' ? Math.max(planned, total) : Math.max(total, 1000);
  const pick = (phase: string, f: (s: SpeedSample) => number | null): Num[] =>
    rows.map((r) => (r.s.phase === phase ? f(r.s) : null));
  const last = rows.at(-1)?.s;
  const liveRate = (phase: 'up' | 'down', r: SpeedResult | null) => r?.rate ?? (last?.phase === phase ? last.mbps : null);
  const a = name(t.from);
  const b = name(t.to);
  const load = Math.max(t.up?.delay?.mean ?? 0, t.down?.delay?.mean ?? 0);

  return (
    <section class="result">
      <header class="result-head">
        <h2 class="pair">
          <span>{a}</span>
          <PathGlyph kind={t.status === 'failed' ? 'down' : t.relayed ? 'relay' : 'direct'} />
          <span>{b}</span>
        </h2>
        <span class="muted">
          {t.status === 'running' ? (
            <Status tone="good">
              {!last || last.phase === 'idle'
                ? tr('speedtests.measuring_idle_latency')
                : last.phase === 'up'
                  ? tr('speedtests.is_sending_to', { a, b })
                  : tr('speedtests.is_sending_to_2', { b, a })}
            </Status>
          ) : (
            dateTime(t.started_at)
          )}
        </span>
        {onCancel && <Button onClick={onCancel}>{tr('speedtests.stop')}</Button>}
      </header>
      {t.status === 'failed' && (
        <Notice kind="bad">
          {tr('speedtests.the_test_failed', { reason: t.error ? say(t.error) : tr('common.unknown_reason') })}
        </Notice>
      )}
      {t.status === 'canceled' && <Notice>{tr('speedtests.this_test_was_stopped_early_only')}</Notice>}
      {t.status !== 'failed' && (
        <>
          <div class="result-rates">
            {t.direction !== 'down' && (
              <Big
                label={phone ? tr('speedtests.forward') : tr('speedtests.to', { a, b })}
                color="tx"
                mbps={liveRate('up', t.up)}
                old={old?.up?.rate}
              />
            )}
            {t.direction !== 'up' && (
              <Big
                label={phone ? tr('speedtests.return') : tr('speedtests.to_2', { b, a })}
                color="rx"
                mbps={liveRate('down', t.down)}
                old={old?.down?.rate}
              />
            )}
          </div>
          {phone && done && rows.length > 1 && (
            <PaneTabs
              label={tr('speedtests.result_content')}
              value={pane}
              onChange={setPane}
              items={[
                { id: 'curves', label: tr('common.charts') },
                { id: 'numbers', label: tr('speedtests.all_numbers') },
              ]}
            />
          )}
          <div class="result-body">
            {rows.length > 1 && (!phone || !done || pane === 'curves') && (
              <div class="result-charts">
                <TimeChart
                  title={tr('common.speed')}
                  axis="elapsed"
                  times={rows.map((r) => r.at)}
                  now={span}
                  span={span}
                  height={130}
                  floor={1}
                  format={mbps}
                  hover={hover}
                  onHover={setHover}
                  series={[
                    { id: 'up', label: tr('speedtests.forward'), color: 'tx', values: pick('up', (s) => s.mbps), area: true },
                    { id: 'down', label: tr('speedtests.return'), color: 'rx', values: pick('down', (s) => s.mbps), area: true },
                  ]}
                />
                <TimeChart
                  title={tr('common.round_trip_time')}
                  axis="elapsed"
                  times={rows.map((r) => r.at)}
                  now={span}
                  span={span}
                  height={130}
                  floor={5}
                  format={ms}
                  hover={hover}
                  onHover={setHover}
                  series={[
                    ...(t.idle
                      ? [
                          {
                            id: 'idle',
                            label: tr('speedtests.idle_average'),
                            color: 'ref',
                            values: rows.map(() => t.idle!.mean),
                            dash: true,
                          },
                        ]
                      : []),
                    { id: 'rtt', label: tr('speedtests.at_that_moment'), color: 'rtt', values: rows.map((r) => r.s.rtt_ms) },
                  ]}
                />
              </div>
            )}
            {done && (!phone || rows.length <= 1 || pane === 'numbers') && (
              <div>
                {before.length > 0 && (
                  <div class="compare">
                    <span>{tr('speedtests.compare_with')}</span>
                    <Select
                      label={tr('speedtests.result_to_compare_with')}
                      value={base || 'none'}
                      onChange={(v) => setBase(v === 'none' ? '' : v)}
                      options={[
                        { value: 'none', label: tr('speedtests.dont_compare') },
                        ...before
                          .slice(0, 20)
                          .map((o) => ({ value: o.id, label: listText([dateTime(o.started_at), carrierText(o)]) })),
                      ]}
                    />
                  </div>
                )}
                <Numbers t={t} old={old} />
                {t.idle && load > 0 && (
                  <p class="footnote">
                    {tr('speedtests.at_full_speed_average_latency_is', {
                      diff: ms(Math.max(0, load - t.idle.mean)),
                      transport: carrierText(t),
                    })}
                  </p>
                )}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}

function Big({ label, color, mbps: v, old }: { label: string; color: string; mbps: number | null; old?: number }) {
  return (
    <div class="big">
      <p class="big-label">
        <i class={`key c-${color}`} />
        {label}
      </p>
      <Rate bps={v === null ? null : v * 1e6} />
      {old !== undefined && v !== null && <Delta now={v} old={old} better="up" />}
    </div>
  );
}

/** 与上次相比的变化。变化不到 3% 视为持平，测速本来就有这么大的波动。 */
function Delta({ now, old, better }: { now: number; old: number; better: 'up' | 'down' }) {
  if (old === 0 && now === 0) return null;
  const d = old === 0 ? Infinity : (now - old) / old;
  if (Math.abs(d) < 0.03) return <small class="delta">{tr('speedtests.same')}</small>;
  const good = d > 0 === (better === 'up');
  const text =
    d === Infinity
      ? tr('speedtests.was_0')
      : `${d > 0 ? tr('speedtests.up') : tr('speedtests.down')} ${Math.abs(d * 100).toFixed(0)}%`;
  return <small class={cx('delta', good ? 'good' : 'bad')}>{text}</small>;
}

function Numbers({ t, old }: { t: SpeedTest; old?: SpeedTest }) {
  type Get = (r: SpeedResult) => number | undefined;
  const cell = (
    r: SpeedResult | null,
    o: SpeedResult | null | undefined,
    get: Get,
    fmt: (v: Num) => string,
    better: 'up' | 'down',
  ) => {
    const v = r ? get(r) : undefined;
    const w = o ? get(o) : undefined;
    return (
      <td>
        {fmt(v)}
        {v !== undefined && w !== undefined && <Delta now={v} old={w} better={better} />}
      </td>
    );
  };
  const row = (
    label: string,
    get: Get,
    fmt: (v: Num) => string,
    idle?: (d: DelayStats) => number,
    better: 'up' | 'down' = 'down',
  ) => (
    <tr>
      <th scope="row">{label}</th>
      <td>{idle && t.idle ? fmt(idle(t.idle)) : ''}</td>
      {t.direction !== 'down' && cell(t.up, old?.up, get, fmt, better)}
      {t.direction !== 'up' && cell(t.down, old?.down, get, fmt, better)}
    </tr>
  );
  return (
    <div class="table-scroll">
      <table class="mini numbers">
        <thead>
          <tr>
            <th scope="col">{tr('speedtests.measure')}</th>
            <th scope="col">{tr('speedtests.idle')}</th>
            {t.direction !== 'down' && (
              <th scope="col">
                <i class="key c-tx" />
                {tr('speedtests.forward')}
              </th>
            )}
            {t.direction !== 'up' && (
              <th scope="col">
                <i class="key c-rx" />
                {tr('speedtests.return')}
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {row(tr('common.speed'), (r) => r.rate, mbps, undefined, 'up')}
          {row(
            tr('speedtests.average_latency'),
            (r) => r.delay?.mean,
            ms,
            (d) => d.mean,
          )}
          {row(
            tr('speedtests.lowest_latency'),
            (r) => r.delay?.min,
            ms,
            (d) => d.min,
          )}
          {row(
            tr('speedtests.n_99_of_packets_within'),
            (r) => r.delay?.p99,
            ms,
            (d) => d.p99,
          )}
          {row(
            tr('speedtests.jitter'),
            (r) => r.delay?.jitter,
            ms,
            (d) => d.jitter,
          )}
          {row(tr('common.raw_loss'), (r) => r.loss, pct)}
          {row(tr('common.after_fec'), (r) => r.after_fec, pct)}
          {row(tr('common.after_resends'), (r) => r.residual, pct)}
          {row(tr('speedtests.recovered_packets'), (r) => r.repair, pct)}
          {row(tr('speedtests.resent_packets'), (r) => r.rtx, pct)}
          {row(tr('speedtests.dropped_before_sending'), (r) => r.dropped, pct)}
        </tbody>
      </table>
    </div>
  );
}
