import { useMemo, useState } from 'preact/hooks';
import { useQuery } from '../api/query.ts';
import type { AuditEvent } from '../api/types.ts';
import { csvCell } from '../lib/csv.ts';
import { dateTime } from '../lib/format.ts';
import { Button, type Children, Empty, Load, Page, Tabs, When } from '../ui/core.tsx';
import { useSession } from '../session.tsx';
import { Select } from '../ui/form.tsx';
import { Table } from '../ui/table.tsx';
import { lang, listText, say, tr } from '../lib/i18n.ts';

// 不是用户做的，名称由控制器写，例如“服务器命令行”。
const who = (e: AuditEvent) =>
  (e.initiator_name && (e.initiator_id ? e.initiator_name : say(e.initiator_name))) || e.initiator_email || tr('common.system');
export const eventTarget = (e: AuditEvent) => e.meta.name ?? e.meta.fqdn ?? e.meta.email ?? '';

/** 操作代码的开头几段对应哪一类。先写的优先。 */
const kinds: [string, string][] = [
  ['wwg.speedtest', tr('common.speed_test')],
  ['wwg.exit', tr('common.exit_nodes')],
  ['dashboard', tr('events.sign_in')],
  ['wwg.login', tr('events.sign_in')],
  ['wwg.peer', tr('common.devices')],
  ['wwg.job', tr('common.devices')],
  ['wwg.mfa', tr('events.sign_in')],
  ['wwg.traffic', tr('events.account_settings')],
  ['wwg.mail', tr('integrations.integrations')],
  ['wwg', tr('events.wwg_settings')],
  ['user.peer', tr('common.devices')],
  ['setupkey.peer', tr('common.devices')],
  ['setupkey', tr('common.setup_keys')],
  ['peer', tr('common.devices')],
  ['user', tr('common.users')],
  ['service.user', tr('common.users')],
  ['personal.access.token', tr('common.users')],
  ['policy', tr('common.access_policies')],
  ['rule', tr('common.access_policies')],
  ['posture', tr('common.posture_checks')],
  ['group', tr('common.groups')],
  ['network', tr('common.private_networks')],
  ['resource', tr('common.private_networks')],
  ['exit', tr('common.exit_nodes')],
  ['route', tr('common.network_routes')],
  ['nameserver', tr('common.dns')],
  ['dns', tr('common.dns')],
  ['integration', tr('integrations.integrations')],
  ['identityprovider', tr('events.account_settings')],
  ['account', tr('events.account_settings')],
];
function kindOf(e: AuditEvent): string {
  const c = e.activity_code;
  return kinds.find(([p]) => c === p || c.startsWith(`${p}.`))?.[1] ?? tr('events.other');
}

const ranges = {
  day: tr('events.last_day'),
  week: tr('events.last_week'),
  month: tr('events.last_month'),
  all: tr('events.all_time'),
};
type Range = keyof typeof ranges;
const spans: Record<Range, number> = { day: 1, week: 7, month: 30, all: Infinity };

/** 操作记录和流量记录共用的标题和标签。 */
export function EventPage({
  tab,
  lead,
  actions,
  children,
}: {
  tab: 'audit' | 'traffic';
  lead: string;
  actions?: Children;
  children: Children;
}) {
  const { has } = useSession();
  return (
    <Page title={tr('events.records')} lead={lead} actions={actions}>
      {has('network_traffic') && (
        <Tabs
          current={tab}
          items={[
            { id: 'audit', label: tr('common.activity_log'), href: '/events' },
            { id: 'traffic', label: tr('traffic.traffic_log'), href: '/events/traffic' },
          ]}
        />
      )}
      {children}
    </Page>
  );
}

export function Events() {
  const q = useQuery<AuditEvent[]>('/api/events/audit', 30_000);
  const [kind, setKind] = useState('all');
  const [person, setPerson] = useState('all');
  const [range, setRange] = useState<Range>('all');
  const people = useMemo(() => [...new Set((q.data ?? []).map(who))].sort((a, b) => a.localeCompare(b, lang)), [q.data]);
  const present = useMemo(() => [...new Set((q.data ?? []).map(kindOf))], [q.data]);
  const from = Date.now() - spans[range] * 86400_000;
  const rows = (q.data ?? []).filter(
    (e) =>
      (kind === 'all' || kindOf(e) === kind) &&
      (person === 'all' || who(e) === person) &&
      (range === 'all' || new Date(e.timestamp).getTime() >= from),
  );
  return (
    <EventPage
      tab="audit"
      lead={tr('events.who_changed_what_and_when')}
      actions={
        <Button disabled={rows.length === 0} onClick={() => download(rows)}>
          {tr('events.export_csv')}
        </Button>
      }
    >
      <Load q={q}>
        {() => (
          <Table
            label={tr('common.activity_log')}
            rows={rows}
            id={(e) => e.id}
            initialSort={{ id: 'time', desc: true }}
            search={(e) => [say(e.activity), who(e), e.initiator_email, ...Object.values(e.meta)].join(' ')}
            searchLabel={tr('events.search_action_person_or_target')}
            filters={
              <>
                <Select
                  label={tr('events.category')}
                  value={kind}
                  onChange={setKind}
                  options={[
                    { value: 'all', label: tr('events.all_categories') },
                    ...present.map((k) => ({ value: k, label: k })),
                  ]}
                />
                <Select
                  label={tr('events.person')}
                  value={person}
                  onChange={setPerson}
                  options={[{ value: 'all', label: tr('events.everyone') }, ...people.map((p) => ({ value: p, label: p }))]}
                />
                <Select
                  label={tr('common.time')}
                  value={range}
                  onChange={setRange}
                  options={(Object.keys(ranges) as Range[]).map((r) => ({ value: r, label: ranges[r] }))}
                />
              </>
            }
            filterKey={`${kind}/${person}/${range}`}
            empty={<Empty title={tr('common.no_matching_entries')} />}
            columns={[
              {
                id: 'time',
                title: tr('common.time'),
                sort: (e) => new Date(e.timestamp).getTime(),
                cell: (e) => (
                  <span class="muted">
                    <When t={e.timestamp} />
                  </span>
                ),
              },
              {
                id: 'who',
                title: tr('events.person'),
                wide: true,
                sort: who,
                cell: (e) => <span title={e.initiator_email}>{who(e)}</span>,
              },
              {
                id: 'what',
                title: tr('events.action'),
                sort: (e) => say(e.activity),
                cell: (e) => (
                  <span class="two">
                    <span>{say(e.activity)}</span>
                    <small class="phone">{listText([who(e), eventTarget(e)])}</small>
                  </span>
                ),
              },
              { id: 'target', title: tr('events.target'), wide: true, sort: eventTarget, cell: eventTarget },
              {
                id: 'kind',
                title: tr('events.category'),
                wide: true,
                sort: kindOf,
                cell: (e) => <span class="muted">{kindOf(e)}</span>,
              },
            ]}
          />
        )}
      </Load>
    </EventPage>
  );
}

function download(rows: AuditEvent[]) {
  const lines = [
    [tr('common.time'), tr('events.person'), tr('common.email'), tr('events.action'), tr('events.target'), tr('events.code')],
    ...rows.map((e) => [dateTime(e.timestamp), who(e), e.initiator_email, say(e.activity), eventTarget(e), e.activity_code]),
  ];
  // 开头的 BOM 让表格软件按 UTF-8 打开。
  const text = `\ufeff${lines.map((l) => l.map(csvCell).join(',')).join('\r\n')}\r\n`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
  a.download = `wwg-events-${dateTime(new Date().toISOString()).slice(0, 10)}.csv`;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
