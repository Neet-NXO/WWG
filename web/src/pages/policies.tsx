import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Policy, PolicyRule, PolicyRuleUpdate, PolicyUpdate, PostureCheck, Protocol, Resource } from '../api/types.ts';
import { parsePorts, portFields, portText } from '../lib/net.ts';
import { useLocation, setQuery } from '../lib/router.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import { A, Button, Empty, IconButton, Load, MenuButton, Page, Tags, toast } from '../ui/core.tsx';
import { FormDialog, PickField, SegmentedField, SelectField, SwitchField, TextField } from '../ui/form.tsx';
import { Part } from '../ui/fold.tsx';
import { FlowArrow, Trash } from '../ui/icons.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { resourceTypes, useExitNodes, useResources } from './resources.tsx';
import { rich, tr } from '../lib/i18n.ts';

const PATH = '/api/policies';

export const protocolNames: Record<Protocol, string> = {
  all: tr('policies.all_protocols'),
  tcp: 'TCP',
  udp: 'UDP',
  icmp: 'ICMP',
};

const hasPorts = (p: Protocol) => p === 'tcp' || p === 'udp';

/** 显示单个资源、设备或出口的名称。 */
export function useResourceName(): (r: Resource) => string {
  const peers = usePeers();
  const resources = useResources();
  const exits = useExitNodes();
  return (r) => {
    const name =
      r.type === 'peer'
        ? peers.map.get(r.id)?.name
        : r.type === 'exit_node'
          ? exits.map.get(r.id)?.name
          : resources.map.get(r.id)?.name;
    return `${resourceTypes[r.type]} ${name ?? tr('common.deleted_2')}`;
  };
}

/** 保存用的格式：组只传编号。 */
export function policyBody(p: Policy, patch: Partial<Policy> = {}): PolicyUpdate {
  const v = { ...p, ...patch };
  return {
    name: v.name,
    description: v.description ?? '',
    enabled: v.enabled,
    source_posture_checks: v.source_posture_checks ?? [],
    rules: v.rules.map(({ sources, destinations, ...r }) => ({
      ...r,
      sources: (sources ?? []).map((g) => g.id),
      destinations: (destinations ?? []).map((g) => g.id),
    })),
  };
}

export function RuleSummary({ r, name }: { r: PolicyRule; name: (r: Resource) => string }) {
  const ports = portText(r);
  const side = (groups: PolicyRule['sources'], one?: Resource) => (one ? [name(one)] : (groups ?? []).map((g) => g.name));
  return (
    <span class="rule">
      <Tags items={side(r.sources, r.sourceResource)} max={2} none={tr('policies.no_source')} />
      <FlowArrow both={r.bidirectional} drop={r.action === 'drop'} />
      <Tags items={side(r.destinations, r.destinationResource)} max={2} none={tr('policies.no_destination')} />
      <span class="muted">
        {protocolNames[r.protocol]}
        {hasPorts(r.protocol) && ports && ` ${ports}`}
      </span>
    </span>
  );
}

export function Policies() {
  const { can } = useSession();
  const q = useQuery<Policy[]>(PATH);
  const posture = useQuery<PostureCheck[]>(can('posture_checks') ? '/api/posture-checks' : null);
  const name = useResourceName();
  const [adding, setAdding] = useState(false);
  const open = useLocation().query.get('edit');
  const editing = q.data?.find((p) => p.id === open);
  const remove = (p: Policy) =>
    void askDelete({
      name: p.name,
      effect: tr('policies.access_allowed_only_by_it_stops_at'),
      path: `${PATH}/${p.id}`,
      refresh: [PATH, '/api/networks'],
    });
  return (
    <Page
      title={tr('common.access_policies')}
      lead={tr('policies.anything_no_policy_allows_is_denied')}
      actions={
        can('policies', 'create') && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {tr('common.new_access_policy')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.access_policies')}
            rows={all}
            id={(p) => p.id!}
            initialSort={{ id: 'name' }}
            search={(p) =>
              [
                p.name,
                p.description,
                ...p.rules.flatMap((r) => [...(r.sources ?? []), ...(r.destinations ?? [])].map((g) => g.name)),
                ...p.rules.flatMap((r) => [r.sourceResource, r.destinationResource].filter((x) => !!x).map(name)),
              ].join(' ')
            }
            searchLabel={tr('policies.search_name_group_or_resource')}
            onRow={can('policies', 'update') ? (p) => setQuery({ edit: p.id! }) : undefined}
            dim={(p) => !p.enabled}
            empty={
              <Empty title={tr('policies.there_are_no_access_policies_so_no')}>
                {tr('policies.create_one_and_add_the_groups_that')}
              </Empty>
            }
            columns={[
              enabledColumn<Policy>({
                name: (p) => p.name,
                enabled: (p) => p.enabled,
                save: (p, enabled) => ({ path: `${PATH}/${p.id}`, body: policyBody(p, { enabled }) }),
                refresh: [PATH],
                disabled: !can('policies', 'update'),
              }),
              {
                id: 'name',
                title: tr('common.name'),
                sort: (p) => p.name,
                cell: (p) => (
                  <span class="two">
                    <span class="strong">{p.name}</span>
                    {p.description && <small>{p.description}</small>}
                  </span>
                ),
              },
              {
                id: 'rules',
                title: tr('common.rules'),
                cell: (p) => (
                  <span class="rules">
                    {p.rules.map((r, i) => (
                      <RuleSummary key={r.id ?? i} r={r} name={name} />
                    ))}
                  </span>
                ),
              },
              {
                id: 'posture',
                title: tr('common.posture_checks'),
                wide: true,
                cell: (p) => (
                  <Tags
                    items={(p.source_posture_checks ?? []).map((id) => posture.data?.find((c) => c.id === id)?.name ?? id)}
                    none={tr('common.not_checked')}
                  />
                ),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (p) => (
                  <MenuButton
                    items={[
                      can('policies', 'update') && { label: tr('common.edit'), run: () => setQuery({ edit: p.id! }) },
                      can('policies', 'delete') && { label: tr('common.delete'), danger: true, run: () => remove(p) },
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Load>
      {adding && <EditPolicy onClose={() => setAdding(false)} />}
      {editing && <EditPolicy key={editing.id} p={editing} onClose={() => setQuery({ edit: null })} />}
    </Page>
  );
}

// ---- 编辑 ----

type SideKind = 'groups' | 'peer' | 'resource' | 'exit_node';

interface Side {
  kind: SideKind;
  groups: string[];
  one: string;
}

interface DraftRule {
  key: number;
  id?: string;
  name: string;
  description: string;
  enabled: boolean;
  action: 'accept' | 'drop';
  bidirectional: boolean;
  protocol: Protocol;
  ports: string;
  from: Side;
  to: Side;
}

let nextKey = 0;

function side(groups: PolicyRule['sources'], one?: Resource): Side {
  const kind = !one ? 'groups' : one.type === 'peer' || one.type === 'exit_node' ? one.type : 'resource';
  return { kind, groups: (groups ?? []).map((g) => g.id), one: one?.id ?? '' };
}

function draft(r?: PolicyRule, to?: Resource): DraftRule {
  return {
    key: nextKey++,
    id: r?.id,
    name: r?.name ?? '',
    description: r?.description ?? '',
    enabled: r?.enabled ?? true,
    action: r?.action ?? 'accept',
    bidirectional: r?.bidirectional ?? !to,
    protocol: r?.protocol ?? 'all',
    ports: r ? portText(r) : '',
    from: side(r?.sources, r?.sourceResource),
    to: side(r?.destinations, r?.destinationResource ?? to),
  };
}

/** 内网资源和出口不会主动连过来，只能单向。 */
const oneWay = (r: DraftRule) => r.to.kind === 'resource' || r.to.kind === 'exit_node';

export function EditPolicy({
  p,
  target,
  onClose,
}: {
  p?: Policy;
  target?: { resource: Resource; name: string };
  onClose: () => void;
}) {
  const { can } = useSession();
  const posture = useQuery<PostureCheck[]>(can('posture_checks') ? '/api/posture-checks' : null);
  const resources = useResources();
  const [name, setName] = useState(p?.name ?? (target ? tr('policies.access', { name: target.name }) : ''));
  const [description, setDescription] = useState(p?.description ?? '');
  const [checks, setChecks] = useState(p?.source_posture_checks ?? []);
  const [rules, setRules] = useState<DraftRule[]>(() =>
    p ? p.rules.map((r) => draft(r)) : [draft(undefined, target?.resource)],
  );
  const patch = (key: number, v: Partial<DraftRule>) => setRules((all) => all.map((r) => (r.key === key ? { ...r, ...v } : r)));

  const validate = () => {
    if (!name.trim()) return tr('common.enter_a_name');
    for (const [i, r] of rules.entries()) {
      const where = rules.length > 1 ? tr('policies.rule', { n: i + 1 }) : '';
      const empty = (s: Side) => (s.kind === 'groups' ? s.groups.length === 0 : !s.one);
      if (empty(r.from)) return tr('policies.choose_a_source', { where });
      if (empty(r.to)) return tr('policies.choose_a_destination', { where });
      if (hasPorts(r.protocol)) {
        const ports = parsePorts(r.ports);
        if (typeof ports === 'string') return where + ports;
      }
    }
    return null;
  };
  const build = (r: DraftRule): PolicyRuleUpdate => {
    const one = (s: Side): Resource | undefined =>
      s.kind === 'groups'
        ? undefined
        : {
            id: s.one,
            type: s.kind === 'resource' ? (resources.map.get(s.one)?.type ?? target?.resource.type ?? 'host') : s.kind,
          };
    const ports = parsePorts(r.ports);
    const from = one(r.from);
    const to = one(r.to);
    return {
      ...(r.id ? { id: r.id } : {}),
      name: r.name.trim() || name.trim(),
      description: r.description,
      enabled: r.enabled,
      action: r.action,
      bidirectional: r.bidirectional && !oneWay(r),
      protocol: r.protocol,
      ...(hasPorts(r.protocol) && typeof ports !== 'string' ? portFields(ports) : {}),
      sources: from ? [] : r.from.groups,
      destinations: to ? [] : r.to.groups,
      ...(from ? { sourceResource: from } : {}),
      ...(to ? { destinationResource: to } : {}),
    };
  };
  return (
    <FormDialog
      title={p ? tr('common.edit_2', { name: p.name }) : tr('common.new_access_policy')}
      action={p ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={validate}
      submit={async () => {
        const body: PolicyUpdate = {
          name: name.trim(),
          description: description.trim(),
          enabled: p?.enabled ?? true,
          source_posture_checks: checks,
          rules: rules.map(build),
        };
        await (p ? api('PUT', `${PATH}/${p.id}`, body) : api('POST', PATH, body));
        toast(p ? tr('common.saved') : tr('common.created', { name: body.name }));
        await invalidate(PATH, '/api/networks', '/api/peers');
      }}
    >
      <Part quiet title={tr('common.name')} summary={name}>
        <TextField
          label={tr('common.name')}
          value={name}
          onChange={setName}
          autofocus={!p}
          placeholder={tr('policies.for_example_developers_to_servers')}
        />
        <TextField label={tr('common.description')} value={description} onChange={setDescription} />
      </Part>
      {rules.map((r, i) => (
        <Part
          key={r.key}
          openNew
          title={rules.length > 1 ? tr('policies.rule_2', { n: i + 1 }) : tr('policies.rule_3')}
          summary={tr('policies.rule_summary', {
            action: r.action === 'drop' ? tr('common.deny') : tr('common.allow'),
            protocol: protocolNames[r.protocol],
          })}
          action={
            rules.length > 1 && (
              <IconButton label={tr('policies.delete_rule', { n: i + 1 })} onClick={() => setRules(rules.filter((x) => x !== r))}>
                <Trash />
              </IconButton>
            )
          }
        >
          <RuleFields r={r} set={(v) => patch(r.key, v)} />
          {rules.length > 1 && (
            <SwitchField
              label={tr('policies.rule_enabled')}
              checked={r.enabled}
              onChange={(enabled) => patch(r.key, { enabled })}
            />
          )}
        </Part>
      ))}
      <Button onClick={() => setRules([...rules, draft()])}>{tr('policies.add_another_rule')}</Button>
      {can('posture_checks') && (
        <Part
          quiet
          title={tr('common.posture_checks')}
          summary={checks.length > 0 ? tr('policies.checks', { n: checks.length }) : tr('common.not_checked')}
        >
          <PickField
            label={tr('common.posture_checks')}
            hint={
              (posture.data?.length ?? 0) === 0 ? (
                <>{rich('policies.there_are_no_posture_checks_yet_you', {}, { a: (x) => <A href="/posture-checks">{x}</A> })}</>
              ) : (
                tr('policies.the_policy_only_applies_to_source')
              )
            }
            items={(posture.data ?? []).map((c) => ({ id: c.id, label: c.name, note: c.description }))}
            value={checks}
            onChange={setChecks}
          />
        </Part>
      )}
    </FormDialog>
  );
}

function RuleFields({ r, set }: { r: DraftRule; set: (v: Partial<DraftRule>) => void }) {
  const ports = hasPorts(r.protocol) ? parsePorts(r.ports) : null;
  return (
    <>
      <SegmentedField
        label={tr('policies.action')}
        value={r.action}
        onChange={(action) => set({ action })}
        options={[
          { value: 'accept', label: tr('common.allow') },
          { value: 'drop', label: tr('common.deny'), hint: tr('policies.deny_wins_over_what_other_policies') },
        ]}
      />
      <SideFields label={tr('common.source')} side={r.from} set={(from) => set({ from })} kinds={['groups', 'peer']} />
      <SideFields
        label={tr('policies.destination')}
        side={r.to}
        set={(to) => set({ to })}
        kinds={['groups', 'peer', 'resource', 'exit_node']}
      />
      <SelectField
        label={tr('policies.protocol')}
        value={r.protocol}
        onChange={(protocol) => set({ protocol })}
        options={(Object.keys(protocolNames) as Protocol[]).map((v) => ({ value: v, label: protocolNames[v] }))}
      />
      {hasPorts(r.protocol) && (
        <TextField
          label={tr('policies.ports')}
          placeholder={tr('policies.all_ports')}
          hint={tr('policies.separate_with_commas_ranges_are')}
          error={typeof ports === 'string' ? ports : null}
          value={r.ports}
          onChange={(v) => set({ ports: v })}
        />
      )}
      {!oneWay(r) && (
        <SwitchField
          label={tr('common.both_ways')}
          hint={tr('policies.when_on_the_destination_can_start')}
          checked={r.bidirectional}
          onChange={(bidirectional) => set({ bidirectional })}
        />
      )}
    </>
  );
}

const sideNames: Record<SideKind, string> = {
  groups: tr('common.groups'),
  peer: tr('common.one_device'),
  resource: tr('common.network_resources'),
  exit_node: tr('common.exit_node'),
};

// 选中一种之后，下面那一栏的名称。用户组另有自己的写法。
const sideLabels = {
  peer: 'policies.side_device',
  resource: 'policies.side_resource',
  exit_node: 'policies.side_exit_node',
} as const;

function SideFields({ label, side, set, kinds }: { label: string; side: Side; set: (s: Side) => void; kinds: SideKind[] }) {
  const { can } = useSession();
  const groups = useGroups();
  const peers = usePeers();
  const resources = useResources();
  const exits = useExitNodes();
  const one = (kind: keyof typeof sideLabels, items: { id: string; label: string; note?: string }[], placeholder: string) => (
    <PickField
      label={tr(sideLabels[kind], { label })}
      multiple={false}
      items={items}
      value={side.one ? [side.one] : []}
      onChange={(v) => set({ ...side, one: v[0] ?? '' })}
      placeholder={placeholder}
    />
  );
  return (
    <>
      <SegmentedField
        label={label}
        value={side.kind}
        onChange={(kind) => set({ ...side, kind, one: '' })}
        options={kinds.map((k) => ({ value: k, label: sideNames[k] }))}
      />
      {side.kind === 'groups' ? (
        <PickField
          label={tr('policies.groups', { label })}
          items={groups.items}
          value={side.groups}
          onChange={(v) => set({ ...side, groups: v })}
          placeholder={tr('common.select_groups')}
          onCreate={can('groups', 'create') ? createGroup : undefined}
          createLabel={tr('common.new_group')}
        />
      ) : side.kind === 'peer' ? (
        one(
          'peer',
          (peers.data ?? []).map((p) => ({ id: p.id, label: p.name, note: p.ip })),
          tr('common.select_a_device'),
        )
      ) : side.kind === 'resource' ? (
        one('resource', resources.items, tr('common.select_a_network_resource'))
      ) : (
        one(
          'exit_node',
          (exits.data ?? []).map((e) => ({ id: e.id, label: e.name, note: e.description })),
          tr('common.select_an_exit_node'),
        )
      )}
    </>
  );
}
