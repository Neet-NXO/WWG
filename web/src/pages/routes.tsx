import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Route, RouteRequest } from '../api/types.ts';
import { isCidr, isDomain, splitList } from '../lib/net.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import { A, Button, Empty, Load, MenuButton, Page, Tags, toast } from '../ui/core.tsx';
import { Part } from '../ui/fold.tsx';
import { AreaField, FormDialog, NumberField, PickField, SegmentedField, SwitchField, TextField } from '../ui/form.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { listText, rich, tr } from '../lib/i18n.ts';

const PATH = '/api/routes';

function body({ id: _, network_type: __, ...r }: Route, patch: Partial<RouteRequest> = {}): RouteRequest {
  const v = { ...r, ...patch };
  // 互斥的字段只带有内容的那个。
  if (v.peer) delete v.peer_groups;
  else delete v.peer;
  if (v.domains?.length) delete v.network;
  else delete v.domains;
  return v;
}

export function Routes() {
  const { can } = useSession();
  const q = useQuery<Route[]>(PATH);
  const groups = useGroups();
  const peers = usePeers();
  const [editing, setEditing] = useState<Route | 'new' | null>(null);
  const edit = can('routes', 'update');
  const target = (r: Route) => (r.domains?.length ? r.domains : [r.network ?? '']);
  const via = (r: Route) =>
    r.peer ? [peers.map.get(r.peer)?.name ?? tr('common.deleted_device')] : (r.peer_groups ?? []).map(groups.name);
  return (
    <Page
      title={tr('common.network_routes')}
      lead={<>{rich('routes.hands_a_whole_ip_range_to_one', {}, { a: (x) => <A href="/networks">{x}</A> })}</>}
      actions={
        can('routes', 'create') && (
          <Button kind="primary" onClick={() => setEditing('new')}>
            {tr('routes.new_network_route')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.network_routes')}
            rows={all}
            id={(r) => r.id}
            initialSort={{ id: 'name' }}
            search={(r) => [r.network_id, r.description, ...target(r), ...via(r), ...r.groups.map(groups.name)].join(' ')}
            searchLabel={tr('routes.search_name_ip_range_or_device')}
            onRow={edit ? setEditing : undefined}
            dim={(r) => !r.enabled}
            empty={<Empty title={tr('routes.no_network_routes_yet')} />}
            columns={[
              enabledColumn<Route>({
                name: (r) => r.network_id,
                enabled: (r) => r.enabled,
                save: (r, enabled) => ({ path: `${PATH}/${r.id}`, body: body(r, { enabled }) }),
                refresh: [PATH],
                disabled: !edit,
              }),
              {
                id: 'name',
                title: tr('common.name'),
                sort: (r) => r.network_id,
                cell: (r) => (
                  <span class="two">
                    <span class="strong">{r.network_id}</span>
                    {r.description && <small>{r.description}</small>}
                  </span>
                ),
              },
              {
                id: 'target',
                title: tr('routes.destination'),
                sort: (r) => target(r).join(),
                cell: (r) => (
                  <span class="lines">
                    {target(r).map((t) => (
                      <span key={t} class="addr">
                        {t}
                      </span>
                    ))}
                  </span>
                ),
              },
              { id: 'via', title: tr('common.routing_devices'), wide: true, cell: (r) => <Tags items={via(r)} /> },
              { id: 'metric', title: tr('common.priority'), num: true, wide: true, sort: (r) => r.metric, cell: (r) => r.metric },
              {
                id: 'groups',
                title: tr('common.distributed_to'),
                wide: true,
                cell: (r) => <Tags items={r.groups.map(groups.name)} />,
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (r) => (
                  <MenuButton
                    items={[
                      edit && { label: tr('common.edit'), run: () => setEditing(r) },
                      can('routes', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: r.network_id,
                            effect: tr('routes.access_through_it_stops_at_once'),
                            path: `${PATH}/${r.id}`,
                            refresh: [PATH],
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
      {editing && (
        <EditRoute
          key={editing === 'new' ? 'new' : editing.id}
          r={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </Page>
  );
}

function EditRoute({ r, onClose }: { r?: Route; onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const peers = usePeers();
  const [v, setV] = useState({
    network_id: r?.network_id ?? '',
    description: r?.description ?? '',
    kind: (r?.domains?.length ? 'domains' : 'network') as 'network' | 'domains',
    network: r?.domains?.length ? '' : (r?.network ?? ''),
    domains: (r?.domains ?? []).join('\n'),
    keep_route: r?.keep_route ?? true,
    by: (r && !r.peer ? 'groups' : 'peer') as 'peer' | 'groups',
    peer: r?.peer ?? '',
    peer_groups: r?.peer_groups ?? [],
    metric: r?.metric ?? 9999,
    masquerade: r?.masquerade ?? true,
    groups: r?.groups ?? [],
    access: r?.access_control_groups ?? [],
    auto: !r?.skip_auto_apply,
  });
  const set = (p: Partial<typeof v>) => setV({ ...v, ...p });
  const create = can('groups', 'create') ? createGroup : undefined;
  const network = v.network.trim();
  const all = network === '0.0.0.0/0' || network === '::/0';
  const domains = splitList(v.domains);
  const validate = () => {
    if (!v.network_id.trim()) return tr('common.enter_a_name');
    if (v.network_id.trim().length > 40) return tr('common.the_name_can_have_at_most_40');
    if (v.kind === 'network' && !isCidr(network)) return tr('routes.write_the_ip_range_like_192_168_1_0');
    if (v.kind === 'domains') {
      if (domains.length === 0) return tr('common.enter_at_least_one_domain');
      const bad = domains.find((d) => !isDomain(d));
      if (bad) return tr('routes.isnt_a_valid_domain', { bad });
    }
    if (v.by === 'peer' ? !v.peer : v.peer_groups.length === 0) return tr('routes.choose_a_routing_device');
    if (!(v.metric >= 1 && v.metric <= 9999)) return tr('common.the_priority_must_be_between_1_and');
    if (v.groups.length === 0) return tr('routes.choose_which_groups_get_this_route');
    return null;
  };
  return (
    <FormDialog
      title={r ? tr('routes.edit', { network_id: r.network_id }) : tr('routes.new_network_route')}
      action={r ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={validate}
      submit={async () => {
        const b: RouteRequest = {
          network_id: v.network_id.trim(),
          description: v.description.trim(),
          enabled: r?.enabled ?? true,
          ...(v.kind === 'network' ? { network } : { domains }),
          ...(v.by === 'peer' ? { peer: v.peer } : { peer_groups: v.peer_groups }),
          keep_route: v.keep_route,
          metric: Math.round(v.metric),
          masquerade: v.masquerade,
          groups: v.groups,
          access_control_groups: v.access,
          skip_auto_apply: all && !v.auto,
        };
        await (r ? api('PUT', `${PATH}/${r.id}`, b) : api('POST', PATH, b));
        toast(r ? tr('common.saved') : tr('routes.created', { network_id: b.network_id }));
        await invalidate(PATH);
      }}
    >
      <Part quiet title={tr('routes.name_and_destination')} summary={v.network_id}>
        <TextField
          label={tr('common.name')}
          value={v.network_id}
          onChange={(network_id) => set({ network_id })}
          autofocus={!r}
          hint={tr('routes.routes_with_the_same_name_and_range')}
        />
        <TextField label={tr('common.description')} value={v.description} onChange={(description) => set({ description })} />
        <SegmentedField
          label={tr('routes.destination')}
          value={v.kind}
          onChange={(kind) => set({ kind })}
          options={[
            { value: 'network', label: tr('common.ip_range') },
            { value: 'domains', label: tr('common.domain') },
          ]}
        />
        {v.kind === 'network' ? (
          <TextField
            label={tr('common.ip_range')}
            value={v.network}
            onChange={(x) => set({ network: x })}
            placeholder="192.168.1.0/24"
          />
        ) : (
          <>
            <AreaField
              label={tr('common.domain')}
              hint={tr('routes.one_per_line_you_can_write_example')}
              value={v.domains}
              onChange={(x) => set({ domains: x })}
            />
            <SwitchField
              label={tr('routes.keep_old_addresses')}
              hint={tr('routes.when_a_domains_address_changes_the')}
              checked={v.keep_route}
              onChange={(keep_route) => set({ keep_route })}
            />
          </>
        )}
      </Part>
      <Part
        quiet
        title={tr('routes.who_forwards_who_uses_it')}
        summary={listText([
          v.by === 'peer' ? peers.map.get(v.peer)?.name : listText(v.peer_groups.map(groups.name)),
          listText(v.groups.map(groups.name)),
        ])}
      >
        <SegmentedField
          label={tr('common.forwarded_by')}
          value={v.by}
          onChange={(by) => set({ by })}
          options={[
            { value: 'peer', label: tr('common.one_device') },
            { value: 'groups', label: tr('common.devices_in_groups') },
          ]}
        />
        {v.by === 'peer' ? (
          <PickField
            label={tr('common.routing_devices')}
            multiple={false}
            items={(peers.data ?? []).map((p) => ({ id: p.id, label: p.name, note: p.ip }))}
            value={v.peer ? [v.peer] : []}
            onChange={(x) => set({ peer: x[0] ?? '' })}
            placeholder={tr('common.select_a_device')}
          />
        ) : (
          <PickField
            label={tr('common.routing_devices')}
            items={groups.items}
            value={v.peer_groups}
            onChange={(peer_groups) => set({ peer_groups })}
          />
        )}
        <PickField
          label={tr('common.distributed_to')}
          hint={tr('routes.devices_in_these_groups_use_this')}
          items={groups.items}
          value={v.groups}
          onChange={(x) => set({ groups: x })}
          onCreate={create}
          createLabel={tr('common.new_group')}
        />
      </Part>
      <Part quiet title={tr('common.more_options')} summary={tr('routes.priority', { metric: v.metric })}>
        <PickField
          label={tr('routes.access_control_groups')}
          hint={tr('routes.optional_if_set_only_traffic_a')}
          items={groups.items}
          value={v.access}
          onChange={(access) => set({ access })}
          onCreate={create}
          createLabel={tr('common.new_group')}
        />
        <NumberField
          label={tr('common.priority')}
          hint={tr('common.lower_numbers_go_first_1_to_9999')}
          value={v.metric}
          onChange={(metric) => set({ metric })}
          min={1}
          max={9999}
        />
        <SwitchField
          label={tr('common.nat')}
          hint={tr('routes.when_on_the_destination_sees_the')}
          checked={v.masquerade}
          onChange={(masquerade) => set({ masquerade })}
        />
        {all && v.kind === 'network' && (
          <SwitchField
            label={tr('common.used_as_global_exit_automatically')}
            hint={tr('routes.when_off_it_has_to_be_chosen_on')}
            checked={v.auto}
            onChange={(auto) => set({ auto })}
          />
        )}
      </Part>
    </FormDialog>
  );
}
