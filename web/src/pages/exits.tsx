import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { ExitNode, ExitNodePeer, ExitRoute, Policy, Resource } from '../api/types.ts';
import { isCidr, splitList } from '../lib/net.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import { Button, Empty, IconButton, Load, MenuButton, Page, Status, Tabs, Tags, toast } from '../ui/core.tsx';
import { AreaField, FormDialog, PickField, SelectField, SwitchField, TextField } from '../ui/form.tsx';
import { Trash } from '../ui/icons.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { EditPolicy } from './policies.tsx';
import { useExitNodes } from './resources.tsx';
import { tr } from '../lib/i18n.ts';

const NODES = '/api/exit-nodes';
const ROUTES = '/api/wwg/exit-routes';

export function Exits({ tab = 'nodes' }: { tab?: string }) {
  const { can } = useSession();
  const [adding, setAdding] = useState(false);
  const routes = tab === 'routes';
  const items = [
    can('exit_nodes') && { id: 'nodes', label: tr('common.exit_nodes'), href: '/exits' },
    can('exit_routes') && { id: 'routes', label: tr('exits.by_destination'), href: '/exits/routes' },
  ].filter((x) => !!x);
  return (
    <Page
      title={tr('common.exit_nodes')}
      lead={routes ? tr('exits.send_different_destination_ip') : tr('exits.send_all_of_a_devices_internet')}
      actions={
        can(routes ? 'exit_routes' : 'exit_nodes', 'create') && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {routes ? tr('exits.new_split_rule') : tr('exits.new_exit_node')}
          </Button>
        )
      }
    >
      <Tabs items={items} current={routes ? 'routes' : 'nodes'} />
      {routes ? (
        <Routes adding={adding} done={() => setAdding(false)} />
      ) : (
        <Nodes adding={adding} done={() => setAdding(false)} />
      )}
    </Page>
  );
}

// ---- 出口 ----

function nodeBody(e: ExitNode, patch: Partial<ExitNode> = {}) {
  const { id: _, ...v } = { ...e, ...patch };
  return v;
}

function Nodes({ adding, done }: { adding: boolean; done: () => void }) {
  const { can } = useSession();
  const q = useQuery<ExitNode[]>(NODES);
  const policies = useQuery<Policy[]>(can('policies') ? '/api/policies' : null);
  const peers = usePeers();
  const [editing, setEditing] = useState<ExitNode | null>(null);
  const [allow, setAllow] = useState<{ resource: Resource; name: string } | null>(null);
  const edit = can('exit_nodes', 'update');
  /** 哪些来源可以用这个出口。 */
  const users = (e: ExitNode) => [
    ...new Set(
      (policies.data ?? [])
        .filter((p) => p.enabled)
        .flatMap((p) => p.rules)
        .filter((r) => r.enabled && r.action === 'accept' && r.destinationResource?.id === e.id)
        .flatMap((r) =>
          r.sourceResource
            ? [peers.map.get(r.sourceResource.id)?.name ?? tr('common.device')]
            : (r.sources ?? []).map((g) => g.name),
        ),
    ),
  ];
  const grant = (e: ExitNode) =>
    setAllow({ resource: { id: e.id, type: 'exit_node' }, name: tr('exits.exit_node', { name: e.name }) });
  return (
    <>
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.exit_nodes')}
            rows={all}
            id={(e) => e.id}
            initialSort={{ id: 'name' }}
            search={all.length > 8 ? (e) => `${e.name} ${e.description ?? ''}` : undefined}
            searchLabel={tr('common.search_names')}
            onRow={edit ? setEditing : undefined}
            dim={(e) => !e.enabled}
            empty={<Empty title={tr('exits.no_exit_nodes_yet')}>{tr('exits.pick_a_device_with_a_public')}</Empty>}
            columns={[
              enabledColumn<ExitNode>({
                name: (e) => e.name,
                enabled: (e) => e.enabled,
                save: (e, enabled) => ({ path: `${NODES}/${e.id}`, body: nodeBody(e, { enabled }) }),
                refresh: [NODES],
                disabled: !edit,
              }),
              {
                id: 'name',
                title: tr('common.name'),
                sort: (e) => e.name,
                cell: (e) => (
                  <span class="two">
                    <span class="strong">{e.name}</span>
                    {e.description && <small>{e.description}</small>}
                  </span>
                ),
              },
              {
                id: 'peers',
                title: tr('exits.exit_devices'),
                cell: (e) => (
                  <span class="lines">
                    {[...e.peers]
                      .sort((a, b) => a.metric - b.metric)
                      .map((p) => {
                        const peer = peers.map.get(p.peer_id);
                        return (
                          <Status key={p.peer_id} tone={p.enabled && peer?.connected ? 'good' : 'off'}>
                            {peer?.name ?? tr('common.deleted_device')}
                            {!p.enabled && <span class="muted">{tr('exits.off')}</span>}
                          </Status>
                        );
                      })}
                  </span>
                ),
              },
              {
                id: 'users',
                title: tr('exits.who_can_use_it'),
                wide: true,
                cell: (e) => {
                  const u = users(e);
                  if (u.length === 0 && policies.data && can('policies', 'create'))
                    return <Button onClick={() => grant(e)}>{tr('exits.allow_use')}</Button>;
                  return <Tags items={u} none={tr('exits.nobody_yet')} />;
                },
              },
              {
                id: 'auto',
                title: tr('exits.how_its_used'),
                wide: true,
                cell: (e) => (e.auto_apply ? tr('common.used_as_global_exit_automatically') : tr('exits.chosen_on_each_device')),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (e) => (
                  <MenuButton
                    items={[
                      edit && { label: tr('common.edit'), run: () => setEditing(e) },
                      can('policies', 'create') && { label: tr('exits.allow_more_devices'), run: () => grant(e) },
                      can('exit_nodes', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: e.name,
                            effect: tr('exits.devices_using_it_go_back_to'),
                            path: `${NODES}/${e.id}`,
                            refresh: [NODES, ROUTES, '/api/policies'],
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
      {(adding || editing) && (
        <EditNode
          key={editing?.id ?? 'new'}
          e={editing ?? undefined}
          onClose={() => {
            done();
            setEditing(null);
          }}
          onMade={(e) => can('policies', 'create') && grant(e)}
        />
      )}
      {allow && <EditPolicy target={allow} onClose={() => setAllow(null)} />}
    </>
  );
}

function EditNode({ e, onClose, onMade }: { e?: ExitNode; onClose: () => void; onMade: (e: ExitNode) => void }) {
  const peers = usePeers();
  const nodes = useQuery<ExitNode[]>(NODES);
  // 一台设备只能属于一个出口。
  const taken = new Set((nodes.data ?? []).filter((n) => n.id !== e?.id).flatMap((n) => n.peers.map((p) => p.peer_id)));
  const [name, setName] = useState(e?.name ?? '');
  const [description, setDescription] = useState(e?.description ?? '');
  const [auto, setAuto] = useState(e?.auto_apply ?? true);
  const [list, setList] = useState<ExitNodePeer[]>(() => [...(e?.peers ?? [])].sort((a, b) => a.metric - b.metric));
  const patch = (id: string, v: Partial<ExitNodePeer>) => setList(list.map((p) => (p.peer_id === id ? { ...p, ...v } : p)));
  return (
    <FormDialog
      title={e ? tr('common.edit_2', { name: e.name }) : tr('exits.new_exit_node')}
      action={e ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={() =>
        !name.trim()
          ? tr('common.enter_a_name')
          : name.trim().length > 40
            ? tr('common.the_name_can_have_at_most_40')
            : list.length === 0
              ? tr('exits.choose_at_least_one_exit_device')
              : list.some((p) => !(p.metric >= 1 && p.metric <= 9999))
                ? tr('common.the_priority_must_be_between_1_and')
                : null
      }
      submit={async () => {
        const body = {
          name: name.trim(),
          description: description.trim(),
          enabled: e?.enabled ?? true,
          auto_apply: auto,
          peers: list,
        };
        const made = await (e ? api<ExitNode>('PUT', `${NODES}/${e.id}`, body) : api<ExitNode>('POST', NODES, body));
        toast(e ? tr('common.saved') : tr('exits.created_now_choose_who_can_use_it', { name: body.name }));
        await invalidate(NODES);
        if (!e) onMade(made);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus={!e}
        placeholder={tr('exits.for_example_hong_kong')}
      />
      <TextField label={tr('common.description')} value={description} onChange={setDescription} />
      <PickField
        label={tr('exits.exit_devices')}
        hint={taken.size > 0 ? tr('exits.you_can_pick_several_the_lowest') : tr('exits.you_can_pick_several_the_lowest_2')}
        items={(peers.data ?? []).filter((p) => !taken.has(p.id)).map((p) => ({ id: p.id, label: p.name, note: p.ip }))}
        value={list.map((p) => p.peer_id)}
        onChange={(ids) =>
          setList(
            ids.map(
              (id, i) =>
                list.find((p) => p.peer_id === id) ?? { peer_id: id, metric: Math.min(9999, 100 + i * 10), enabled: true },
            ),
          )
        }
        placeholder={tr('common.select_devices')}
      />
      {list.length > 1 && (
        <table class="mini edit">
          <thead>
            <tr>
              <th>{tr('common.device')}</th>
              <th>{tr('common.priority')}</th>
              <th>{tr('common.enabled')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((p) => {
              const peer = peers.map.get(p.peer_id)?.name ?? p.peer_id;
              return (
                <tr key={p.peer_id}>
                  <td>{peer}</td>
                  <td>
                    <input
                      type="number"
                      min={1}
                      max={9999}
                      aria-label={tr('exits.priority_of', { peer })}
                      value={Number.isNaN(p.metric) ? '' : p.metric}
                      onInput={(ev) => patch(p.peer_id, { metric: ev.currentTarget.valueAsNumber })}
                    />
                  </td>
                  <td>
                    <input
                      type="checkbox"
                      role="switch"
                      class="switch"
                      aria-label={tr('exits.enable', { peer })}
                      checked={p.enabled}
                      onChange={(ev) => patch(p.peer_id, { enabled: ev.currentTarget.checked })}
                    />
                  </td>
                  <td>
                    <IconButton label={tr('exits.remove', { peer })} onClick={() => setList(list.filter((x) => x !== p))}>
                      <Trash />
                    </IconButton>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <SwitchField
        label={tr('common.used_as_global_exit_automatically')}
        hint={tr('exits.when_on_devices_allowed_by_policy')}
        checked={auto}
        onChange={setAuto}
      />
    </FormDialog>
  );
}

// ---- 按网段指定 ----

function Routes({ adding, done }: { adding: boolean; done: () => void }) {
  const { can } = useSession();
  const q = useQuery<ExitRoute[]>(ROUTES);
  const exits = useExitNodes();
  const groups = useGroups();
  const [editing, setEditing] = useState<ExitRoute | null>(null);
  const edit = can('exit_routes', 'update');
  const via = (r: ExitRoute) =>
    r.via === 'direct' ? tr('common.direct') : (exits.map.get(r.via)?.name ?? tr('exits.deleted_exit_node'));
  return (
    <>
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('exits.split_rules')}
            rows={all}
            id={(r) => r.id}
            initialSort={{ id: 'name' }}
            search={(r) => `${r.name} ${r.networks.join(' ')} ${via(r)} ${r.groups.map(groups.name).join(' ')}`}
            searchLabel={tr('exits.search_name_ip_range_or_exit_node')}
            onRow={edit ? setEditing : undefined}
            dim={(r) => !r.enabled}
            empty={<Empty title={tr('exits.no_split_rules_yet')}>{tr('exits.for_example_send_some_ip_ranges')}</Empty>}
            columns={[
              enabledColumn<ExitRoute>({
                name: (r) => r.name,
                enabled: (r) => r.enabled,
                save: ({ id, ...r }, enabled) => ({ path: `${ROUTES}/${id}`, body: { ...r, enabled } }),
                refresh: [ROUTES],
                disabled: !edit,
              }),
              { id: 'name', title: tr('common.name'), sort: (r) => r.name, cell: (r) => <span class="strong">{r.name}</span> },
              {
                id: 'networks',
                title: tr('exits.destinations'),
                cell: (r) => (
                  <span class="lines addr-lines">
                    {r.networks.slice(0, 3).map((n) => (
                      <span key={n}>{n}</span>
                    ))}
                    {r.networks.length > 3 && <span class="muted">{tr('exits.ranges', { n: r.networks.length })}</span>}
                  </span>
                ),
              },
              { id: 'via', title: tr('exits.via'), sort: via, cell: via },
              {
                id: 'groups',
                title: tr('common.applies_to'),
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
                      can('exit_routes', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: r.name,
                            effect: tr('exits.these_ranges_will_use_the_global'),
                            path: `${ROUTES}/${r.id}`,
                            refresh: [ROUTES],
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
      <p class="hint">{tr('exits.split_rules_only_decide_where')}</p>
      {(adding || editing) && (
        <EditRoute
          key={editing?.id ?? 'new'}
          r={editing ?? undefined}
          onClose={() => {
            done();
            setEditing(null);
          }}
        />
      )}
    </>
  );
}

function EditRoute({ r, onClose }: { r?: ExitRoute; onClose: () => void }) {
  const { can } = useSession();
  const exits = useExitNodes();
  const groups = useGroups();
  const [name, setName] = useState(r?.name ?? '');
  const [text, setText] = useState((r?.networks ?? []).join('\n'));
  const [via, setVia] = useState(r?.via ?? '');
  const [gs, setGs] = useState(r?.groups ?? []);
  const networks = splitList(text);
  const bad = networks.find((n) => !isCidr(n));
  return (
    <FormDialog
      title={r ? tr('common.edit_2', { name: r.name }) : tr('exits.new_split_rule')}
      action={r ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={() =>
        !name.trim()
          ? tr('common.enter_a_name')
          : networks.length === 0
            ? tr('common.enter_at_least_one_ip_range')
            : bad
              ? tr('common.isnt_a_valid_ip_range_use_a_form', { bad })
              : !via
                ? tr('exits.choose_which_exit_node_to_use')
                : gs.length === 0
                  ? tr('common.choose_which_devices_this_applies')
                  : null
      }
      submit={async () => {
        const body = { name: name.trim(), enabled: r?.enabled ?? true, networks, via, groups: gs };
        await (r ? api('PUT', `${ROUTES}/${r.id}`, body) : api('POST', ROUTES, body));
        toast(r ? tr('common.saved') : tr('common.created', { name: body.name }));
        await invalidate(ROUTES);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus={!r}
        placeholder={tr('exits.for_example_streaming_via_hong_kong')}
      />
      <AreaField
        label={tr('exits.destinations')}
        hint={
          networks.length > 1 ? tr('exits.ip_ranges', { n: networks.length }) : tr('exits.public_ip_ranges_only_one_per_line')
        }
        rows={6}
        value={text}
        onChange={setText}
        placeholder={'8.8.8.0/24\n2001:4860::/32'}
      />
      <SelectField
        label={tr('exits.via')}
        value={via}
        onChange={setVia}
        placeholder={tr('common.select_an_exit_node')}
        options={[
          ...(exits.data ?? []).map((e) => ({ value: e.id, label: tr('exits.exit_node', { name: e.name }) })),
          { value: 'direct', label: tr('exits.direct_no_exit_node') },
        ]}
      />
      <PickField
        label={tr('common.applies_to')}
        items={groups.items}
        value={gs}
        onChange={setGs}
        placeholder={tr('common.select_groups')}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
    </FormDialog>
  );
}
