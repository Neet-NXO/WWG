import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Network, NetworkResource, NetworkRouter, Policy, Resource } from '../api/types.ts';
import { isCidr, isDomain, isIP } from '../lib/net.ts';
import { navigate } from '../lib/router.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import { Button, Empty, Load, MenuButton, Notice, Page, Section, Status, Tags, toast } from '../ui/core.tsx';
import { FormDialog, NumberField, PickField, SegmentedField, SwitchField, TextField } from '../ui/form.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { EditPolicy, RuleSummary, useResourceName } from './policies.tsx';
import { resourceTypes } from './resources.tsx';
import { listText, tr } from '../lib/i18n.ts';

const PATH = '/api/networks';

export function Networks() {
  const { can } = useSession();
  const q = useQuery<Network[]>(PATH);
  const [editing, setEditing] = useState<Network | 'new' | null>(null);
  return (
    <Page
      title={tr('common.private_networks')}
      lead={tr('networks.reach_machines_that_cant_run_wwg')}
      actions={
        can('networks', 'create') && (
          <Button kind="primary" onClick={() => setEditing('new')}>
            {tr('networks.new_private_network')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.private_networks')}
            rows={all}
            id={(n) => n.id}
            initialSort={{ id: 'name' }}
            search={(n) => `${n.name} ${n.description ?? ''}`}
            searchLabel={tr('common.search_names')}
            onRow={(n) => navigate(`/networks/${n.id}`)}
            empty={
              <Empty title={tr('networks.no_private_networks_yet')}>{tr('networks.one_for_each_place_for_example_home')}</Empty>
            }
            columns={[
              {
                id: 'name',
                title: tr('common.name'),
                sort: (n) => n.name,
                cell: (n) => (
                  <span class="two">
                    <span class="strong">{n.name}</span>
                    {n.description && <small>{n.description}</small>}
                  </span>
                ),
              },
              { id: 'state', title: tr('common.status'), cell: (n) => <NetworkState n={n} /> },
              {
                id: 'resources',
                title: tr('networks.resources'),
                num: true,
                sort: (n) => n.resources.length,
                cell: (n) => n.resources.length,
              },
              {
                id: 'routers',
                title: tr('common.routing_devices'),
                num: true,
                wide: true,
                sort: (n) => n.routing_peers_count,
                cell: (n) => n.routing_peers_count,
              },
              {
                id: 'policies',
                title: tr('common.access_policies'),
                num: true,
                wide: true,
                sort: (n) => n.policies.length,
                cell: (n) => n.policies.length,
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (n) => (
                  <MenuButton
                    items={[
                      can('networks', 'update') && { label: tr('networks.edit_name_and_description'), run: () => setEditing(n) },
                      can('networks', 'delete') && { label: tr('common.delete'), danger: true, run: () => void removeNetwork(n) },
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Load>
      {editing && <EditNetwork n={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
    </Page>
  );
}

/** 从新建到能用要三步，差哪一步就说哪一步。 */
function NetworkState({ n }: { n: Network }) {
  if (n.routing_peers_count === 0) return <Status tone="warn">{tr('networks.no_routing_device')}</Status>;
  if (n.resources.length === 0) return <Status tone="warn">{tr('networks.no_resources')}</Status>;
  if (n.policies.length === 0) return <Status tone="warn">{tr('networks.no_access_policy')}</Status>;
  return <Status tone="good">{tr('networks.reachable')}</Status>;
}

function removeNetwork(n: Network, leave?: string) {
  return askDelete({
    name: n.name,
    effect: tr('networks.its_resources_and_routing_settings'),
    path: `${PATH}/${n.id}`,
    refresh: [PATH, '/api/policies', '/api/groups'],
    leave,
  });
}

function EditNetwork({ n, onClose }: { n?: Network; onClose: () => void }) {
  const [name, setName] = useState(n?.name ?? '');
  const [description, setDescription] = useState(n?.description ?? '');
  return (
    <FormDialog
      title={n ? tr('common.edit_2', { name: n.name }) : tr('networks.new_private_network')}
      action={n ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={() => (name.trim() ? null : tr('common.enter_a_name'))}
      submit={async () => {
        const body = { name: name.trim(), description: description.trim() };
        const made = await (n ? api<Network>('PUT', `${PATH}/${n.id}`, body) : api<Network>('POST', PATH, body));
        toast(n ? tr('common.saved') : tr('common.created', { name: body.name }));
        await invalidate(PATH);
        if (!n) navigate(`/networks/${made.id}`);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus
        placeholder={tr('networks.for_example_home')}
      />
      <TextField label={tr('common.description')} value={description} onChange={setDescription} />
    </FormDialog>
  );
}

// ---- 一处内网 ----

export function NetworkPage({ id }: { id: string }) {
  const { can } = useSession();
  const net = useQuery<Network>(`${PATH}/${id}`);
  const resources = useQuery<NetworkResource[]>(`${PATH}/${id}/resources`);
  const routers = useQuery<NetworkRouter[]>(`${PATH}/${id}/routers`);
  const policies = useQuery<Policy[]>(can('policies') ? '/api/policies' : null);
  const groups = useGroups();
  const peers = usePeers();
  const nameOf = useResourceName();
  const [editing, setEditing] = useState(false);
  const [resource, setResource] = useState<NetworkResource | 'new' | null>(null);
  const [router, setRouter] = useState<NetworkRouter | 'new' | null>(null);
  const [allow, setAllow] = useState<{ resource: Resource; name: string } | null>(null);
  const edit = can('networks', 'update');

  const policiesOf = (r: NetworkResource) =>
    (policies.data ?? []).filter(
      (p) =>
        p.enabled &&
        p.rules.some(
          (x) => x.destinationResource?.id === r.id || (x.destinations ?? []).some((g) => r.groups.some((rg) => rg.id === g.id)),
        ),
    );
  const routerName = (r: NetworkRouter) =>
    r.peer ? (peers.map.get(r.peer)?.name ?? tr('common.deleted_device')) : listText((r.peer_groups ?? []).map(groups.name));

  return (
    <Page
      title={net.data?.name ?? tr('common.private_networks')}
      lead={net.data?.description}
      back={{ href: '/networks', label: tr('common.private_networks') }}
      actions={
        net.data && (
          <MenuButton
            items={[
              edit && { label: tr('networks.edit_name_and_description'), run: () => setEditing(true) },
              can('networks', 'delete') && {
                label: tr('common.delete'),
                danger: true,
                run: () => void removeNetwork(net.data!, '/networks'),
              },
            ]}
          />
        )
      }
    >
      <Load q={net}>
        {(n) => (
          <>
            {routers.data?.length === 0 && resources.data && resources.data.length > 0 && (
              <Notice kind="warn">{tr('networks.theres_no_routing_device_yet_so_the')}</Notice>
            )}
            <Section
              title={tr('networks.resources')}
              lead={tr('networks.hosts_ip_ranges_or_domains_that_can')}
              actions={
                can('networks', 'create') && <Button onClick={() => setResource('new')}>{tr('networks.add_resource')}</Button>
              }
            >
              <Load q={resources}>
                {(all) => (
                  <Table
                    label={tr('networks.resources')}
                    rows={all}
                    id={(r) => r.id}
                    initialSort={{ id: 'name' }}
                    search={all.length > 8 ? (r) => `${r.name} ${r.address} ${r.groups.map((g) => g.name).join(' ')}` : undefined}
                    searchLabel={tr('networks.search_name_or_address')}
                    onRow={edit ? setResource : undefined}
                    dim={(r) => !r.enabled}
                    empty={
                      <Empty title={tr('networks.no_resources_yet')}>{tr('networks.start_by_adding_a_host_or_an_ip')}</Empty>
                    }
                    columns={[
                      enabledColumn<NetworkResource>({
                        name: (r) => r.name,
                        enabled: (r) => r.enabled,
                        save: (r, enabled) => ({ path: `${PATH}/${n.id}/resources/${r.id}`, body: resourceBody(r, { enabled }) }),
                        refresh: [PATH],
                        disabled: !edit,
                      }),
                      {
                        id: 'name',
                        title: tr('common.name'),
                        sort: (r) => r.name,
                        cell: (r) => (
                          <span class="two">
                            <span class="strong">{r.name}</span>
                            {r.description && <small>{r.description}</small>}
                          </span>
                        ),
                      },
                      {
                        id: 'address',
                        title: tr('common.address'),
                        sort: (r) => r.address,
                        cell: (r) => (
                          <span class="two">
                            <span class="addr">{r.address}</span>
                            <small>{resourceTypes[r.type]}</small>
                          </span>
                        ),
                      },
                      {
                        id: 'groups',
                        title: tr('common.groups'),
                        wide: true,
                        cell: (r) => <Tags items={r.groups.map((g) => g.name)} />,
                      },
                      {
                        id: 'policies',
                        title: tr('networks.allowed_by'),
                        wide: true,
                        cell: (r) => {
                          const list = policiesOf(r);
                          if (list.length || !can('policies', 'create'))
                            return <Tags items={list.map((p) => p.name)} none={tr('networks.none_unreachable')} />;
                          return (
                            <Button onClick={() => setAllow({ resource: { id: r.id, type: r.type }, name: r.name })}>
                              {tr('networks.allow_access')}
                            </Button>
                          );
                        },
                      },
                      {
                        id: 'menu',
                        title: '',
                        class: 'tight',
                        cell: (r) => (
                          <MenuButton
                            items={[
                              edit && { label: tr('common.edit'), run: () => setResource(r) },
                              can('policies', 'create') && {
                                label: tr('common.new_access_policy'),
                                run: () => setAllow({ resource: { id: r.id, type: r.type }, name: r.name }),
                              },
                              can('networks', 'delete') && {
                                label: tr('common.delete'),
                                danger: true,
                                run: () =>
                                  void askDelete({
                                    name: r.name,
                                    effect: tr('networks.access_to_it_through_the_tunnel'),
                                    path: `${PATH}/${n.id}/resources/${r.id}`,
                                    refresh: [PATH, '/api/policies', '/api/groups'],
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
            <Section
              title={tr('common.routing_devices')}
              lead={tr('networks.they_carry_traffic_into_this')}
              actions={
                can('networks', 'create') && <Button onClick={() => setRouter('new')}>{tr('networks.add_routing_device')}</Button>
              }
            >
              <Load q={routers}>
                {(all) => (
                  <Table
                    label={tr('common.routing_devices')}
                    rows={all}
                    id={(r) => r.id}
                    initialSort={{ id: 'metric' }}
                    onRow={edit ? setRouter : undefined}
                    dim={(r) => !r.enabled}
                    empty={
                      <Empty title={tr('networks.no_routing_devices_yet')}>
                        {tr('networks.pick_a_machine_in_this_network_that')}
                      </Empty>
                    }
                    columns={[
                      enabledColumn<NetworkRouter>({
                        name: routerName,
                        enabled: (r) => r.enabled,
                        save: (r, enabled) => ({ path: `${PATH}/${n.id}/routers/${r.id}`, body: { ...routerBody(r), enabled } }),
                        refresh: [PATH],
                        disabled: !edit,
                      }),
                      {
                        id: 'name',
                        title: tr('common.device'),
                        cell: (r) => (
                          <span class="two">
                            <span class="strong">{routerName(r)}</span>
                            <small>{r.peer ? tr('common.one_device') : tr('networks.every_device_in_the_group')}</small>
                          </span>
                        ),
                      },
                      {
                        id: 'online',
                        title: tr('common.status'),
                        cell: (r) => {
                          const list = r.peer
                            ? [peers.map.get(r.peer)].filter((p) => !!p)
                            : (peers.data ?? []).filter((p) => p.groups.some((g) => r.peer_groups?.includes(g.id)));
                          const up = list.filter((p) => p.connected).length;
                          return r.peer ? (
                            <Status tone={up ? 'good' : 'off'}>{up ? tr('common.online') : tr('common.offline')}</Status>
                          ) : (
                            <Status tone={up ? 'good' : 'off'}>{tr('networks.of_online', { up, length: list.length })}</Status>
                          );
                        },
                      },
                      { id: 'metric', title: tr('common.priority'), num: true, sort: (r) => r.metric, cell: (r) => r.metric },
                      {
                        id: 'nat',
                        title: tr('common.nat'),
                        wide: true,
                        cell: (r) => (r.masquerade ? tr('networks.on') : tr('networks.off')),
                      },
                      {
                        id: 'menu',
                        title: '',
                        class: 'tight',
                        cell: (r) => (
                          <MenuButton
                            items={[
                              edit && { label: tr('common.edit'), run: () => setRouter(r) },
                              can('networks', 'delete') && {
                                label: tr('common.remove'),
                                danger: true,
                                run: () =>
                                  void askDelete({
                                    verb: 'remove',
                                    name: routerName(r),
                                    effect: tr('networks.it_no_longer_forwards_for_this'),
                                    path: `${PATH}/${n.id}/routers/${r.id}`,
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
            </Section>
            {can('policies') && (
              <Section title={tr('networks.related_access_policies')}>
                <Load q={policies}>
                  {(all) => {
                    const list = all.filter((p) => n.policies.includes(p.id!));
                    if (list.length === 0) return <Empty title={tr('networks.no_policy_allows_these_resources')} />;
                    return (
                      <Table
                        label={tr('networks.related_access_policies')}
                        rows={list}
                        id={(p) => p.id!}
                        onRow={(p) => navigate(`/policies?edit=${p.id}`)}
                        dim={(p) => !p.enabled}
                        empty={null}
                        columns={[
                          { id: 'name', title: tr('common.name'), cell: (p) => <span class="strong">{p.name}</span> },
                          {
                            id: 'rules',
                            title: tr('common.rules'),
                            cell: (p) => (
                              <span class="rules">
                                {p.rules.map((r, i) => (
                                  <RuleSummary key={r.id ?? i} r={r} name={nameOf} />
                                ))}
                              </span>
                            ),
                          },
                        ]}
                      />
                    );
                  }}
                </Load>
              </Section>
            )}
            {editing && <EditNetwork n={n} onClose={() => setEditing(false)} />}
            {resource && (
              <EditResource
                network={n}
                r={resource === 'new' ? undefined : resource}
                onClose={() => setResource(null)}
                onMade={(r) => can('policies', 'create') && setAllow({ resource: { id: r.id, type: r.type }, name: r.name })}
              />
            )}
            {router && <EditRouter network={n} r={router === 'new' ? undefined : router} onClose={() => setRouter(null)} />}
            {allow && <EditPolicy target={allow} onClose={() => setAllow(null)} />}
          </>
        )}
      </Load>
    </Page>
  );
}

function resourceBody(r: NetworkResource, patch: Partial<NetworkResource> = {}) {
  const v = { ...r, ...patch };
  return {
    name: v.name,
    description: v.description ?? '',
    address: v.address,
    enabled: v.enabled,
    groups: v.groups.map((g) => g.id),
  };
}

function routerBody(r: NetworkRouter) {
  return {
    ...(r.peer ? { peer: r.peer } : { peer_groups: r.peer_groups ?? [] }),
    metric: r.metric,
    masquerade: r.masquerade,
    enabled: r.enabled,
  };
}

function EditResource({
  network,
  r,
  onClose,
  onMade,
}: {
  network: Network;
  r?: NetworkResource;
  onClose: () => void;
  onMade: (r: NetworkResource) => void;
}) {
  const { can } = useSession();
  const groups = useGroups();
  const [name, setName] = useState(r?.name ?? '');
  const [description, setDescription] = useState(r?.description ?? '');
  const [address, setAddress] = useState(r?.address ?? '');
  const [gs, setGs] = useState(r?.groups.map((g) => g.id) ?? []);
  const a = address.trim();
  const kind = isIP(a)
    ? tr('networks.treated_as_a_host')
    : isCidr(a)
      ? tr('networks.treated_as_an_ip_range')
      : isDomain(a) && a.includes('.')
        ? tr('networks.treated_as_a_domain')
        : null;
  return (
    <FormDialog
      title={r ? tr('common.edit_2', { name: r.name }) : tr('networks.add_a_resource_to', { name: network.name })}
      action={r ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() =>
        !name.trim() ? tr('common.enter_a_name') : !kind ? tr('networks.write_the_address_like_192_168_1_10') : null
      }
      submit={async () => {
        const body = { name: name.trim(), description: description.trim(), address: a, enabled: r?.enabled ?? true, groups: gs };
        const path = `${PATH}/${network.id}/resources`;
        const made = await (r ? api<NetworkResource>('PUT', `${path}/${r.id}`, body) : api<NetworkResource>('POST', path, body));
        toast(r ? tr('common.saved') : tr('networks.added_now_choose_who_can_reach_it', { name: body.name }));
        await invalidate(PATH, '/api/groups');
        if (!r) onMade(made);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus={!r}
        placeholder={tr('networks.for_example_synology_nas')}
      />
      <TextField
        label={tr('common.address')}
        value={address}
        onChange={setAddress}
        placeholder="192.168.1.10"
        hint={kind ?? tr('networks.an_ip_an_ip_range_or_a_domain')}
      />
      <TextField label={tr('common.description')} value={description} onChange={setDescription} />
      <PickField
        label={tr('common.groups')}
        hint={tr('networks.optional_once_its_in_a_group')}
        items={groups.items}
        value={gs}
        onChange={setGs}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
    </FormDialog>
  );
}

function EditRouter({ network, r, onClose }: { network: Network; r?: NetworkRouter; onClose: () => void }) {
  const groups = useGroups();
  const peers = usePeers();
  const [kind, setKind] = useState<'peer' | 'groups'>(r && !r.peer ? 'groups' : 'peer');
  const [peer, setPeer] = useState(r?.peer ?? '');
  const [gs, setGs] = useState(r?.peer_groups ?? []);
  const [metric, setMetric] = useState(r?.metric ?? 100);
  const [masquerade, setMasquerade] = useState(r?.masquerade ?? true);
  return (
    <FormDialog
      title={r ? tr('networks.edit_routing_device') : tr('networks.add_a_routing_device_to', { name: network.name })}
      action={r ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() =>
        (kind === 'peer' ? !peer : gs.length === 0)
          ? tr('networks.choose_a_device')
          : !(metric >= 1 && metric <= 9999)
            ? tr('common.the_priority_must_be_between_1_and')
            : null
      }
      submit={async () => {
        const body = {
          ...(kind === 'peer' ? { peer } : { peer_groups: gs }),
          metric: Math.round(metric),
          masquerade,
          enabled: r?.enabled ?? true,
        };
        const path = `${PATH}/${network.id}/routers`;
        await (r ? api('PUT', `${path}/${r.id}`, body) : api('POST', path, body));
        toast(r ? tr('common.saved') : tr('networks.routing_device_added'));
        await invalidate(PATH);
      }}
    >
      <SegmentedField
        label={tr('common.forwarded_by')}
        value={kind}
        onChange={setKind}
        options={[
          { value: 'peer', label: tr('common.one_device') },
          { value: 'groups', label: tr('common.devices_in_groups') },
        ]}
      />
      {kind === 'peer' ? (
        <PickField
          label={tr('common.device')}
          multiple={false}
          items={(peers.data ?? []).map((p) => ({ id: p.id, label: p.name, note: p.ip }))}
          value={peer ? [peer] : []}
          onChange={(v) => setPeer(v[0] ?? '')}
          placeholder={tr('common.select_a_device')}
        />
      ) : (
        <PickField
          label={tr('common.groups')}
          items={groups.items}
          value={gs}
          onChange={setGs}
          placeholder={tr('common.select_groups')}
        />
      )}
      <NumberField
        label={tr('common.priority')}
        hint={tr('common.lower_numbers_go_first_1_to_9999')}
        value={metric}
        onChange={setMetric}
        min={1}
        max={9999}
      />
      <SwitchField
        label={tr('common.nat')}
        hint={tr('networks.when_on_machines_in_the_network_see')}
        checked={masquerade}
        onChange={setMasquerade}
      />
    </FormDialog>
  );
}
