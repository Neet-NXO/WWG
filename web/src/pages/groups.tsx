import { useMemo, useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Group, NameserverGroup, Policy, Resource, SetupKey, User, Zone } from '../api/types.ts';
import { useGroups, usePeers, useSession } from '../session.tsx';
import { Button, Empty, Load, MenuButton, Page, toast } from '../ui/core.tsx';
import { FormDialog, PickField, TextField } from '../ui/form.tsx';
import { askDelete } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { useResources } from './resources.tsx';
import { listText, tr } from '../lib/i18n.ts';

const PATH = '/api/groups';

/** 每个用户组在哪些地方用到，删除前要知道。 */
function useUsage(): Map<string, string[]> {
  const { can } = useSession();
  const policies = useQuery<Policy[]>(can('policies') ? '/api/policies' : null);
  const keys = useQuery<SetupKey[]>(can('setup_keys') ? '/api/setup-keys' : null);
  const users = useQuery<User[]>(can('users') ? '/api/users' : null);
  const ns = useQuery<NameserverGroup[]>(can('nameservers') ? '/api/dns/nameservers' : null);
  const zones = useQuery<Zone[]>(can('dns') ? '/api/dns/zones' : null);
  return useMemo(() => {
    const out = new Map<string, string[]>();
    const add = (ids: Iterable<string>, where: string) => {
      for (const id of new Set(ids)) out.set(id, [...(out.get(id) ?? []), where]);
    };
    for (const p of policies.data ?? []) {
      add(
        p.rules.flatMap((r) => [...(r.sources ?? []), ...(r.destinations ?? [])].map((g) => g.id)),
        tr('groups.policy', { name: p.name }),
      );
    }
    for (const k of keys.data ?? []) if (k.valid) add(k.auto_groups, tr('groups.setup_key', { name: k.name }));
    for (const u of users.data ?? []) add(u.auto_groups, tr('groups.user', { name: u.name || u.email }));
    for (const n of ns.data ?? []) add(n.groups, tr('groups.dns_server', { name: n.name }));
    for (const z of zones.data ?? []) add(z.distribution_groups, tr('groups.custom_domain', { name: z.name }));
    return out;
  }, [policies.data, keys.data, users.data, ns.data, zones.data]);
}

export function Groups() {
  const { can } = useSession();
  const q = useGroups();
  const usage = useUsage();
  const [editing, setEditing] = useState<Group | 'new' | null>(null);
  const remove = (g: Group) =>
    void askDelete({
      name: g.name,
      effect: tr('groups.its_devices_and_resources_arent'),
      path: `${PATH}/${g.id}`,
      refresh: [PATH, '/api/peers'],
    });
  return (
    <Page
      title={tr('common.groups')}
      lead={tr('groups.group_devices_and_network_resources')}
      actions={
        can('groups', 'create') && (
          <Button kind="primary" onClick={() => setEditing('new')}>
            {tr('common.new_group')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.groups')}
            rows={all}
            id={(g) => g.id}
            initialSort={{ id: 'name' }}
            search={(g) => `${g.name} ${(g.peers ?? []).map((p) => p.name).join(' ')}`}
            searchLabel={tr('groups.search_groups_and_devices')}
            onRow={can('groups', 'update') ? (g) => g.name !== 'All' && setEditing(g) : undefined}
            empty={<Empty title={tr('groups.no_groups_yet')} />}
            columns={[
              { id: 'name', title: tr('common.name'), sort: (g) => g.name, cell: (g) => <span class="strong">{g.name}</span> },
              { id: 'peers', title: tr('common.devices'), num: true, sort: (g) => g.peers_count, cell: (g) => g.peers_count },
              {
                id: 'resources',
                title: tr('common.network_resources'),
                num: true,
                sort: (g) => g.resources_count,
                cell: (g) => g.resources_count,
              },
              {
                id: 'use',
                title: tr('groups.used_in'),
                wide: true,
                cell: (g) => {
                  const u = usage.get(g.id) ?? [];
                  if (u.length === 0) return <span class="muted">{tr('common.not_used')}</span>;
                  return (
                    <span title={u.join('\n')}>
                      {u.length > 2
                        ? tr('groups.and_more_in_total', { list: listText(u.slice(0, 2)), n: u.length })
                        : listText(u)}
                    </span>
                  );
                },
              },
              {
                id: 'from',
                title: tr('groups.origin'),
                wide: true,
                cell: (g) =>
                  g.name === 'All'
                    ? tr('groups.built_in')
                    : g.issued === 'jwt'
                      ? tr('groups.from_sign_in')
                      : tr('groups.created_by_hand'),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (g) =>
                  g.name !== 'All' && (
                    <MenuButton
                      items={[
                        can('groups', 'update') && { label: tr('common.edit'), run: () => setEditing(g) },
                        can('groups', 'delete') && { label: tr('common.delete'), danger: true, run: () => remove(g) },
                      ]}
                    />
                  ),
              },
            ]}
          />
        )}
      </Load>
      {editing && <EditGroup g={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
    </Page>
  );
}

function EditGroup({ g, onClose }: { g: Group | null; onClose: () => void }) {
  const peers = usePeers();
  const resources = useResources();
  const [name, setName] = useState(g?.name ?? '');
  const [members, setMembers] = useState((g?.peers ?? []).map((p) => p.id));
  const [res, setRes] = useState((g?.resources ?? []).map((r) => r.id));
  return (
    <FormDialog
      title={g ? tr('common.edit_2', { name: g.name }) : tr('common.new_group')}
      action={g ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={() => (!name.trim() ? tr('common.enter_a_name') : null)}
      submit={async () => {
        const kept = new Map((g?.resources ?? []).map((r) => [r.id, r]));
        const body = {
          name: name.trim(),
          peers: members,
          resources: res.map((id): Resource => kept.get(id) ?? { id, type: resources.map.get(id)!.type }),
        };
        await (g ? api('PUT', `${PATH}/${g.id}`, body) : api('POST', PATH, body));
        toast(g ? tr('common.saved') : tr('common.created', { name: body.name }));
        await invalidate(PATH, '/api/peers', '/api/networks');
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus={!g}
        hint={g?.issued === 'jwt' ? tr('groups.this_group_comes_from_an_external') : undefined}
      />
      <PickField
        label={tr('common.devices')}
        items={(peers.data ?? []).map((p) => ({ id: p.id, label: p.name, note: p.ip }))}
        value={members}
        onChange={setMembers}
        placeholder={tr('common.select_devices')}
      />
      {resources.items.length > 0 && (
        <PickField
          label={tr('common.network_resources')}
          items={resources.items}
          value={res}
          onChange={setRes}
          placeholder={tr('groups.select_resources')}
        />
      )}
    </FormDialog>
  );
}
