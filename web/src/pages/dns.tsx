import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { AccountSettings, DnsRecord, DnsSettings, NameserverGroup, Zone } from '../api/types.ts';
import { duration } from '../lib/format.ts';
import { isDomain, isIPv4, isIPv6, parseServer, serverText, splitList } from '../lib/net.ts';
import { navigate } from '../lib/router.ts';
import { createGroup, useGroups, useSession } from '../session.tsx';
import { Button, Empty, Load, MenuButton, Notice, Page, Section, Status, Tabs, Tags, toast } from '../ui/core.tsx';
import { AreaField, FormDialog, NumberField, PickField, SegmentedField, SwitchField, TextField } from '../ui/form.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { tr } from '../lib/i18n.ts';

const NS = '/api/dns/nameservers';
const ZONES = '/api/dns/zones';
const SETTINGS = '/api/dns/settings';

const leads: Record<string, string> = {
  servers: tr('dns.choose_the_dns_servers_devices_use'),
  zones: tr('dns.your_own_domains_and_records_each'),
  settings: tr('dns.wwg_manages_dns_on_devices_by'),
};

export function Dns({ tab = 'servers' }: { tab?: string }) {
  const { can } = useSession();
  const [adding, setAdding] = useState(false);
  const items = [
    can('nameservers') && { id: 'servers', label: tr('dns.dns_servers'), href: '/dns' },
    can('dns') && { id: 'zones', label: tr('dns.custom_domains'), href: '/dns/zones' },
    can('dns') && { id: 'settings', label: tr('dns.unmanaged_devices'), href: '/dns/settings' },
  ].filter((x) => !!x);
  const at = items.some((i) => i.id === tab) ? tab : (items[0]?.id ?? 'servers');
  const add = at === 'servers' ? can('nameservers', 'create') : at === 'zones' && can('dns', 'create');
  return (
    <Page
      title={tr('common.dns')}
      lead={leads[at]}
      actions={
        add && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {at === 'servers' ? tr('dns.add_dns_server') : tr('dns.new_domain')}
          </Button>
        )
      }
    >
      <Tabs items={items} current={at} />
      {at === 'servers' && <Servers adding={adding} done={() => setAdding(false)} />}
      {at === 'zones' && <Zones adding={adding} done={() => setAdding(false)} />}
      {at === 'settings' && <Unmanaged />}
    </Page>
  );
}

// ---- DNS 服务器 ----

function Servers({ adding, done }: { adding: boolean; done: () => void }) {
  const { can } = useSession();
  const q = useQuery<NameserverGroup[]>(NS);
  const groups = useGroups();
  const [editing, setEditing] = useState<NameserverGroup | null>(null);
  const edit = can('nameservers', 'update');
  return (
    <>
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('dns.dns_servers')}
            rows={all}
            id={(n) => n.id}
            initialSort={{ id: 'name' }}
            search={
              all.length > 8 ? (n) => `${n.name} ${n.domains.join(' ')} ${n.nameservers.map((x) => x.ip).join(' ')}` : undefined
            }
            searchLabel={tr('dns.search_name_domain_or_address')}
            onRow={edit ? setEditing : undefined}
            dim={(n) => !n.enabled}
            empty={<Empty title={tr('dns.no_dns_servers_yet')}>{tr('dns.devices_keep_using_their_own_system')}</Empty>}
            columns={[
              enabledColumn<NameserverGroup>({
                name: (n) => n.name,
                enabled: (n) => n.enabled,
                save: ({ id, ...n }, enabled) => ({ path: `${NS}/${id}`, body: { ...n, enabled } }),
                refresh: [NS],
                disabled: !edit,
              }),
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
              {
                id: 'domains',
                title: tr('dns.domains_resolved'),
                cell: (n) => (n.primary ? tr('dns.all_domains') : <Tags items={n.domains} />),
              },
              {
                id: 'ips',
                title: tr('dns.servers'),
                wide: true,
                cell: (n) => (
                  <span class="lines">
                    {n.nameservers.map((x) => (
                      <span key={x.ip} class="addr">
                        {x.ip}
                        {x.port !== 53 && tr('dns.port', { port: x.port })}
                      </span>
                    ))}
                  </span>
                ),
              },
              {
                id: 'groups',
                title: tr('common.applies_to'),
                wide: true,
                cell: (n) => <Tags items={n.groups.map(groups.name)} />,
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (n) => (
                  <MenuButton
                    items={[
                      edit && { label: tr('common.edit'), run: () => setEditing(n) },
                      can('nameservers', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: n.name,
                            effect: tr('dns.devices_will_use_the_remaining_dns'),
                            path: `${NS}/${n.id}`,
                            refresh: [NS],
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
        <EditServer
          key={editing?.id ?? 'new'}
          n={editing ?? undefined}
          onClose={() => {
            done();
            setEditing(null);
          }}
        />
      )}
    </>
  );
}

const presets: { name: string; ips: string[] }[] = [
  { name: tr('dns.alidns'), ips: ['223.5.5.5', '223.6.6.6'] },
  { name: tr('dns.dnspod'), ips: ['119.29.29.29'] },
  { name: 'Cloudflare', ips: ['1.1.1.1', '1.0.0.1'] },
  { name: 'Google', ips: ['8.8.8.8', '8.8.4.4'] },
  { name: 'Quad9', ips: ['9.9.9.9', '149.112.112.112'] },
];

function EditServer({ n, onClose }: { n?: NameserverGroup; onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [name, setName] = useState(n?.name ?? '');
  const [description, setDescription] = useState(n?.description ?? '');
  const [text, setText] = useState((n?.nameservers ?? []).map(serverText).join('\n'));
  const [scope, setScope] = useState<'all' | 'some'>(n && !n.primary ? 'some' : 'all');
  const [domains, setDomains] = useState((n?.domains ?? []).join('\n'));
  const [search, setSearch] = useState(n?.search_domains_enabled ?? false);
  const [gs, setGs] = useState(n?.groups ?? []);
  const servers = splitList(text);
  const list = splitList(domains);
  const validate = () => {
    if (!name.trim()) return tr('common.enter_a_name');
    if (name.trim().length > 40) return tr('common.the_name_can_have_at_most_40');
    if (servers.length === 0) return tr('dns.enter_at_least_one_server_address');
    if (servers.length > 3) return tr('dns.you_can_enter_up_to_3_servers');
    const bad = servers.find((s) => !parseServer(s));
    if (bad) return tr('dns.isnt_a_valid_address_use_a_form', { bad });
    if (scope === 'some') {
      if (list.length === 0) return tr('common.enter_at_least_one_domain');
      const d = list.find((x) => !isDomain(x) || x.startsWith('*.'));
      if (d) return tr('dns.isnt_a_valid_domain_example_com', { d });
    }
    if (gs.length === 0) return tr('common.choose_which_devices_this_applies');
    return null;
  };
  return (
    <FormDialog
      title={n ? tr('common.edit_2', { name: n.name }) : tr('dns.add_dns_server')}
      action={n ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={validate}
      submit={async () => {
        const body = {
          name: name.trim(),
          description: description.trim(),
          nameservers: servers.map((s) => parseServer(s)!),
          enabled: n?.enabled ?? true,
          groups: gs,
          primary: scope === 'all',
          domains: scope === 'all' ? [] : list,
          search_domains_enabled: scope === 'some' && search,
        };
        await (n ? api('PUT', `${NS}/${n.id}`, body) : api('POST', NS, body));
        toast(n ? tr('common.saved') : tr('common.added', { name: body.name }));
        await invalidate(NS);
      }}
    >
      {!n && (
        <div class="field">
          <span class="label">{tr('dns.common_public_servers')}</span>
          <div class="chips">
            {presets.map((p) => (
              <Button
                key={p.name}
                onClick={() => {
                  setText(p.ips.join('\n'));
                  if (!name || presets.some((x) => x.name === name)) setName(p.name);
                }}
              >
                {p.name}
              </Button>
            ))}
          </div>
        </div>
      )}
      <TextField label={tr('common.name')} value={name} onChange={setName} />
      <TextField label={tr('common.description')} value={description} onChange={setDescription} />
      <AreaField
        label={tr('dns.server_addresses')}
        hint={tr('dns.one_per_line_up_to_3_for_a_port')}
        value={text}
        onChange={setText}
      />
      <SegmentedField
        label={tr('dns.domains_resolved')}
        value={scope}
        onChange={setScope}
        options={[
          { value: 'all', label: tr('dns.all_domains') },
          { value: 'some', label: tr('dns.only_these') },
        ]}
      />
      {scope === 'some' && (
        <>
          <AreaField
            label={tr('common.domain')}
            hint={tr('dns.one_per_line_each_covers_all_its')}
            value={domains}
            onChange={setDomains}
            placeholder="corp.example.com"
          />
          <SwitchField
            label={tr('dns.use_as_search_domain')}
            hint={tr('dns.lets_people_type_only_the_first')}
            checked={search}
            onChange={setSearch}
          />
        </>
      )}
      <PickField
        label={tr('common.applies_to')}
        items={groups.items}
        value={gs}
        onChange={setGs}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
    </FormDialog>
  );
}

// ---- 自建域名 ----

function zoneBody({ id: _, records: __, ...z }: Zone, patch: Partial<Zone> = {}) {
  return { ...z, enabled: z.enabled ?? true, ...patch };
}

function Zones({ adding, done }: { adding: boolean; done: () => void }) {
  const { can } = useSession();
  const q = useQuery<Zone[]>(ZONES);
  const groups = useGroups();
  return (
    <>
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('dns.custom_domains')}
            rows={all}
            id={(z) => z.id}
            initialSort={{ id: 'domain' }}
            search={(z) => `${z.name} ${z.domain} ${z.records.map((r) => `${r.name} ${r.content}`).join(' ')}`}
            searchLabel={tr('dns.search_domains_and_records')}
            onRow={(z) => navigate(`/dns/zones/${z.id}`)}
            dim={(z) => z.enabled === false}
            empty={<Empty title={tr('dns.no_custom_domains_yet')}>{tr('dns.for_example_create_home_lan_and')}</Empty>}
            columns={[
              enabledColumn<Zone>({
                name: (z) => z.domain,
                enabled: (z) => z.enabled !== false,
                save: (z, enabled) => ({ path: `${ZONES}/${z.id}`, body: zoneBody(z, { enabled }) }),
                refresh: [ZONES],
                disabled: !can('dns', 'update'),
              }),
              {
                id: 'domain',
                title: tr('common.domain'),
                sort: (z) => z.domain,
                cell: (z) => (
                  <span class="two">
                    <span class="strong">{z.domain}</span>
                    {z.name !== z.domain && <small>{z.name}</small>}
                  </span>
                ),
              },
              {
                id: 'records',
                title: tr('dns.records'),
                num: true,
                sort: (z) => z.records.length,
                cell: (z) => z.records.length,
              },
              {
                id: 'groups',
                title: tr('common.applies_to'),
                cell: (z) => <Tags items={z.distribution_groups.map(groups.name)} />,
              },
              {
                id: 'search',
                title: tr('dns.search_domain'),
                wide: true,
                cell: (z) => (z.enable_search_domain ? tr('dns.yes') : tr('common.no')),
              },
            ]}
          />
        )}
      </Load>
      {adding && <EditZone onClose={done} />}
    </>
  );
}

export function ZonePage({ id }: { id: string }) {
  const { can } = useSession();
  const q = useQuery<Zone>(`${ZONES}/${id}`);
  const groups = useGroups();
  const [editing, setEditing] = useState(false);
  const [record, setRecord] = useState<DnsRecord | 'new' | null>(null);
  const edit = can('dns', 'update');
  return (
    <Page
      title={q.data?.domain ?? tr('dns.custom_domains')}
      back={{ href: '/dns/zones', label: tr('dns.custom_domains') }}
      actions={
        q.data && (
          <>
            {can('dns', 'create') && (
              <Button kind="primary" onClick={() => setRecord('new')}>
                {tr('dns.add_record')}
              </Button>
            )}
            <MenuButton
              items={[
                edit && { label: tr('common.edit'), run: () => setEditing(true) },
                can('dns', 'delete') && {
                  label: tr('common.delete'),
                  danger: true,
                  run: () =>
                    void askDelete({
                      name: q.data!.domain,
                      effect: tr('dns.its_records_are_deleted_too_and'),
                      path: `${ZONES}/${id}`,
                      refresh: [ZONES],
                      leave: '/dns/zones',
                    }),
                },
              ]}
            />
          </>
        )
      }
    >
      <Load q={q}>
        {(z) => (
          <>
            {z.enabled === false && <Notice>{tr('dns.this_domain_is_disabled_so_none_of')}</Notice>}
            <p class="facts-line">
              <Status tone={z.enabled === false ? 'off' : 'good'}>
                {z.enabled === false ? tr('dns.disabled') : tr('dns.active')}
              </Status>
              <span>
                {tr('common.distributed_to')} <Tags items={z.distribution_groups.map(groups.name)} />
              </span>
              {z.enable_search_domain && <span class="muted">{tr('dns.use_as_search_domain')}</span>}
            </p>
            <Table
              label={tr('dns.records')}
              rows={z.records}
              id={(r) => r.id}
              initialSort={{ id: 'name' }}
              search={z.records.length > 8 ? (r) => `${r.name} ${r.content}` : undefined}
              searchLabel={tr('dns.search_name_or_value')}
              onRow={edit ? setRecord : undefined}
              empty={
                <Empty title={tr('dns.no_records_yet')}>
                  {tr('dns.for_example_point_nas_at_192_168_1', { domain: z.domain })}
                </Empty>
              }
              columns={[
                { id: 'name', title: tr('common.name'), sort: (r) => r.name, cell: (r) => <span class="strong">{r.name}</span> },
                { id: 'type', title: tr('common.type'), sort: (r) => r.type, cell: (r) => r.type },
                {
                  id: 'content',
                  title: tr('common.points_to'),
                  sort: (r) => r.content,
                  cell: (r) => <span class="addr">{r.content}</span>,
                },
                { id: 'ttl', title: tr('dns.ttl'), num: true, wide: true, sort: (r) => r.ttl, cell: (r) => duration(r.ttl) },
                {
                  id: 'menu',
                  title: '',
                  class: 'tight',
                  cell: (r) => (
                    <MenuButton
                      items={[
                        edit && { label: tr('common.edit'), run: () => setRecord(r) },
                        can('dns', 'delete') && {
                          label: tr('common.delete'),
                          danger: true,
                          run: () =>
                            void askDelete({
                              name: r.name,
                              effect: tr('dns.this_name_will_no_longer_resolve'),
                              path: `${ZONES}/${id}/records/${r.id}`,
                              refresh: [ZONES],
                            }),
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
            {editing && <EditZone z={z} onClose={() => setEditing(false)} />}
            {record && <EditRecord z={z} r={record === 'new' ? undefined : record} onClose={() => setRecord(null)} />}
          </>
        )}
      </Load>
    </Page>
  );
}

function EditZone({ z, onClose }: { z?: Zone; onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [domain, setDomain] = useState(z?.domain ?? '');
  const [name, setName] = useState(z && z.name !== z.domain ? z.name : '');
  const [search, setSearch] = useState(z?.enable_search_domain ?? false);
  const [gs, setGs] = useState(z?.distribution_groups ?? []);
  const d = domain.trim().toLowerCase();
  return (
    <FormDialog
      title={z ? tr('dns.edit', { domain: z.domain }) : tr('dns.new_domain')}
      action={z ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={() =>
        !isDomain(d) || !d.includes('.') || d.startsWith('*.')
          ? tr('dns.write_the_domain_like_home_lan')
          : gs.length === 0
            ? tr('common.choose_which_devices_this_applies')
            : null
      }
      submit={async () => {
        const body = {
          name: name.trim() || d,
          domain: d,
          enabled: z?.enabled ?? true,
          enable_search_domain: search,
          distribution_groups: gs,
        };
        const made = await (z ? api<Zone>('PUT', `${ZONES}/${z.id}`, body) : api<Zone>('POST', ZONES, body));
        toast(z ? tr('common.saved') : tr('dns.created', { d }));
        await invalidate(ZONES);
        if (!z) navigate(`/dns/zones/${made.id}`);
      }}
    >
      <TextField
        label={tr('common.domain')}
        value={domain}
        onChange={setDomain}
        autofocus={!z}
        placeholder="home.lan"
        hint={z ? tr('dns.if_you_change_it_existing_records') : undefined}
      />
      <TextField label={tr('dns.label')} value={name} onChange={setName} placeholder={tr('dns.optional')} />
      <SwitchField
        label={tr('dns.use_as_search_domain')}
        hint={tr('dns.lets_people_type_only_the_first_2', { domain: d || 'home.lan' })}
        checked={search}
        onChange={setSearch}
      />
      <PickField
        label={tr('common.applies_to')}
        items={groups.items}
        value={gs}
        onChange={setGs}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
    </FormDialog>
  );
}

function EditRecord({ z, r, onClose }: { z: Zone; r?: DnsRecord; onClose: () => void }) {
  const suffix = `.${z.domain}`;
  const [host, setHost] = useState(
    !r ? '' : r.name === z.domain ? '@' : r.name.endsWith(suffix) ? r.name.slice(0, -suffix.length) : r.name,
  );
  const [type, setType] = useState<DnsRecord['type']>(r?.type ?? 'A');
  const [content, setContent] = useState(r?.content ?? '');
  const [ttl, setTtl] = useState(r?.ttl ?? 300);
  const h = host.trim().toLowerCase();
  const name = h === '@' || h === '' ? z.domain : h === z.domain || h.endsWith(suffix) ? h : h + suffix;
  const c = content.trim();
  return (
    <FormDialog
      title={r ? tr('common.edit_2', { name: r.name }) : tr('dns.add_record')}
      action={r ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() =>
        !isDomain(name)
          ? tr('dns.use_only_letters_digits_hyphens_and')
          : type === 'A' && !isIPv4(c)
            ? tr('dns.enter_an_ipv4_address_such_as_192')
            : type === 'AAAA' && !isIPv6(c)
              ? tr('dns.enter_an_ipv6_address_such_as_2001')
              : type === 'CNAME' && (!isDomain(c) || !c.includes('.'))
                ? tr('dns.enter_a_full_domain_name')
                : !(ttl >= 0)
                  ? tr('dns.the_ttl_must_be_0_or_more_seconds')
                  : null
      }
      submit={async () => {
        const body = { name, type, content: c, ttl: Math.round(ttl) };
        const path = `${ZONES}/${z.id}/records`;
        await (r ? api('PUT', `${path}/${r.id}`, body) : api('POST', path, body));
        toast(r ? tr('common.saved') : tr('common.added', { name }));
        await invalidate(ZONES);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={host}
        onChange={setHost}
        autofocus={!r}
        placeholder="nas"
        hint={tr('dns.the_full_name_is_use_for_the_domain', { name })}
      />
      <SegmentedField
        label={tr('common.type')}
        value={type}
        onChange={setType}
        options={[
          { value: 'A', label: 'A', hint: tr('dns.points_to_an_ipv4_address') },
          { value: 'AAAA', label: 'AAAA', hint: tr('dns.points_to_an_ipv6_address') },
          { value: 'CNAME', label: 'CNAME', hint: tr('dns.points_to_another_domain') },
        ]}
      />
      <TextField
        label={tr('common.points_to')}
        value={content}
        onChange={setContent}
        placeholder={type === 'A' ? '192.168.1.10' : type === 'AAAA' ? '2001:db8::10' : 'server.example.com'}
      />
      <NumberField label={tr('dns.ttl_2')} unit={tr('dns.seconds')} value={ttl} onChange={setTtl} min={0} />
    </FormDialog>
  );
}

// ---- 不接管 DNS 的设备 ----

function Unmanaged() {
  const { can } = useSession();
  const q = useQuery<DnsSettings>(SETTINGS);
  const account = useQuery<{ settings: AccountSettings }[]>(can('accounts') ? '/api/accounts' : null);
  const groups = useGroups();
  const save = async (ids: string[]) => {
    try {
      await api('PUT', SETTINGS, { disabled_management_groups: ids });
      toast(tr('common.saved'));
    } catch (e) {
      toast(errorText(e), 'bad');
    }
    await invalidate(SETTINGS);
  };
  const domain = account.data?.[0]?.settings.dns_domain;
  return (
    <Section title={tr('dns.groups_with_unmanaged_dns')} lead={tr('dns.devices_in_these_groups_keep_their')}>
      <Load q={q}>
        {(s) =>
          can('dns', 'update') ? (
            <div class="narrow">
              <PickField
                label={tr('common.groups')}
                items={groups.items}
                value={s.disabled_management_groups}
                onChange={(v) => void save(v)}
                placeholder={tr('dns.none_dns_is_managed_on_every_device')}
              />
            </div>
          ) : (
            <Tags items={s.disabled_management_groups.map(groups.name)} none={tr('dns.none_dns_is_managed_on_every_device')} />
          )
        }
      </Load>
      {domain && <p class="hint">{tr('dns.full_peer_names_end_with_you_can', { domain })}</p>}
    </Section>
  );
}
