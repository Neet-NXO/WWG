import { useMemo, useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Checks, Policy, PostureCheck } from '../api/types.ts';
import { isCidr, splitList } from '../lib/net.ts';
import { hasPrivateKey, splitCas } from '../lib/pem.ts';
import { useSession } from '../session.tsx';
import { Button, type Children, Empty, IconButton, Load, MenuButton, Page, Section, Tags, toast } from '../ui/core.tsx';
import { countryName, useCountries } from '../ui/countries.tsx';
import { Part } from '../ui/fold.tsx';
import { AreaField, FormDialog, PickField, SegmentedField, SwitchField, TextField } from '../ui/form.tsx';
import { GeoData, NeedsGeo } from '../ui/geo.tsx';
import { Trash } from '../ui/icons.tsx';
import { askDelete } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { listText, rich, tr } from '../lib/i18n.ts';

const PATH = '/api/posture-checks';

type Os = keyof NonNullable<Checks['os_version_check']>;
const systems: { id: Os; label: string; kernel: boolean }[] = [
  { id: 'linux', label: tr('posture.linux_kernel'), kernel: true },
  { id: 'windows', label: tr('posture.windows_kernel'), kernel: true },
  { id: 'darwin', label: 'macOS', kernel: false },
  { id: 'ios', label: 'iOS', kernel: false },
  { id: 'android', label: tr('posture.android'), kernel: false },
];

/** 用几句话说明一项合规检查要求什么。 */
export function describeChecks(c: Checks): string[] {
  const out: string[] = [];
  if (c.nb_version_check) out.push(tr('posture.or_newer', { label: 'WWG', version: c.nb_version_check.min_version }));
  for (const s of systems) {
    const v = c.os_version_check?.[s.id];
    if (v)
      out.push(tr('posture.or_newer_2', { label: s.label, version: 'min_version' in v ? v.min_version : v.min_kernel_version }));
  }
  const geo = c.geo_location_check;
  if (geo) {
    const names = geo.locations.map((l) => countryName(l.country_code) + (l.city_name ? ` ${l.city_name}` : ''));
    out.push(
      geo.action === 'allow' ? tr('posture.only_in', { list: listText(names) }) : tr('posture.not_in', { list: listText(names) }),
    );
  }
  const net = c.peer_network_range_check;
  if (net)
    out.push(
      net.action === 'allow'
        ? tr('posture.only_on', { list: listText(net.ranges) })
        : tr('posture.not_on', { list: listText(net.ranges) }),
    );
  if (c.process_check) out.push(tr('posture.required_programs_running', { n: c.process_check.processes.length }));
  if (c.certificate_check)
    out.push(tr('posture.certificate_from_given_authorities', { n: c.certificate_check.ca_certificates.length }));
  return out;
}

export function PostureChecks() {
  const { can, has } = useSession();
  const q = useQuery<PostureCheck[]>(PATH);
  const policies = useQuery<Policy[]>(can('policies') ? '/api/policies' : null);
  const [editing, setEditing] = useState<PostureCheck | 'new' | null>(null);
  const usedBy = (c: PostureCheck) =>
    (policies.data ?? []).filter((p) => p.source_posture_checks?.includes(c.id)).map((p) => p.name);
  return (
    <Page
      title={tr('common.posture_checks')}
      lead={tr('posture.conditions_a_device_must_meet_added')}
      actions={
        can('posture_checks', 'create') && (
          <Button kind="primary" onClick={() => setEditing('new')}>
            {tr('posture.new_posture_check')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.posture_checks')}
            rows={all}
            id={(c) => c.id}
            initialSort={{ id: 'name' }}
            search={(c) => `${c.name} ${c.description ?? ''} ${describeChecks(c.checks).join(' ')}`}
            searchLabel={tr('posture.search_name_or_requirement')}
            onRow={can('posture_checks', 'update') ? setEditing : undefined}
            empty={<Empty title={tr('posture.no_posture_checks_yet')}>{tr('posture.for_example_let_only_devices_with_a')}</Empty>}
            columns={[
              {
                id: 'name',
                title: tr('common.name'),
                sort: (c) => c.name,
                cell: (c) => (
                  <span class="two">
                    <span class="strong">{c.name}</span>
                    {c.description && <small>{c.description}</small>}
                  </span>
                ),
              },
              {
                id: 'checks',
                title: tr('posture.requires'),
                cell: (c) => (
                  <span class="lines">
                    {describeChecks(c.checks).map((x) => (
                      <span key={x}>{x}</span>
                    ))}
                  </span>
                ),
              },
              {
                id: 'used',
                title: tr('posture.used_in_policies'),
                wide: true,
                cell: (c) => <Tags items={usedBy(c)} none={tr('common.not_used')} />,
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (c) => (
                  <MenuButton
                    items={[
                      can('posture_checks', 'update') && { label: tr('common.edit'), run: () => setEditing(c) },
                      can('posture_checks', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: c.name,
                            effect: tr('posture.change_the_policies_that_use_it'),
                            path: `${PATH}/${c.id}`,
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
      {has('geo_check') && (
        <Section title={tr('geo.location_database')} lead={tr('geo.tells_the_controller_which_country')}>
          <GeoData canUpdate={can('posture_checks', 'create')} />
        </Section>
      )}
      {editing && (
        <EditCheck
          key={editing === 'new' ? 'new' : editing.id}
          c={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </Page>
  );
}

interface Place {
  country: string;
  /** 空的表示整个国家。 */
  cities: string[];
}
interface Program {
  key: number;
  linux: string;
  mac: string;
  windows: string;
}
let nextKey = 0;

function EditCheck({ c, onClose }: { c?: PostureCheck; onClose: () => void }) {
  const { has } = useSession();
  const was = c?.checks ?? {};
  const [name, setName] = useState(c?.name ?? '');
  const [description, setDescription] = useState(c?.description ?? '');
  const [on, setOn] = useState({
    version: !!was.nb_version_check,
    os: !!was.os_version_check,
    geo: !!was.geo_location_check,
    net: !!was.peer_network_range_check,
    process: !!was.process_check,
    cert: !!was.certificate_check,
  });
  const [version, setVersion] = useState(was.nb_version_check?.min_version ?? '');
  const [os, setOs] = useState<Partial<Record<Os, string>>>(() =>
    Object.fromEntries(
      Object.entries(was.os_version_check ?? {}).map(([k, v]) => [k, 'min_version' in v ? v.min_version : v.min_kernel_version]),
    ),
  );
  const [geoAction, setGeoAction] = useState(was.geo_location_check?.action ?? 'allow');
  const [places, setPlaces] = useState<Place[]>(() => placesOf(was.geo_location_check?.locations ?? []));
  const [netAction, setNetAction] = useState(was.peer_network_range_check?.action ?? 'allow');
  const [ranges, setRanges] = useState((was.peer_network_range_check?.ranges ?? []).join('\n'));
  const [programs, setPrograms] = useState<Program[]>(() =>
    (was.process_check?.processes ?? [{}]).map((p) => ({
      key: nextKey++,
      linux: p.linux_path ?? '',
      mac: p.mac_path ?? '',
      windows: p.windows_path ?? '',
    })),
  );
  const [certs, setCerts] = useState((was.certificate_check?.ca_certificates ?? []).join('\n'));

  const osFilled = systems.filter((s) => os[s.id]?.trim());
  const programsFilled = programs.filter((p) => p.linux.trim() || p.mac.trim() || p.windows.trim());
  const pems = splitCas(certs, was.certificate_check?.ca_certificates);
  const validate = () => {
    if (!name.trim()) return tr('common.enter_a_name');
    if (!Object.values(on).some(Boolean)) return tr('posture.turn_on_at_least_one_check');
    if (on.version && !/^\d+(\.\d+){0,2}/.test(version.trim())) return tr('posture.enter_the_oldest_wwg_version');
    if (on.os && osFilled.length === 0) return tr('posture.enter_the_oldest_version_allowed');
    if (on.geo && places.length === 0) return tr('posture.choose_at_least_one_country_or');
    if (on.net) {
      const list = splitList(ranges);
      const bad = list.find((r) => !isCidr(r));
      if (bad) return tr('posture.isnt_a_valid_ip_range_use_a_form', { bad });
      if (list.length === 0) return tr('common.enter_at_least_one_ip_range');
    }
    if (on.process && programsFilled.length === 0) return tr('posture.enter_the_path_of_at_least_one');
    if (on.cert && hasPrivateKey(certs)) return tr('posture.leave_the_private_key_out');
    if (on.cert && pems.length === 0) return tr('posture.paste_a_ca_certificate_in_pem');
    if (on.cert && pems.length > 10) return tr('posture.at_most_10_ca_certificates');
    return null;
  };
  const checks = (): Checks => ({
    ...(on.version ? { nb_version_check: { min_version: version.trim() } } : {}),
    ...(on.os
      ? {
          os_version_check: Object.fromEntries(
            osFilled.map((s) => [s.id, s.kernel ? { min_kernel_version: os[s.id]!.trim() } : { min_version: os[s.id]!.trim() }]),
          ),
        }
      : {}),
    ...(on.geo
      ? {
          geo_location_check: {
            action: geoAction,
            locations: places.flatMap((p) =>
              p.cities.length
                ? p.cities.map((city_name) => ({ country_code: p.country, city_name }))
                : [{ country_code: p.country }],
            ),
          },
        }
      : {}),
    ...(on.net ? { peer_network_range_check: { action: netAction, ranges: splitList(ranges) } } : {}),
    ...(on.process
      ? {
          process_check: {
            processes: programsFilled.map((p) => ({
              ...(p.linux.trim() ? { linux_path: p.linux.trim() } : {}),
              ...(p.mac.trim() ? { mac_path: p.mac.trim() } : {}),
              ...(p.windows.trim() ? { windows_path: p.windows.trim() } : {}),
            })),
          },
        }
      : {}),
    ...(on.cert ? { certificate_check: { ca_certificates: pems } } : {}),
  });
  /** 控制器还不会检查的项目不给选；已经写进去的仍然显示，好把它关掉。 */
  const needs = { geo: 'geo_check', cert: 'certificate_check' } as const;
  const shown = (key: keyof typeof on) => on[key] || !(key in needs) || has(needs[key as keyof typeof needs]);
  const block = (key: keyof typeof on, label: string, hint: string, children: Children) =>
    shown(key) && (
      <Part quiet title={label} summary={on[key] ? tr('posture.checked') : tr('common.not_checked')}>
        <div class="option-block">
          <SwitchField label={label} hint={hint} checked={on[key]} onChange={(v) => setOn({ ...on, [key]: v })} />
          {on[key] && <div class="option-body">{children}</div>}
        </div>
      </Part>
    );
  return (
    <FormDialog
      title={c ? tr('common.edit_2', { name: c.name }) : tr('posture.new_posture_check')}
      action={c ? tr('common.save') : tr('common.create')}
      onClose={onClose}
      validate={validate}
      submit={async () => {
        const body = { name: name.trim(), description: description.trim(), checks: checks() };
        await (c ? api('PUT', `${PATH}/${c.id}`, body) : api('POST', PATH, body));
        toast(c ? tr('common.saved') : tr('common.created', { name: body.name }));
        await invalidate(PATH);
      }}
    >
      <Part quiet title={tr('common.name')} summary={name}>
        <TextField
          label={tr('common.name')}
          value={name}
          onChange={setName}
          autofocus={!c}
          placeholder={tr('posture.for_example_company_laptops')}
        />
        <TextField label={tr('common.description')} value={description} onChange={setDescription} />
      </Part>
      {block(
        'version',
        tr('common.wwg_version'),
        tr('posture.devices_on_an_older_version_are_not'),
        <TextField label={tr('posture.oldest_version')} value={version} onChange={setVersion} placeholder="0.1.0" />,
      )}
      {block(
        'os',
        tr('posture.system_version'),
        tr('posture.only_the_systems_you_fill_in_are'),
        systems.map((s) => (
          <TextField
            key={s.id}
            label={tr('posture.oldest', { label: s.label })}
            value={os[s.id] ?? ''}
            onChange={(v) => setOs({ ...os, [s.id]: v })}
            placeholder={s.id === 'linux' ? '6.1' : s.id === 'windows' ? '10.0.22631' : s.id === 'darwin' ? '15.0' : '18'}
          />
        )),
      )}
      {block(
        'geo',
        tr('posture.location'),
        tr('posture.judged_by_the_public_address_the'),
        <>
          <NeedsGeo>
            {(cities) => (
              <>
                <ActionField value={geoAction} onChange={setGeoAction} />
                <Places value={places} onChange={setPlaces} cities={cities} />
              </>
            )}
          </NeedsGeo>
        </>,
      )}
      {block(
        'net',
        tr('posture.network'),
        tr('posture.judged_by_the_local_addresses_on'),
        <>
          <ActionField value={netAction} onChange={setNetAction} />
          <AreaField
            label={tr('common.ip_range')}
            hint={tr('posture.one_per_line')}
            value={ranges}
            onChange={setRanges}
            placeholder={'192.168.1.0/24\n10.0.0.0/8'}
          />
        </>,
      )}
      {block(
        'process',
        tr('posture.running_programs'),
        tr('posture.all_listed_programs_must_be_running'),
        <>
          {programs.map((p, i) => (
            <fieldset key={p.key} class="rule-edit">
              <legend>
                {programs.length > 1 ? tr('posture.program', { n: i + 1 }) : tr('posture.program_2')}
                {programs.length > 1 && (
                  <IconButton
                    label={tr('posture.delete_program', { n: i + 1 })}
                    onClick={() => setPrograms(programs.filter((x) => x !== p))}
                  >
                    <Trash />
                  </IconButton>
                )}
              </legend>
              {(['linux', 'mac', 'windows'] as const).map((k) => (
                <TextField
                  key={k}
                  label={
                    { linux: tr('posture.linux_path'), mac: tr('posture.macos_path'), windows: tr('posture.windows_path') }[k]
                  }
                  value={p[k]}
                  placeholder={{ linux: '/usr/bin/clamd', mac: '/Applications/…', windows: 'C:\\Program Files\\…' }[k]}
                  onChange={(v) => setPrograms(programs.map((x) => (x === p ? { ...x, [k]: v } : x)))}
                />
              ))}
            </fieldset>
          ))}
          <Button onClick={() => setPrograms([...programs, { key: nextKey++, linux: '', mac: '', windows: '' }])}>
            {tr('posture.add_another_program')}
          </Button>
          <p class="hint">{tr('posture.only_linux_devices_report_programs')}</p>
        </>,
      )}
      {block(
        'cert',
        tr('posture.device_certificate'),
        tr('posture.the_device_must_hold_a_certificate'),
        <>
          <AreaField
            label={tr('posture.ca_certificates')}
            hint={
              pems.length > 0
                ? tr('posture.certificates_recognised', { n: pems.length })
                : tr('posture.pem_format_you_can_paste_several_in')
            }
            rows={6}
            value={certs}
            onChange={setCerts}
            placeholder="-----BEGIN CERTIFICATE-----"
          />
          <p class="hint">{rich('posture.where_devices_keep_certificates', {}, { code: (x) => <code>{x}</code> })}</p>
        </>,
      )}
    </FormDialog>
  );
}

function ActionField({ value, onChange }: { value: 'allow' | 'deny'; onChange: (v: 'allow' | 'deny') => void }) {
  return (
    <SegmentedField
      label={tr('posture.rule')}
      value={value}
      onChange={onChange}
      options={[
        { value: 'allow', label: tr('posture.allow_only_these') },
        { value: 'deny', label: tr('posture.deny_these') },
      ]}
    />
  );
}

/** 同一个国家的几个城市归到一起；只要有一条写的是整个国家，城市就不起作用。 */
function placesOf(list: { country_code: string; city_name?: string }[]): Place[] {
  const all = new Map<string, string[]>();
  for (const l of list) all.set(l.country_code, [...(all.get(l.country_code) ?? []), l.city_name ?? '']);
  return [...all].map(([country, cities]) => ({ country, cities: cities.includes('') ? [] : cities }));
}

function Places({ value, onChange, cities }: { value: Place[]; onChange: (v: Place[]) => void; cities: boolean }) {
  const items = useCountries();
  return (
    <>
      <PickField
        label={tr('posture.countries_and_regions')}
        items={items}
        value={value.map((p) => p.country)}
        onChange={(codes) =>
          onChange(codes.map((country) => value.find((p) => p.country === country) ?? { country, cities: [] }))
        }
      />
      {/* 数据只到国家时，已经写进去的城市仍然显示，好把它去掉。 */}
      {value
        .filter((p) => cities || p.cities.length > 0)
        .map((p) => (
          <Cities key={p.country} p={p} onChange={(v) => onChange(value.map((x) => (x === p ? { ...x, cities: v } : x)))} />
        ))}
    </>
  );
}

function Cities({ p, onChange }: { p: Place; onChange: (cities: string[]) => void }) {
  // 大国有上万个城市，点开才读。
  const [open, setOpen] = useState(false);
  const q = useQuery<{ geoname_id: number; city_name: string }[]>(open ? `/api/locations/countries/${p.country}/cities` : null);
  const items = useMemo(
    () => [...new Set([...p.cities, ...(q.data ?? []).map((c) => c.city_name)])].map((name) => ({ id: name, label: name })),
    [q.data, p.cities],
  );
  return (
    <PickField
      label={tr('posture.city_in', { countryName: countryName(p.country) })}
      items={items}
      value={p.cities}
      onChange={onChange}
      placeholder={tr('posture.whole_country')}
      onOpen={() => setOpen(true)}
      loading={q.loading}
      error={q.error ? errorText(q.error) : null}
    />
  );
}
