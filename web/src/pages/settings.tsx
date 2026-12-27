import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type {
  Account,
  AccountSettings,
  CarrierKind,
  IdentityProvider,
  IdpType,
  InstanceVersion,
  WwgSettings,
} from '../api/types.ts';
import { ACCOUNTS, saveAccount } from '../lib/account.ts';
import { ago, dateTime } from '../lib/format.ts';
import { isCidr, isCtlAddr, isDomain, isIPv4, splitList } from '../lib/net.ts';
import { navigate } from '../lib/router.ts';
import { createGroup, useGroups, useSession } from '../session.tsx';
import {
  Button,
  type Children,
  confirm,
  Empty,
  Facts,
  Load,
  MenuButton,
  Notice,
  Page,
  Secret,
  Section,
  Tabs,
  toast,
} from '../ui/core.tsx';
import { Folds } from '../ui/fold.tsx';
import {
  AreaField,
  Field,
  FormDialog,
  NumberField,
  PickField,
  SegmentedField,
  Select,
  SelectField,
  SwitchField,
  TextField,
} from '../ui/form.tsx';
import { askDelete } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { rich, tr } from '../lib/i18n.ts';

const WWG = '/api/wwg/settings';
const IDPS = '/api/identity-providers';

export function Settings({ tab = 'login' }: { tab?: string }) {
  const { can } = useSession();
  const accounts = useQuery<Account[]>(can('accounts') ? ACCOUNTS : null);
  const account = accounts.data?.[0];
  const items = [
    can('accounts') && { id: 'login', label: tr('settings.sign_in_and_approval'), href: '/settings' },
    can('accounts') && { id: 'network', label: tr('settings.network'), href: '/settings/network' },
    can('settings') && { id: 'tunnel', label: tr('settings.tunnel'), href: '/settings/tunnel' },
    can('identity_providers') && { id: 'sso', label: tr('settings.single_sign_on'), href: '/settings/sso' },
    { id: 'about', label: tr('settings.about'), href: '/settings/about' },
  ].filter((x) => !!x);
  const at = items.some((i) => i.id === tab) ? tab : items[0]!.id;
  return (
    <Page title={tr('common.settings')}>
      <Tabs items={items} current={at} />
      {at === 'tunnel' && <Tunnel />}
      {at === 'sso' && <Sso account={account} />}
      {at === 'about' && <About account={account} />}
      {(at === 'login' || at === 'network') && (
        <Load q={accounts}>
          {() =>
            account &&
            (at === 'login' ? <LoginSettings key="login" a={account} /> : <NetworkSettings key="network" a={account} />)
          }
        </Load>
      )}
    </Page>
  );
}

// ---- 改动后才出现的保存条 ----

export function SaveBar({
  dirty,
  validate,
  save,
  reset,
  children,
}: {
  dirty: boolean;
  validate?: () => string | null;
  save: () => Promise<unknown>;
  reset: () => void;
  children: Children;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const go = async (e: Event) => {
    e.preventDefault();
    const bad = validate?.();
    if (bad) {
      setError(bad);
      return;
    }
    setBusy(true);
    setError('');
    try {
      await save();
      toast(tr('common.saved'));
    } catch (err) {
      setError(errorText(err));
    }
    setBusy(false);
  };
  return (
    <form class="form settings" onSubmit={(e) => void go(e)} noValidate>
      <Folds>{children}</Folds>
      {(dirty || error) && (
        <div class="save-bar">
          {error && <Notice kind="bad">{error}</Notice>}
          <Button
            disabled={busy}
            onClick={() => {
              setError('');
              reset();
            }}
          >
            {tr('settings.discard')}
          </Button>
          <Button kind="primary" type="submit" busy={busy}>
            {tr('common.save')}
          </Button>
        </div>
      )}
    </form>
  );
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** 账号设置的草稿。 */
function useAccountDraft(a: Account) {
  const [v, setV] = useState<AccountSettings>(a.settings);
  const set = (p: Partial<AccountSettings>) => setV({ ...v, ...p });
  const setExtra = (p: Partial<NonNullable<AccountSettings['extra']>>) => setV({ ...v, extra: { ...v.extra!, ...p } });
  return {
    v,
    set,
    setExtra,
    dirty: !same(v, a.settings),
    reset: () => setV(a.settings),
    save: async (clean: (v: AccountSettings) => AccountSettings = (x) => x) => {
      setV((await saveAccount(a.id, clean(v))).settings);
    },
  };
}

function DurationField({
  label,
  hint,
  value,
  onChange,
}: {
  label: string;
  hint?: string;
  value: number;
  onChange: (seconds: number) => void;
}) {
  const [unit, setUnit] = useState<'hours' | 'days'>(value % 86400 === 0 ? 'days' : 'hours');
  const size = unit === 'days' ? 86400 : 3600;
  return (
    <Field label={label} hint={hint}>
      {(id) => (
        <span class="with-unit">
          <input
            id={id}
            type="number"
            min={1}
            value={Number.isNaN(value) ? '' : Math.round((value / size) * 100) / 100}
            onInput={(e) => onChange(Math.round(e.currentTarget.valueAsNumber * size))}
          />
          <Select
            label={tr('settings.unit_of', { label })}
            value={unit}
            onChange={(u) => {
              setUnit(u);
              onChange(Math.round((value / size) * (u === 'days' ? 86400 : 3600)));
            }}
            options={[
              { value: 'days', label: tr('common.days') },
              { value: 'hours', label: tr('settings.hours') },
            ]}
          />
        </span>
      )}
    </Field>
  );
}

const HOUR = 3600;
const inRange = (s: number) => s >= HOUR && s <= 180 * 24 * HOUR;

function LoginSettings({ a }: { a: Account }) {
  const { can, has } = useSession();
  const sso = has('identity_providers');
  const d = useAccountDraft(a);
  const { v, set, setExtra } = d;
  return (
    <fieldset class="bare" disabled={!can('accounts', 'update')}>
      <SaveBar
        dirty={d.dirty}
        reset={d.reset}
        save={() => d.save()}
        validate={() =>
          (v.peer_login_expiration_enabled && !inRange(v.peer_login_expiration)) ||
          (v.peer_inactivity_expiration_enabled && !inRange(v.peer_inactivity_expiration))
            ? tr('settings.the_time_must_be_between_1_hour_and')
            : v.jwt_groups_enabled && !v.jwt_groups_claim_name?.trim()
              ? tr('settings.enter_the_name_of_the_field_with')
              : null
        }
      >
        <Section title={tr('common.devices')}>
          {v.extra && (
            <SwitchField
              label={tr('settings.administrators_approve_new_devices')}
              hint={tr('settings.until_approved_a_new_device_cant')}
              checked={v.extra.peer_approval_enabled}
              onChange={(x) => setExtra({ peer_approval_enabled: x })}
            />
          )}
          <SwitchField
            label={tr('settings.require_regular_sign_in')}
            hint={tr('settings.applies_to_devices_that_joined_by')}
            checked={v.peer_login_expiration_enabled}
            onChange={(x) => set({ peer_login_expiration_enabled: x })}
          />
          {v.peer_login_expiration_enabled && (
            <div class="option-body">
              <DurationField
                label={tr('settings.sign_in_lasts')}
                value={v.peer_login_expiration}
                onChange={(x) => set({ peer_login_expiration: x })}
              />
            </div>
          )}
          <SwitchField
            label={tr('settings.require_sign_in_after_long')}
            checked={v.peer_inactivity_expiration_enabled}
            onChange={(x) => set({ peer_inactivity_expiration_enabled: x })}
          />
          {v.peer_inactivity_expiration_enabled && (
            <div class="option-body">
              <DurationField
                label={tr('settings.offline_for')}
                value={v.peer_inactivity_expiration}
                onChange={(x) => set({ peer_inactivity_expiration: x })}
              />
            </div>
          )}
          <SwitchField
            label={tr('settings.refuse_duplicate_names')}
            hint={tr('settings.when_on_a_device_with_a_taken_name')}
            checked={!!v.peer_hostname_collision_rejected}
            onChange={(x) => set({ peer_hostname_collision_rejected: x })}
          />
        </Section>
        <Section title={tr('common.users')}>
          <SwitchField
            label={tr('settings.require_two_factor_authentication')}
            hint={tr('settings.people_who_sign_in_with_a_password')}
            checked={!!v.local_mfa_enabled}
            onChange={(x) => set({ local_mfa_enabled: x })}
          />
          {sso && v.extra && (
            <SwitchField
              label={tr('settings.administrators_approve_new_users')}
              hint={tr('settings.people_arriving_for_the_first_time')}
              checked={v.extra.user_approval_required}
              onChange={(x) => setExtra({ user_approval_required: x })}
            />
          )}
          <SwitchField
            label={tr('settings.standard_users_see_only_their_own')}
            hint={tr('settings.when_off_they_also_see_the_devices')}
            checked={v.regular_users_view_blocked}
            onChange={(x) => set({ regular_users_view_blocked: x })}
          />
          {sso && (
            <SwitchField
              label={tr('settings.let_people_pick_an_account_at_sign')}
              hint={tr('settings.useful_when_the_provider_has')}
              checked={!!v.peer_login_select_account_enabled}
              onChange={(x) => set({ peer_login_select_account_enabled: x })}
            />
          )}
        </Section>
        <Section title={tr('common.groups')}>
          <SwitchField
            label={tr('settings.group_changes_also_apply_to')}
            hint={tr('settings.when_off_a_users_groups_only_affect')}
            checked={!!v.groups_propagation_enabled}
            onChange={(x) => set({ groups_propagation_enabled: x })}
          />
          {sso && (
            <SwitchField
              label={tr('settings.sync_groups_from_single_sign_on')}
              hint={tr('settings.reads_groups_from_the_identity')}
              checked={!!v.jwt_groups_enabled}
              onChange={(x) => set({ jwt_groups_enabled: x })}
            />
          )}
          {sso && v.jwt_groups_enabled && (
            <div class="option-body">
              <TextField
                label={tr('settings.field_with_the_groups')}
                value={v.jwt_groups_claim_name ?? ''}
                onChange={(x) => set({ jwt_groups_claim_name: x })}
                placeholder="groups"
              />
              <AreaField
                label={tr('settings.only_these_groups_may_sign_in')}
                hint={tr('settings.one_per_line_using_the_providers')}
                value={(v.jwt_allow_groups ?? []).join('\n')}
                onChange={(x) => set({ jwt_allow_groups: x.split('\n').map((s) => s.trimStart()) })}
              />
            </div>
          )}
        </Section>
      </SaveBar>
    </fieldset>
  );
}

function NetworkSettings({ a }: { a: Account }) {
  const { can, has } = useSession();
  const d = useAccountDraft(a);
  const { v, set } = d;
  const groups = useGroups();
  const update = v.auto_update_version ?? 'disabled';
  const mode = update === 'disabled' || update === 'latest' ? update : 'fixed';
  return (
    <fieldset class="bare" disabled={!can('accounts', 'update')}>
      <SaveBar
        dirty={d.dirty}
        reset={d.reset}
        save={() => d.save()}
        validate={() => {
          const v4 = v.network_range ?? '';
          const v6 = v.network_range_v6 ?? '';
          if (v.dns_domain && !isDomain(v.dns_domain)) return tr('settings.write_the_domain_suffix_like_wwg');
          if (v4 && (!isCidr(v4) || !isIPv4(v4.split('/')[0]!))) return tr('settings.write_the_ipv4_range_like_100_92_0');
          if (v6 && (!isCidr(v6) || !v6.includes(':'))) return tr('settings.write_the_ipv6_range_like_fd57_5747');
          if (mode === 'fixed' && !/^\d+\.\d+\.\d+$/.test(update)) return tr('settings.enter_the_version_to_update_to_such');
          return null;
        }}
      >
        <Section title={tr('settings.addresses_and_names')}>
          <TextField
            label={tr('settings.domain_suffix')}
            hint={tr('settings.full_peer_names_end_with_it_for', { domain: v.dns_domain || 'wwg.internal' })}
            value={v.dns_domain ?? ''}
            onChange={(x) => set({ dns_domain: x.trim() })}
          />
          <TextField
            label={tr('settings.ipv4_range')}
            hint={tr('settings.if_you_change_it_every_device_gets')}
            value={v.network_range ?? ''}
            onChange={(x) => set({ network_range: x.trim() })}
          />
          <TextField
            label={tr('settings.ipv6_range')}
            value={v.network_range_v6 ?? ''}
            onChange={(x) => set({ network_range_v6: x.trim() })}
          />
          <PickField
            label={tr('settings.groups_that_get_ipv6_addresses')}
            hint={tr('settings.if_none_is_chosen_no_device_gets')}
            items={groups.items}
            value={v.ipv6_enabled_groups ?? []}
            onChange={(x) => set({ ipv6_enabled_groups: x })}
            onCreate={can('groups', 'create') ? createGroup : undefined}
            createLabel={tr('common.new_group')}
          />
        </Section>
        {(has('lazy_connection') || has('routing_dns')) && (
          <Section title={tr('settings.connections')}>
            {has('lazy_connection') && (
              <SwitchField
                label={tr('settings.connect_only_when_theres_traffic')}
                hint={tr('settings.saves_memory_and_traffic_with_many')}
                checked={!!v.lazy_connection_enabled}
                onChange={(x) => set({ lazy_connection_enabled: x })}
              />
            )}
            {has('routing_dns') && (
              <SwitchField
                label={tr('settings.routing_devices_resolve_domains')}
                hint={tr('settings.for_resources_and_routes_set_by')}
                checked={!!v.routing_peer_dns_resolution_enabled}
                onChange={(x) => set({ routing_peer_dns_resolution_enabled: x })}
              />
            )}
          </Section>
        )}
        {has('auto_update') && (
          <Section title={tr('settings.automatic_updates')}>
            <SegmentedField
              label={tr('settings.update_to')}
              value={mode}
              onChange={(m) => set({ auto_update_version: m === 'fixed' ? '' : m })}
              options={[
                { value: 'disabled', label: tr('settings.dont_update') },
                { value: 'latest', label: tr('settings.latest_version') },
                { value: 'fixed', label: tr('settings.specific_version') },
              ]}
            />
            {mode === 'fixed' && (
              <TextField
                label={tr('settings.version')}
                value={update}
                onChange={(x) => set({ auto_update_version: x.trim() })}
                placeholder="0.1.2"
              />
            )}
            {mode !== 'disabled' && (
              <SwitchField
                label={tr('settings.install_without_asking')}
                hint={tr('settings.when_off_someone_has_to_confirm_on')}
                checked={!!v.auto_update_always}
                onChange={(x) => set({ auto_update_always: x })}
              />
            )}
          </Section>
        )}
        {has('metrics_push') && (
          <Section title={tr('settings.metrics')}>
            <SwitchField
              label={tr('settings.collect_device_metrics')}
              hint={tr('settings.devices_regularly_report_totals')}
              checked={!!v.metrics_push_enabled}
              onChange={(x) => set({ metrics_push_enabled: x })}
            />
          </Section>
        )}
      </SaveBar>
    </fieldset>
  );
}

// ---- 隧道 ----

const carrierNames: Record<CarrierKind, [string, string]> = {
  udp: ['UDP', tr('settings.lowest_latency_and_fec_can_recover')],
  tcp: ['TCP', tr('settings.used_when_udp_is_throttled_or')],
  tls: ['TLS', tr('settings.looks_like_ordinary_https_from')],
  raw: [tr('settings.raw_ip'), tr('settings.without_udp_or_tcp_both_ends_need_a')],
};

function Tunnel() {
  const q = useQuery<WwgSettings>(WWG);
  return <Load q={q}>{(s) => <TunnelForm s={s} />}</Load>;
}

function TunnelForm({ s }: { s: WwgSettings }) {
  const { can } = useSession();
  const [v, setV] = useState(s);
  const [addrs, setAddrs] = useState(s.addrs.join('\n'));
  const set = (p: Partial<WwgSettings>) => setV({ ...v, ...p });
  const list = splitList(addrs);
  const editable = ({ name, fec, carriers, rotate_days }: WwgSettings) => ({ name, fec, carriers, rotate_days });
  const rotate = () =>
    void confirm({
      title: tr('settings.replace_the_network_key_now'),
      body: <p>{tr('settings.online_devices_switch_to_the_new')}</p>,
      action: tr('settings.replace'),
      danger: false,
      run: async () => {
        await api('POST', '/api/wwg/rotate');
        await invalidate(WWG);
      },
    }).then((ok) => ok && toast(tr('settings.network_key_replaced')));
  return (
    <fieldset class="bare" disabled={!can('settings', 'update')}>
      <SaveBar
        dirty={!same(editable(v), editable(s)) || !same(list, s.addrs)}
        reset={() => {
          setV(s);
          setAddrs(s.addrs.join('\n'));
        }}
        validate={() => {
          if (!v.name.trim()) return tr('settings.enter_a_network_name');
          if (v.carriers.kinds.length === 0) return tr('settings.allow_at_least_one_transport');
          if (!(v.rotate_days >= 0 && v.rotate_days <= 3650)) return tr('settings.the_interval_must_be_0_or_more_days');
          if (list.length === 0) return tr('settings.enter_at_least_one_controller');
          const bad = list.find((x) => !isCtlAddr(x));
          if (bad) return tr('settings.isnt_a_valid_address_use_a_form', { bad });
          return null;
        }}
        save={async () => {
          const out = await api<WwgSettings>('PUT', WWG, { ...editable(v), addrs: list });
          setV(out);
          setAddrs(out.addrs.join('\n'));
          await invalidate(WWG);
        }}
      >
        <Section title={tr('settings.network')}>
          <TextField
            label={tr('settings.network_name')}
            hint={tr('settings.shown_in_the_command_line_on')}
            value={v.name}
            onChange={(name) => set({ name })}
          />
        </Section>
        <Section title={tr('common.links')}>
          <SegmentedField
            label={tr('settings.forward_error_correction')}
            value={v.fec}
            onChange={(fec) => set({ fec })}
            options={[
              { value: 'auto', label: tr('settings.automatic'), hint: tr('settings.turns_on_when_raw_loss_passes_0_2') },
              { value: 'off', label: tr('common.off'), hint: tr('settings.lost_packets_are_only_resent_which') },
            ]}
          />
          <div class="field">
            <span class="label">{tr('settings.allowed_transports')}</span>
            {(Object.keys(carrierNames) as CarrierKind[]).map((k) => (
              <SwitchField
                key={k}
                label={carrierNames[k][0]}
                hint={carrierNames[k][1]}
                checked={v.carriers.kinds.includes(k)}
                onChange={(on) =>
                  set({
                    carriers: { kinds: on ? [...v.carriers.kinds, k] : v.carriers.kinds.filter((x) => x !== k) },
                  })
                }
              />
            ))}
          </div>
        </Section>
        <Section title={tr('settings.controller_addresses')} lead={tr('settings.written_into_join_codes_devices_use')}>
          <AreaField
            label={tr('common.address')}
            hint={tr('settings.one_per_line_starting_with_the')}
            value={addrs}
            onChange={setAddrs}
          />
        </Section>
        <Section
          title={tr('settings.network_key')}
          lead={
            v.last_rotated
              ? tr('settings.last_replaced', { ago: ago(v.last_rotated), dateTime: dateTime(v.last_rotated) })
              : tr('settings.never_replaced_yet')
          }
          actions={can('settings', 'update') && <Button onClick={rotate}>{tr('settings.replace_now')}</Button>}
        >
          <NumberField
            label={tr('settings.replace_automatically_every')}
            unit={tr('common.days')}
            hint={tr('settings.enter_0_to_never_replace_it')}
            value={v.rotate_days}
            onChange={(rotate_days) => set({ rotate_days })}
            min={0}
          />
        </Section>
      </SaveBar>
    </fieldset>
  );
}

// ---- 单点登录 ----

const idpNames: Record<IdpType, string> = {
  oidc: tr('settings.generic_openid_connect'),
  zitadel: 'Zitadel',
  pocketid: 'Pocket ID',
  adfs: 'AD FS',
};

function Sso({ account }: { account?: Account }) {
  const { can } = useSession();
  const q = useQuery<IdentityProvider[]>(IDPS);
  const [editing, setEditing] = useState<IdentityProvider | 'new' | null>(null);
  const edit = can('identity_providers', 'update');
  return (
    <Section
      title={tr('settings.identity_providers')}
      lead={tr('settings.adds_a_button_to_the_sign_in_page')}
      actions={
        can('identity_providers', 'create') && (
          <Button onClick={() => setEditing('new')}>{tr('settings.add_identity_provider')}</Button>
        )
      }
    >
      {account?.settings.local_auth_disabled && <Notice>{tr('settings.email_and_password_sign_in_is_off')}</Notice>}
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('settings.identity_providers')}
            rows={all}
            id={(p) => p.id!}
            onRow={edit ? setEditing : undefined}
            empty={
              <Empty title={tr('settings.no_identity_providers_yet')}>{tr('settings.right_now_people_can_only_sign_in')}</Empty>
            }
            columns={[
              {
                id: 'name',
                title: tr('common.name'),
                sort: (p) => p.name,
                cell: (p) => (
                  <span class="two">
                    <span class="strong">{p.name}</span>
                    <small>{idpNames[p.type]}</small>
                  </span>
                ),
              },
              { id: 'issuer', title: tr('common.address'), wide: true, cell: (p) => <span class="addr">{p.issuer}</span> },
              { id: 'client', title: tr('settings.client_id'), wide: true, cell: (p) => <span class="addr">{p.client_id}</span> },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (p) => (
                  <MenuButton
                    items={[
                      edit && { label: tr('common.edit'), run: () => setEditing(p) },
                      can('identity_providers', 'delete') && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: p.name,
                            effect: tr('settings.people_who_sign_in_with_it_cant_get'),
                            path: `${IDPS}/${p.id}`,
                            refresh: [IDPS],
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
      {editing && <EditIdp p={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
    </Section>
  );
}

function EditIdp({ p, onClose }: { p?: IdentityProvider; onClose: () => void }) {
  const [type, setType] = useState<IdpType>(p?.type ?? 'oidc');
  const [name, setName] = useState(p?.name ?? '');
  const [issuer, setIssuer] = useState(p?.issuer ?? '');
  const [client, setClient] = useState(p?.client_id ?? '');
  const [secret, setSecret] = useState('');
  const url = issuer.trim();
  return (
    <FormDialog
      title={p ? tr('common.edit_2', { name: p.name }) : tr('settings.add_identity_provider')}
      action={p ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() =>
        !name.trim()
          ? tr('common.enter_a_name')
          : !/^https?:\/\/\S+$/.test(url)
            ? tr('settings.the_address_must_start_with_https')
            : !client.trim()
              ? tr('settings.enter_the_client_id')
              : !secret && !p
                ? tr('settings.enter_the_client_secret')
                : null
      }
      submit={async () => {
        const body = {
          type,
          name: name.trim(),
          issuer: url,
          client_id: client.trim(),
          ...(secret ? { client_secret: secret } : {}),
        };
        await (p ? api('PUT', `${IDPS}/${p.id}`, body) : api('POST', IDPS, body));
        toast(p ? tr('common.saved') : tr('common.added', { name: body.name }));
        await invalidate(IDPS);
      }}
    >
      <p class="hint">{tr('settings.first_create_a_web_application_at')}</p>
      <Secret text={`${location.origin}/api/wwg/login/callback`} label={tr('settings.copy_redirect_uri')} />
      <SelectField
        label={tr('common.type')}
        value={type}
        onChange={setType}
        options={(Object.keys(idpNames) as IdpType[]).map((t) => ({ value: t, label: idpNames[t] }))}
      />
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        hint={tr('settings.shown_on_the_sign_in_button')}
        placeholder={tr('settings.work_account')}
      />
      <TextField
        label={tr('settings.issuer')}
        value={issuer}
        onChange={setIssuer}
        placeholder="https://id.example.com"
        hint={tr('settings.youll_find_it_in_the_applications')}
      />
      <TextField
        label={tr('settings.client_id')}
        value={client}
        onChange={setClient}
        hint={tr('settings.from_the_same_application')}
      />
      <TextField
        label={tr('settings.client_secret')}
        type="password"
        autocomplete="off"
        value={secret}
        onChange={setSecret}
        hint={p ? tr('common.leave_empty_to_keep_the_current_one') : tr('settings.from_the_same_application_2')}
      />
    </FormDialog>
  );
}

// ---- 关于 ----

function About({ account }: { account?: Account }) {
  const { user, has } = useSession();
  const version = useQuery<InstanceVersion>('/api/instance/version');
  const v = version.data;
  const remove = () =>
    void confirm({
      title: tr('settings.delete_the_whole_network'),
      body: (
        <>
          <p>{tr('settings.all_devices_users_policies_and')}</p>
        </>
      ),
      action: tr('settings.delete_everything'),
      type: tr('settings.delete_everything'),
      run: () => api('DELETE', `${ACCOUNTS}/${account!.id}`),
    }).then((ok) => {
      if (!ok) return;
      navigate('/');
      location.reload();
    });
  return (
    <>
      <Facts
        items={[
          [tr('settings.controller_version'), v?.management_current_version ?? '—'],
          [
            tr('settings.new_version'),
            !v
              ? '—'
              : v.management_update_available
                ? tr('settings.version_is_available', { version: v.management_available_version ?? '' })
                : tr('settings.up_to_date'),
          ],
          ...(account ? ([[tr('settings.created'), dateTime(account.created_at)]] as [string, string][]) : []),
        ]}
      />
      <p class="muted">
        {rich('settings.open_source_components_used_by_this', {}, { a: (x) => <a href="/licenses.txt">{x}</a> })}
      </p>
      {account && user.role === 'owner' && has('delete_account') && (
        <Section title={tr('settings.delete_network')} lead={tr('settings.only_the_owner_can_do_this_and_it')}>
          <Button kind="danger" onClick={remove}>
            {tr('settings.delete_the_whole_network_2')}
          </Button>
        </Section>
      )}
    </>
  );
}
