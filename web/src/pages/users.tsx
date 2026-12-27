import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { PersonalAccessToken, User, UserInvite } from '../api/types.ts';
import { ago, dateTime, isNever } from '../lib/format.ts';
import { navigate } from '../lib/router.ts';
import { createGroup, useGroups, usePeers, useSession } from '../session.tsx';
import {
  A,
  Button,
  type Children,
  confirm,
  Dialog,
  Empty,
  Facts,
  Load,
  MenuButton,
  Notice,
  Page,
  Secret,
  Section,
  Status,
  Tabs,
  Tag,
  Tags,
  toast,
} from '../ui/core.tsx';
import { FormDialog, NumberField, PickField, SelectField, TextField } from '../ui/form.tsx';
import { askDelete } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { tr } from '../lib/i18n.ts';

const PATH = '/api/users';
const INVITES = '/api/users/invites';
const DAY = 86400;

const roles: Record<string, { label: string; hint: string }> = {
  owner: { label: tr('users.owner'), hint: tr('users.can_do_anything_including_deleting') },
  admin: { label: tr('users.administrator'), hint: tr('users.can_manage_everything_except') },
  network_admin: { label: tr('users.network_administrator'), hint: tr('users.can_manage_private_networks_exit') },
  auditor: { label: tr('users.auditor'), hint: tr('users.can_see_everything_but_change') },
  billing_admin: { label: tr('users.billing_administrator'), hint: tr('users.can_only_manage_billing') },
  user: { label: tr('users.standard_user'), hint: tr('users.can_only_see_and_manage_their_own') },
};
export const roleName = (r: string) => roles[r]?.label ?? r;

function RoleField({ value, onChange, was }: { value: string; onChange: (v: string) => void; was?: string }) {
  const { user } = useSession();
  // 只有所有者能给出所有者；账单管理员只在已经是的时候列出。
  const list = Object.keys(roles).filter(
    (r) => (r !== 'owner' || user.role === 'owner' || was === 'owner') && (r !== 'billing_admin' || was === r),
  );
  return (
    <SelectField
      label={tr('common.role')}
      value={value}
      onChange={onChange}
      hint={roles[value]?.hint}
      options={list.map((r) => ({ value: r, label: roleName(r) }))}
    />
  );
}

function state(u: User) {
  if (u.pending_approval) return <Status tone="warn">{tr('common.waiting_for_approval')}</Status>;
  if (u.is_blocked) return <Status tone="bad">{tr('common.disabled')}</Status>;
  if (u.status === 'invited') return <Status tone="off">{tr('users.never_signed_in')}</Status>;
  return <Status tone="good">{tr('common.ok')}</Status>;
}

/** 接口要求修改时三项都给。 */
function userBody(u: User, patch: Partial<Pick<User, 'role' | 'auto_groups' | 'is_blocked'>> = {}) {
  return { role: u.role, auto_groups: u.auto_groups, is_blocked: u.is_blocked, ...patch };
}

const isUser = (u: User) => !u.is_service_user;

export function Users({ tab = 'users' }: { tab?: string }) {
  const { can } = useSession();
  const q = useQuery<User[]>(PATH);
  const invites = useQuery<UserInvite[]>(can('users', 'create') ? INVITES : null);
  const [adding, setAdding] = useState(false);
  const service = tab === 'service';
  return (
    <Page
      title={tr('common.users')}
      lead={
        service
          ? tr('users.accounts_for_scripts_and_other')
          : tab === 'invites'
            ? tr('users.send_someone_the_invitation_link')
            : tr('users.people_who_can_sign_in_here_and_add')
      }
      actions={
        can('users', 'create') && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {service ? tr('users.new_service_account') : tr('users.invite_user')}
          </Button>
        )
      }
    >
      <Tabs
        current={tab}
        items={[
          { id: 'users', label: tr('common.users'), href: '/users', count: q.data?.filter(isUser).length },
          {
            id: 'service',
            label: tr('users.service_accounts'),
            href: '/users/service',
            count: q.data?.filter((u) => u.is_service_user).length,
          },
          ...(can('users', 'create')
            ? [{ id: 'invites', label: tr('users.invitations'), href: '/users/invites', count: invites.data?.length }]
            : []),
        ]}
      />
      {tab === 'invites' ? <Invites /> : <UserTable service={service} />}
      {adding && (service ? <NewService onClose={() => setAdding(false)} /> : <InviteDialog onClose={() => setAdding(false)} />)}
    </Page>
  );
}

function UserTable({ service }: { service: boolean }) {
  const { can } = useSession();
  const q = useQuery<User[]>(PATH);
  const groups = useGroups();
  const peers = usePeers();
  const devices = (u: User) => (peers.data ?? []).filter((p) => p.user_id === u.id).length;
  return (
    <Load q={q}>
      {(all) => {
        const rows = all.filter((u) => !!u.is_service_user === service);
        return (
          <Table
            label={service ? tr('users.service_accounts') : tr('common.users')}
            rows={rows}
            id={(u) => u.id}
            initialSort={{ id: 'name' }}
            search={(u) => `${u.name} ${u.email} ${roleName(u.role)}`}
            searchLabel={tr('users.search_name_or_email')}
            onRow={(u) => navigate(`/users/${u.id}`)}
            dim={(u) => u.is_blocked && !u.pending_approval}
            empty={<Empty title={service ? tr('users.no_service_accounts_yet') : tr('users.no_users_yet')} />}
            columns={[
              {
                id: 'name',
                title: tr('common.name'),
                sort: (u) => u.name || u.email,
                cell: (u) => (
                  <span class="two">
                    <span class="strong">
                      {u.name || u.email} {u.is_current && <Tag>{tr('users.you')}</Tag>}{' '}
                    </span>
                    {u.name && u.email && <small>{u.email}</small>}
                  </span>
                ),
              },
              { id: 'role', title: tr('common.role'), sort: (u) => roleName(u.role), cell: (u) => roleName(u.role) },
              {
                id: 'state',
                title: tr('common.status'),
                sort: (u) => (u.pending_approval ? 0 : u.is_blocked ? 2 : 1),
                cell: (u) => (u.pending_approval && can('users', 'update') ? <Approve u={u} /> : state(u)),
              },
              ...(service
                ? []
                : [
                    { id: 'peers', title: tr('common.devices'), num: true, wide: true, sort: devices, cell: devices },
                    {
                      id: 'groups',
                      title: tr('users.new_devices_go_to'),
                      wide: true,
                      cell: (u: User) => <Tags items={u.auto_groups.map(groups.name)} none={tr('common.not_set')} />,
                    },
                    {
                      id: 'login',
                      title: tr('common.last_sign_in'),
                      wide: true,
                      sort: (u: User) => (isNever(u.last_login) ? 0 : new Date(u.last_login!).getTime()),
                      cell: (u: User) => <span title={dateTime(u.last_login)}>{ago(u.last_login)}</span>,
                    },
                  ]),
            ]}
          />
        );
      }}
    </Load>
  );
}

function Approve({ u }: { u: User }) {
  const [busy, setBusy] = useState(false);
  const approve = async () => {
    setBusy(true);
    try {
      await api('POST', `${PATH}/${u.id}/approve`);
      toast(tr('users.approved', { name: u.name || u.email }));
      await invalidate(PATH);
    } catch (e) {
      toast(errorText(e), 'bad');
      setBusy(false);
    }
  };
  const reject = () =>
    void confirm({
      title: tr('users.reject', { name: u.name || u.email }),
      body: <p>{tr('users.the_account_is_deleted_if_they_sign')}</p>,
      action: tr('users.reject_2'),
      run: () => api('DELETE', `${PATH}/${u.id}/reject`),
    }).then((ok) => ok && void invalidate(PATH));
  return (
    <span class="button-row" onClick={(e) => e.stopPropagation()}>
      <Button kind="primary" busy={busy} onClick={() => void approve()}>
        {tr('common.approve')}
      </Button>
      <Button onClick={reject}>{tr('users.reject_2')}</Button>
    </span>
  );
}

// ---- 邀请 ----

const inviteLink = (token: string) => `${location.origin}/invite/${token}`;

function InviteLink({ email, token, expires, onClose }: { email: string; token: string; expires: string; onClose: () => void }) {
  return (
    <Dialog
      title={tr('users.send_them_this_link')}
      onClose={onClose}
      footer={
        <Button kind="primary" onClick={onClose}>
          {tr('common.done')}
        </Button>
      }
    >
      <div class="prose">
        <p>{tr('users.opens_this_link_sets_a_password_and', { email, dateTime: dateTime(expires) })}</p>
        <Secret text={inviteLink(token)} label={tr('users.copy_link')} />
        <p class="hint">{tr('users.the_link_is_shown_only_this_once_if')}</p>
      </div>
    </Dialog>
  );
}

function InviteDialog({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState('user');
  const [gs, setGs] = useState<string[]>([]);
  const [days, setDays] = useState(3);
  const [made, setMade] = useState<UserInvite | null>(null);
  if (made) return <InviteLink email={made.email} token={made.invite_token ?? ''} expires={made.expires_at} onClose={onClose} />;
  return (
    <FormDialog
      title={tr('users.invite_user')}
      action={tr('users.create_invitation_link')}
      onClose={onClose}
      validate={() =>
        !/^\S+@\S+$/.test(email.trim())
          ? tr('users.enter_an_email_address')
          : !name.trim()
            ? tr('users.enter_a_name')
            : !(days >= 1 && days <= 30)
              ? tr('users.the_validity_must_be_between_1_and')
              : null
      }
      submit={async () => {
        const i = await api<UserInvite>('POST', INVITES, {
          email: email.trim(),
          name: name.trim(),
          role,
          auto_groups: gs,
          expires_in: Math.round(days) * DAY,
        });
        await invalidate(INVITES);
        setMade(i);
        return false;
      }}
    >
      <TextField
        label={tr('common.email')}
        type="email"
        value={email}
        onChange={setEmail}
        autofocus
        hint={tr('users.used_to_sign_in_no_mail_is_sent')}
      />
      <TextField label={tr('common.name_2')} value={name} onChange={setName} />
      <RoleField value={role} onChange={setRole} />
      <PickField
        label={tr('common.groups')}
        hint={tr('users.devices_this_user_adds_go_into')}
        items={groups.items}
        value={gs}
        onChange={setGs}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
      <NumberField label={tr('users.link_valid_for')} unit={tr('common.days')} value={days} onChange={setDays} min={1} max={30} />
    </FormDialog>
  );
}

function Invites() {
  const q = useQuery<UserInvite[]>(INVITES);
  const [link, setLink] = useState<{ email: string; token: string; expires: string } | null>(null);
  const renew = (i: UserInvite) =>
    void confirm({
      title: tr('users.create_a_new_link_for', { name: i.name || i.email }),
      body: <p>{tr('users.the_link_you_sent_before_stops')}</p>,
      action: tr('users.create_new_link'),
      danger: false,
      run: async () => {
        const r = await api<{ invite_token: string; invite_expires_at: string }>('POST', `${INVITES}/${i.id}/regenerate`, {
          expires_in: 3 * DAY,
        });
        setLink({ email: i.email, token: r.invite_token, expires: r.invite_expires_at });
        void invalidate(INVITES);
      },
    });
  return (
    <>
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('users.invitations')}
            rows={all}
            id={(i) => i.id}
            initialSort={{ id: 'expires', desc: true }}
            empty={<Empty title={tr('users.no_pending_invitations')} />}
            columns={[
              {
                id: 'name',
                title: tr('users.person'),
                sort: (i) => i.name,
                cell: (i) => (
                  <span class="two">
                    <span class="strong">{i.name}</span>
                    <small>{i.email}</small>
                  </span>
                ),
              },
              { id: 'role', title: tr('common.role'), cell: (i) => roleName(i.role) },
              {
                id: 'created',
                title: tr('users.invited'),
                wide: true,
                cell: (i) => <span title={dateTime(i.created_at)}>{ago(i.created_at)}</span>,
              },
              {
                id: 'expires',
                title: tr('common.expires'),
                sort: (i) => new Date(i.expires_at).getTime(),
                cell: (i) =>
                  i.expired ? (
                    <Status tone="off">{tr('common.expired')}</Status>
                  ) : (
                    <span title={dateTime(i.expires_at)}>{ago(i.expires_at)}</span>
                  ),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (i) => (
                  <MenuButton
                    items={[
                      { label: tr('users.create_new_link_2'), run: () => renew(i) },
                      {
                        label: tr('common.withdraw'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            verb: 'recall',
                            name: i.name || i.email,
                            effect: tr('users.the_link_you_sent_stops_working_at'),
                            path: `${INVITES}/${i.id}`,
                            refresh: [INVITES],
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
      {link && <InviteLink {...link} onClose={() => setLink(null)} />}
    </>
  );
}

function NewService({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('');
  const [role, setRole] = useState('user');
  return (
    <FormDialog
      title={tr('users.new_service_account')}
      action={tr('common.create')}
      onClose={onClose}
      validate={() => (name.trim() ? null : tr('common.enter_a_name'))}
      submit={async () => {
        const u = await api<User>('POST', PATH, { name: name.trim(), role, auto_groups: [], is_service_user: true });
        toast(tr('users.created_now_create_an_access_token', { name: name.trim() }));
        await invalidate(PATH);
        navigate(`/users/${u.id}`);
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus
        placeholder={tr('users.for_example_backup_script')}
      />
      <RoleField value={role} onChange={setRole} />
    </FormDialog>
  );
}

// ---- 一个用户 ----

export function UserPage({ id }: { id: string }) {
  const { can, user: me } = useSession();
  const q = useQuery<User[]>(PATH);
  const groups = useGroups();
  const peers = usePeers();
  const [editing, setEditing] = useState(false);
  const u = q.data?.find((x) => x.id === id);
  const edit = can('users', 'update');
  const block = (x: User) =>
    void confirm({
      title: x.is_blocked ? tr('users.restore', { name: x.name || x.email }) : tr('users.disable', { name: x.name || x.email }),
      body: x.is_blocked ? (
        <p>{tr('users.they_can_sign_in_again_and_their')}</p>
      ) : (
        <p>{x.is_service_user ? tr('users.its_access_tokens_stop_working_at') : tr('users.they_cant_sign_in_any_more_and')}</p>
      ),
      action: x.is_blocked ? tr('users.restore_2') : tr('common.disable'),
      danger: !x.is_blocked,
      run: () => api('PUT', `${PATH}/${x.id}`, userBody(x, { is_blocked: !x.is_blocked })),
    }).then((ok) => ok && void invalidate(PATH, '/api/peers'));
  return (
    <Page
      title={u ? u.name || u.email : tr('users.user')}
      back={
        u?.is_service_user
          ? { href: '/users/service', label: tr('users.service_accounts') }
          : { href: '/users', label: tr('common.users') }
      }
      actions={
        u && (
          <>
            {edit && <Button onClick={() => setEditing(true)}>{tr('common.edit')}</Button>}
            {u.id !== me.id && (
              <MenuButton
                items={[
                  edit &&
                    !u.pending_approval && {
                      label: u.is_blocked ? tr('users.restore_2') : tr('common.disable'),
                      run: () => block(u),
                    },
                  can('users', 'delete') && {
                    label: tr('common.delete'),
                    danger: true,
                    run: () =>
                      void askDelete({
                        name: u.name || u.email,
                        effect: u.is_service_user
                          ? tr('users.its_access_tokens_stop_working_at')
                          : tr('users.their_devices_are_removed_from_the'),
                        path: `${PATH}/${u.id}`,
                        refresh: [PATH, '/api/peers', '/api/groups'],
                        leave: u.is_service_user ? '/users/service' : '/users',
                      }),
                  },
                ]}
              />
            )}
          </>
        )
      }
    >
      <Load q={q}>
        {() =>
          !u ? (
            <Empty title={tr('users.this_user_doesnt_exist_it_may_have')} />
          ) : (
            <>
              {u.pending_approval && edit && (
                <Notice kind="warn" action={<Approve u={u} />}>
                  {tr('users.waiting_for_approval_they_cant_sign')}
                </Notice>
              )}
              <Facts
                items={[
                  ...(u.is_service_user ? [] : ([[tr('common.email'), u.email]] as [string, string][])),
                  [tr('common.role'), roleName(u.role)],
                  [tr('common.status'), state(u)],
                  ...(u.is_service_user
                    ? []
                    : ([
                        [tr('common.last_sign_in'), isNever(u.last_login) ? tr('common.never') : dateTime(u.last_login)],
                        [
                          tr('users.new_devices_go_to'),
                          <Tags items={u.auto_groups.map(groups.name)} none={tr('common.not_set')} />,
                        ],
                      ] as [string, Children][])),
                ]}
              />
              {!u.is_service_user && (
                <Section title={tr('common.devices')}>
                  <Table
                    label={tr('common.devices')}
                    rows={(peers.data ?? []).filter((p) => p.user_id === u.id)}
                    id={(p) => p.id}
                    onRow={(p) => navigate(`/peers/${p.id}`)}
                    empty={<Empty title={tr('users.this_user_has_no_devices_yet')} />}
                    columns={[
                      {
                        id: 'name',
                        title: tr('common.name'),
                        sort: (p) => p.name,
                        cell: (p) => (
                          <A class="strong" href={`/peers/${p.id}`}>
                            {p.name}
                          </A>
                        ),
                      },
                      {
                        id: 'state',
                        title: tr('common.status'),
                        cell: (p) => (
                          <Status tone={p.connected ? 'good' : 'off'}>
                            {p.connected ? tr('common.online') : tr('common.offline')}
                          </Status>
                        ),
                      },
                      { id: 'ip', title: tr('common.address'), cell: (p) => <span class="addr">{p.ip}</span> },
                      {
                        id: 'seen',
                        title: tr('common.last_seen'),
                        wide: true,
                        cell: (p) => (p.connected ? tr('common.now') : ago(p.last_seen)),
                      },
                    ]}
                  />
                </Section>
              )}
              {(u.is_service_user || u.id === me.id) && <Tokens userId={u.id} />}
              {editing && <EditUser u={u} onClose={() => setEditing(false)} />}
            </>
          )
        }
      </Load>
    </Page>
  );
}

function EditUser({ u, onClose }: { u: User; onClose: () => void }) {
  const { can, user: me } = useSession();
  const groups = useGroups();
  const [role, setRole] = useState(u.role);
  const [gs, setGs] = useState(u.auto_groups);
  return (
    <FormDialog
      title={tr('users.edit', { name: u.name || u.email })}
      action={tr('common.save')}
      onClose={onClose}
      submit={async () => {
        await api('PUT', `${PATH}/${u.id}`, userBody(u, { role, auto_groups: gs }));
        toast(tr('common.saved'));
        await invalidate(PATH);
      }}
    >
      {u.id === me.id ? (
        <p class="hint">{tr('users.you_cant_change_your_own_role')}</p>
      ) : (
        <RoleField value={role} onChange={setRole} was={u.role} />
      )}
      {!u.is_service_user && (
        <PickField
          label={tr('common.groups')}
          hint={tr('users.devices_this_user_adds_from_now_on')}
          items={groups.items}
          value={gs}
          onChange={setGs}
          onCreate={can('groups', 'create') ? createGroup : undefined}
          createLabel={tr('common.new_group')}
        />
      )}
    </FormDialog>
  );
}

// ---- 访问令牌 ----

export function Tokens({ userId }: { userId: string }) {
  const { can, user: me } = useSession();
  const path = `${PATH}/${userId}/tokens`;
  const q = useQuery<PersonalAccessToken[]>(path);
  const [adding, setAdding] = useState(false);
  const mine = userId === me.id;
  return (
    <Section
      title={tr('users.access_tokens')}
      lead={tr('users.scripts_use_it_to_call_the_api_with')}
      actions={(mine || can('pats', 'create')) && <Button onClick={() => setAdding(true)}>{tr('users.new_token')}</Button>}
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('users.access_tokens')}
            rows={all}
            id={(t) => t.id}
            empty={<Empty title={tr('users.no_access_tokens_yet')} />}
            columns={[
              { id: 'name', title: tr('common.name'), sort: (t) => t.name, cell: (t) => <span class="strong">{t.name}</span> },
              {
                id: 'expires',
                title: tr('common.expires'),
                sort: (t) => new Date(t.expiration_date).getTime(),
                cell: (t) =>
                  new Date(t.expiration_date).getTime() < Date.now() ? (
                    <Status tone="off">{tr('common.expired')}</Status>
                  ) : (
                    <span title={dateTime(t.expiration_date)}>{ago(t.expiration_date)}</span>
                  ),
              },
              {
                id: 'used',
                title: tr('common.last_used'),
                wide: true,
                cell: (t) => <span title={dateTime(t.last_used)}>{ago(t.last_used)}</span>,
              },
              { id: 'created', title: tr('users.created'), wide: true, cell: (t) => dateTime(t.created_at) },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (t) => (
                  <MenuButton
                    items={[
                      (mine || can('pats', 'delete')) && {
                        label: tr('common.delete'),
                        danger: true,
                        run: () =>
                          void askDelete({
                            name: t.name,
                            effect: tr('users.scripts_using_it_lose_access_at'),
                            path: `${path}/${t.id}`,
                            refresh: [path],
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
      {adding && <NewToken path={path} onClose={() => setAdding(false)} />}
    </Section>
  );
}

function NewToken({ path, onClose }: { path: string; onClose: () => void }) {
  const [name, setName] = useState('');
  const [days, setDays] = useState(90);
  const [token, setToken] = useState('');
  if (token)
    return (
      <Dialog
        title={tr('users.save_the_token_now')}
        onClose={onClose}
        footer={
          <Button kind="primary" onClick={onClose}>
            {tr('common.i_have_saved_it')}
          </Button>
        }
      >
        <div class="prose">
          <p>{tr('users.you_cant_see_it_again_after_closing')}</p>
          <Secret text={token} label={tr('users.copy_token')} />
          <p class="hint">{tr('users.send_it_with_requests_as')}</p>
        </div>
      </Dialog>
    );
  return (
    <FormDialog
      title={tr('users.new_access_token')}
      action={tr('common.create')}
      onClose={onClose}
      validate={() =>
        !name.trim()
          ? tr('common.enter_a_name')
          : !(days >= 1 && days <= 365)
            ? tr('common.the_validity_must_be_between_1_and')
            : null
      }
      submit={async () => {
        const r = await api<{ plain_token: string }>('POST', path, { name: name.trim(), expires_in: Math.round(days) });
        await invalidate(path);
        setToken(r.plain_token);
        return false;
      }}
    >
      <TextField
        label={tr('common.name')}
        value={name}
        onChange={setName}
        autofocus
        placeholder={tr('users.for_example_terraform')}
      />
      <NumberField label={tr('common.valid_for')} unit={tr('common.days')} value={days} onChange={setDays} min={1} max={365} />
    </FormDialog>
  );
}
