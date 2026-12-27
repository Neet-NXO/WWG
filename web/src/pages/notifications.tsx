import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { MailServer, NotifyChannel } from '../api/types.ts';
import { bare, CHANNELS, EVENT_TYPES, headerProblem, headerText, isUrl, MAIL, parseHeaders } from '../lib/integrations.ts';
import { splitList } from '../lib/net.ts';
import { useSession } from '../session.tsx';
import { Button, Empty, Facts, Load, MenuButton, Notice, Section, Tags, toast } from '../ui/core.tsx';
import { Part } from '../ui/fold.tsx';
import { AreaField, FormDialog, NumberField, PickField, SegmentedField, TextField } from '../ui/form.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { listText, say, tr } from '../lib/i18n.ts';

type Target = { emails?: string[]; url?: string; headers?: Record<string, string> };
const targetOf = (c: NotifyChannel) => (c.target ?? {}) as Target;
const whereTo = (c: NotifyChannel) =>
  c.type === 'email' ? listText(targetOf(c).emails ?? []) : bare(targetOf(c).url ?? '') || '—';

const channelBody = ({ id: _, last_error: __, ...c }: NotifyChannel, x: Partial<NotifyChannel> = {}) => ({ ...c, ...x });

/** 能通知的事件，名称由控制器给出。 */
function useEventTypes() {
  const q = useQuery<Record<string, string>>(EVENT_TYPES);
  const items = Object.entries(q.data ?? {}).map(([id, text]) => ({ id, label: say(text) }));
  return { items, name: (id: string) => items.find((x) => x.id === id)?.label ?? id };
}

export function Notifications() {
  const { can } = useSession();
  const edit = can('notifications', 'update');
  const q = useQuery<NotifyChannel[]>(CHANNELS, 15_000);
  const types = useEventTypes();
  const mail = useQuery<MailServer>(MAIL);
  const [editing, setEditing] = useState<NotifyChannel | null>(null);
  const [mailing, setMailing] = useState(false);
  const noMail = mail.data && !mail.data.host;
  return (
    <>
      <Load q={q}>
        {(all) => (
          <>
            {noMail && all.some((c) => c.type === 'email' && c.enabled) && (
              <Notice
                kind="warn"
                action={edit && <Button onClick={() => setMailing(true)}>{tr('integrations.set_up_mail_server')}</Button>}
              >
                {tr('integrations.emails_wont_be_sent_until')}
              </Notice>
            )}
            <Table
              label={tr('integrations.notifications')}
              rows={all}
              id={(c) => c.id}
              onRow={edit ? setEditing : undefined}
              dim={(c) => !c.enabled}
              empty={
                <Empty title={tr('integrations.no_notifications_yet')}>{tr('integrations.for_example_an_email_when')}</Empty>
              }
              columns={[
                enabledColumn<NotifyChannel>({
                  name: whereTo,
                  enabled: (c) => c.enabled,
                  save: (c, enabled) => ({ path: `${CHANNELS}/${c.id}`, body: channelBody(c, { enabled }) }),
                  refresh: [CHANNELS],
                  disabled: !edit,
                }),
                {
                  id: 'to',
                  title: tr('integrations.send_to'),
                  sort: whereTo,
                  cell: (c) => {
                    const { emails = [] } = targetOf(c);
                    return (
                      <span class="two">
                        <span class="strong">{emails[0] ?? whereTo(c)}</span>
                        <small>
                          {listText([
                            c.type === 'email' ? tr('integrations.by_email') : tr('integrations.to_a_url'),
                            emails.length > 1 && tr('core.more', { n: emails.length - 1 }),
                          ])}
                        </small>
                        <LastError of={c} />
                      </span>
                    );
                  },
                },
                {
                  id: 'events',
                  title: tr('integrations.events'),
                  cell: (c) =>
                    types.items.length > 0 && types.items.every((t) => c.event_types.includes(t.id)) ? (
                      tr('integrations.every_event')
                    ) : (
                      <Tags items={c.event_types.map(types.name)} max={2} />
                    ),
                },
                {
                  id: 'menu',
                  title: '',
                  class: 'tight',
                  cell: (c) => (
                    <MenuButton
                      items={[
                        edit && { label: tr('common.edit'), run: () => setEditing(c) },
                        can('notifications', 'delete') && {
                          label: tr('common.delete'),
                          danger: true,
                          run: () =>
                            void askDelete({
                              name: whereTo(c),
                              effect: tr('integrations.it_gets_no_more_notifications'),
                              path: `${CHANNELS}/${c.id}`,
                              refresh: [CHANNELS],
                            }),
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
            {all.some((c) => c.last_error) && <Retries />}
          </>
        )}
      </Load>
      {mail.data && edit && <Mail m={mail.data} onEdit={() => setMailing(true)} />}
      {editing && <EditChannel key={editing.id} c={editing} onClose={() => setEditing(null)} />}
      {mailing && mail.data && <EditMail m={mail.data} onClose={() => setMailing(false)} />}
    </>
  );
}

/** 最近一次没有送到的原因，送到了就不显示。 */
export const LastError = ({ of }: { of: { last_error?: string } }) =>
  of.last_error ? (
    <span class="status bad long">
      <i aria-hidden="true" />
      {tr('integrations.not_delivered', { reason: say(of.last_error) })}
    </span>
  ) : null;

/** 有没送到的时才显示。 */
export const Retries = () => <p class="footnote">{tr('integrations.undelivered_ones_are_retried')}</p>;

export function EditChannel({ c, onClose }: { c?: NotifyChannel; onClose: () => void }) {
  const { user } = useSession();
  const types = useEventTypes();
  const t = c ? targetOf(c) : {};
  const [type, setType] = useState<NotifyChannel['type']>(c?.type ?? 'email');
  // 多半是发给自己，先填好。
  const [emails, setEmails] = useState((t.emails ?? (user.email ? [user.email] : [])).join('\n'));
  const [url, setUrl] = useState(t.url ?? '');
  const [headers, setHeaders] = useState(headerText(t.headers));
  // 新建时默认通知全部事件；事件的清单可能还没有取到，所以先记成没有动过。
  const [events, setEvents] = useState<string[] | null>(c?.event_types ?? null);
  const chosen = events ?? types.items.map((x) => x.id);
  const list = splitList(emails);
  const wrong = list.find((x) => !/^[^@\s]+@[^@\s]+$/.test(x));
  return (
    <FormDialog
      title={c ? tr('integrations.edit_notification') : tr('integrations.add_notification')}
      action={c ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() =>
        type === 'email'
          ? list.length === 0
            ? tr('integrations.enter_at_least_one_email')
            : wrong
              ? tr('integrations.isnt_an_email_address', { bad: wrong })
              : chosen.length === 0
                ? tr('integrations.choose_at_least_one_event')
                : null
          : !isUrl(url.trim())
            ? tr('integrations.the_address_must_start_with')
            : (headerProblem(headers) ?? (chosen.length === 0 ? tr('integrations.choose_at_least_one_event') : null))
      }
      submit={async () => {
        const h = parseHeaders(headers) as Record<string, string>;
        const body = {
          type,
          target: type === 'email' ? { emails: list } : { url: url.trim(), headers: h },
          event_types: chosen,
          enabled: c?.enabled ?? true,
        };
        await (c ? api('PUT', `${CHANNELS}/${c.id}`, body) : api('POST', CHANNELS, body));
        toast(c ? tr('common.saved') : tr('integrations.notification_added'));
        await invalidate(CHANNELS);
      }}
    >
      <Part quiet title={tr('integrations.send_to')}>
        {!c && (
          <SegmentedField
            label={tr('common.type_2')}
            value={type}
            onChange={setType}
            options={[
              { value: 'email', label: tr('integrations.by_email') },
              { value: 'webhook', label: tr('integrations.to_a_url') },
            ]}
          />
        )}
        {type === 'email' ? (
          <AreaField
            label={tr('common.email')}
            hint={tr('integrations.one_per_line')}
            value={emails}
            onChange={setEmails}
            placeholder="ops@example.com"
          />
        ) : (
          <>
            <TextField
              label={tr('common.address')}
              hint={tr('integrations.posts_json_when_something')}
              value={url}
              onChange={setUrl}
              placeholder="https://hooks.example.com/wwg"
            />
            <HeadersField value={headers} onChange={setHeaders} saved={!!c} />
          </>
        )}
      </Part>
      <Part title={tr('integrations.events')} summary={tr('integrations.events_n', { n: chosen.length })}>
        <PickField
          label={tr('integrations.which_events')}
          items={types.items}
          value={chosen}
          onChange={setEvents}
          placeholder={tr('integrations.choose_events')}
        />
      </Part>
    </FormDialog>
  );
}

export function HeadersField({ value, onChange, saved }: { value: string; onChange: (v: string) => void; saved: boolean }) {
  return (
    <AreaField
      label={tr('integrations.extra_request_headers')}
      hint={saved && value ? tr('integrations.stars_keep_the_saved_value') : tr('integrations.one_per_line_like_authorization')}
      value={value}
      onChange={onChange}
      placeholder="Authorization: Bearer …"
    />
  );
}

// ---- 发信服务器 ----

function Mail({ m, onEdit }: { m: MailServer; onEdit: () => void }) {
  const { user } = useSession();
  const [busy, setBusy] = useState(false);
  const test = async () => {
    setBusy(true);
    try {
      await api('POST', `${MAIL}/test`, { to: user.email });
      toast(tr('integrations.sent_a_test_to', { email: user.email }));
    } catch (e) {
      toast(errorText(e), 'bad');
    }
    setBusy(false);
  };
  return (
    <Section
      title={tr('integrations.mail_server')}
      lead={tr('integrations.the_controller_sends_email_through')}
      actions={
        <>
          {m.host && (
            <Button busy={busy} onClick={() => void test()}>
              {tr('integrations.send_a_test')}
            </Button>
          )}
          <Button onClick={onEdit}>{m.host ? tr('common.edit') : tr('integrations.set_up')}</Button>
        </>
      }
    >
      {m.host && (
        <Facts
          items={[
            [tr('integrations.server'), `${m.host}:${m.port}`],
            [tr('integrations.sender'), m.from],
          ]}
        />
      )}
    </Section>
  );
}

const ports: Record<MailServer['security'], number> = { tls: 465, starttls: 587, none: 25 };

function EditMail({ m, onClose }: { m: MailServer; onClose: () => void }) {
  const [host, setHost] = useState(m.host);
  const [security, setSecurity] = useState(m.security);
  const [port, setPort] = useState(m.port || ports[m.security]);
  const [username, setUsername] = useState(m.username);
  const [password, setPassword] = useState('');
  const [from, setFrom] = useState(m.from);
  return (
    <FormDialog
      title={tr('integrations.mail_server')}
      action={tr('common.save')}
      onClose={onClose}
      validate={() =>
        !host.trim()
          ? null
          : !(port >= 1 && port <= 65535)
            ? tr('integrations.enter_a_port')
            : !/^[^@\s]+@[^@\s]+$/.test(from.trim())
              ? tr('integrations.enter_the_senders_email')
              : null
      }
      submit={async () => {
        await api('PUT', MAIL, {
          host: host.trim(),
          port,
          security,
          username: username.trim(),
          from: from.trim(),
          ...(password ? { password } : {}),
        });
        toast(tr('common.saved'));
        await invalidate(MAIL);
      }}
    >
      <TextField
        label={tr('integrations.server')}
        hint={tr('integrations.leave_empty_to_stop_sending')}
        value={host}
        onChange={setHost}
        placeholder="smtp.example.com"
      />
      <SegmentedField
        label={tr('integrations.encryption')}
        value={security}
        onChange={(v) => {
          // 端口还是上一种的惯例，就跟着换。
          if (port === ports[security]) setPort(ports[v]);
          setSecurity(v);
        }}
        options={[
          { value: 'tls', label: 'TLS' },
          { value: 'starttls', label: 'STARTTLS' },
          { value: 'none', label: tr('integrations.not_encrypted') },
        ]}
      />
      <NumberField label={tr('integrations.port')} min={1} max={65535} value={port} onChange={setPort} />
      <TextField
        label={tr('integrations.username')}
        hint={tr('integrations.leave_empty_if_no_sign_in')}
        value={username}
        onChange={setUsername}
      />
      <TextField
        label={tr('common.password')}
        type="password"
        autocomplete="new-password"
        hint={m.password_set ? tr('common.leave_empty_to_keep_the_current_one') : undefined}
        value={password}
        onChange={setPassword}
      />
      <TextField label={tr('integrations.sender')} value={from} onChange={setFrom} placeholder="wwg@example.com" />
    </FormDialog>
  );
}
