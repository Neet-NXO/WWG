import { useState } from 'preact/hooks';
import { api, errorText } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { Account, EventStream } from '../api/types.ts';
import { ACCOUNTS, saveAccount } from '../lib/account.ts';
import { dateTime } from '../lib/format.ts';
import { bare, headerProblem, isUrl, STREAMS } from '../lib/integrations.ts';
import { useSession } from '../session.tsx';
import { Empty, Load, MenuButton, toast } from '../ui/core.tsx';
import { AreaField, FormDialog, SwitchField, TextField } from '../ui/form.tsx';
import { askDelete, enabledColumn } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { HeadersField, LastError, Retries } from './notifications.tsx';
import { tr } from '../lib/i18n.ts';

const target = (s: EventStream) => bare(s.config?.url ?? '');

export function EventStreams() {
  const { can } = useSession();
  const edit = can('event_streaming', 'update');
  const q = useQuery<EventStream[]>(STREAMS, 15_000);
  const [editing, setEditing] = useState<EventStream | null>(null);
  return (
    <>
      <Load q={q}>
        {(all) => (
          <>
            <Table
              label={tr('integrations.event_streaming')}
              rows={all}
              id={(s) => String(s.id)}
              onRow={edit ? setEditing : undefined}
              dim={(s) => !s.enabled}
              empty={
                <Empty title={tr('integrations.nothing_is_sent_out_yet')}>{tr('integrations.keep_records_longer_or')}</Empty>
              }
              columns={[
                enabledColumn<EventStream>({
                  name: target,
                  enabled: (s) => !!s.enabled,
                  save: (s, enabled) => ({
                    path: `${STREAMS}/${s.id}`,
                    body: { platform: s.platform, config: s.config ?? {}, enabled },
                  }),
                  refresh: [STREAMS],
                  disabled: !edit,
                }),
                {
                  id: 'to',
                  title: tr('integrations.send_to'),
                  sort: target,
                  cell: (s) => (
                    <span class="two">
                      <span class="strong">{target(s)}</span>
                      <LastError of={s} />
                    </span>
                  ),
                },
                {
                  id: 'since',
                  title: tr('integrations.added_on'),
                  wide: true,
                  sort: (s) => s.created_at ?? '',
                  cell: (s) => dateTime(s.created_at),
                },
                {
                  id: 'menu',
                  title: '',
                  class: 'tight',
                  cell: (s) => (
                    <MenuButton
                      items={[
                        edit && { label: tr('common.edit'), run: () => setEditing(s) },
                        can('event_streaming', 'delete') && {
                          label: tr('common.delete'),
                          danger: true,
                          run: () =>
                            void askDelete({
                              name: target(s),
                              effect: tr('integrations.new_records_stop_going_there'),
                              path: `${STREAMS}/${s.id}`,
                              refresh: [STREAMS],
                            }),
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
            {all.some((s) => s.last_error) && <Retries />}
            {all.length > 0 && <WithEmail />}
          </>
        )}
      </Load>
      {editing && <EditStream key={editing.id} s={editing} onClose={() => setEditing(null)} />}
    </>
  );
}

/** 对全部去处都有效的一项账号设置。 */
function WithEmail() {
  const { can } = useSession();
  const q = useQuery<Account[]>(can('accounts') ? ACCOUNTS : null);
  const a = q.data?.[0];
  if (!a?.settings.extra) return null;
  const { extra } = a.settings;
  return (
    <div class="after-table">
      <SwitchField
        label={tr('integrations.include_users_email')}
        hint={tr('integrations.without_it_records_carry_only')}
        checked={!!extra.user_email_mapping_enabled}
        disabled={!can('accounts', 'update')}
        onChange={(user_email_mapping_enabled) =>
          void saveAccount(a.id, { ...a.settings, extra: { ...extra, user_email_mapping_enabled } }).then(
            () => toast(tr('common.saved')),
            (e) => toast(errorText(e), 'bad'),
          )
        }
      />
    </div>
  );
}

export function EditStream({ s, onClose }: { s?: EventStream; onClose: () => void }) {
  const { has } = useSession();
  const [url, setUrl] = useState(s?.config?.url ?? '');
  const [headers, setHeaders] = useState(s?.config?.headers ?? '');
  const [template, setTemplate] = useState(s?.config?.body_template ?? '');
  return (
    <FormDialog
      title={s ? tr('common.edit_2', { name: target(s) }) : tr('integrations.add_destination')}
      action={s ? tr('common.save') : tr('common.add')}
      onClose={onClose}
      validate={() => (isUrl(url.trim()) ? headerProblem(headers) : tr('integrations.the_address_must_start_with'))}
      submit={async () => {
        const config = { url: url.trim(), headers: headers.trim(), body_template: template.trim() };
        const body = {
          platform: 'generic_http',
          config: Object.fromEntries(Object.entries(config).filter(([, v]) => v)),
          enabled: s?.enabled ?? true,
        };
        await (s ? api('PUT', `${STREAMS}/${s.id}`, body) : api('POST', STREAMS, body));
        toast(s ? tr('common.saved') : tr('integrations.test_event_arrived_there'));
        await invalidate(STREAMS);
      }}
    >
      <p class="hint">
        {has('network_traffic') ? tr('integrations.sends_the_activity_and_traffic') : tr('integrations.sends_the_activity_log')}
      </p>
      <TextField
        label={tr('common.address')}
        placeholder="https://logs.example.com/ingest"
        hint={tr('integrations.use_https_on_the_internet')}
        value={url}
        onChange={setUrl}
      />
      <HeadersField value={headers} onChange={setHeaders} saved={!!s} />
      <AreaField
        label={tr('integrations.body_template')}
        hint={tr('integrations.leave_empty_for_the_default_json', {
          fields: '{{.ID}} {{.Timestamp}} {{.Code}} {{.Message}} {{.InitiatorID}} {{.TargetID}} {{.Meta}} {{.Reference}}',
        })}
        value={template}
        onChange={setTemplate}
        placeholder={'{"text": "{{.Message}}"}'}
      />
    </FormDialog>
  );
}
