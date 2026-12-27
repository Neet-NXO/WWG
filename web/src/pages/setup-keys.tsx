import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { SetupKey } from '../api/types.ts';
import { ago, dateTime, isNever } from '../lib/format.ts';
import { createGroup, useGroups, useSession } from '../session.tsx';
import { Button, confirm, Dialog, Empty, Load, MenuButton, Page, Status, Tags, toast } from '../ui/core.tsx';
import { FormDialog, NumberField, PickField, Filter, SegmentedField, SwitchField, TextField } from '../ui/form.tsx';
import { askDelete } from '../ui/item.tsx';
import { Table } from '../ui/table.tsx';
import { JoinSteps } from './add-peer.tsx';
import { rich, tr } from '../lib/i18n.ts';

const PATH = '/api/setup-keys';

function state(k: SetupKey) {
  if (k.revoked) return <Status tone="off">{tr('common.disabled')}</Status>;
  if (k.valid) return <Status tone="good">{tr('setup_keys.usable')}</Status>;
  if (k.usage_limit > 0 && k.used_times >= k.usage_limit) return <Status tone="off">{tr('setup_keys.used_up')}</Status>;
  return <Status tone="off">{tr('common.expired')}</Status>;
}

export function SetupKeys() {
  const { can } = useSession();
  const q = useQuery<SetupKey[]>(PATH);
  const groups = useGroups();
  const [show, setShow] = useState<'valid' | 'all'>('valid');
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<SetupKey | null>(null);
  const revoke = (k: SetupKey) =>
    void confirm({
      title: tr('setup_keys.disable', { name: k.name }),
      body: <p>{tr('setup_keys.it_cant_be_used_to_join_any_more')}</p>,
      action: tr('common.disable'),
      run: () => api('PUT', `${PATH}/${k.id}`, { revoked: true, auto_groups: k.auto_groups }),
    }).then((ok) => {
      if (!ok) return;
      toast(tr('common.disabled_2', { name: k.name }));
      void invalidate(PATH);
    });
  const remove = (k: SetupKey) =>
    void askDelete({
      name: k.name,
      effect: tr('setup_keys.it_stops_working_at_once_and'),
      path: `${PATH}/${k.id}`,
      refresh: [PATH],
    });

  return (
    <Page
      title={tr('common.setup_keys')}
      lead={tr('setup_keys.devices_join_the_network_with_it')}
      actions={
        can('setup_keys', 'create') && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {tr('setup_keys.new_setup_key')}
          </Button>
        )
      }
    >
      <Load q={q}>
        {(all) => (
          <Table
            label={tr('common.setup_keys')}
            rows={show === 'valid' ? all.filter((k) => k.valid) : all}
            id={(k) => k.id}
            initialSort={{ id: 'name' }}
            search={(k) => `${k.name} ${k.auto_groups.map(groups.name).join(' ')}`}
            searchLabel={tr('setup_keys.search_name_or_group')}
            filters={
              <Filter
                label={tr('common.filter')}
                value={show}
                onChange={setShow}
                options={[
                  { value: 'valid', label: tr('setup_keys.usable_2', { n: all.filter((k) => k.valid).length }) },
                  { value: 'all', label: tr('setup_keys.all', { n: all.length }) },
                ]}
              />
            }
            filterKey={show}
            dim={(k) => !k.valid}
            empty={
              <Empty title={all.length ? tr('setup_keys.no_usable_setup_keys') : tr('setup_keys.no_setup_keys_yet')}>
                {tr('setup_keys.create_one_and_devices_can_join')}
              </Empty>
            }
            columns={[
              {
                id: 'name',
                title: tr('common.name'),
                sort: (k) => k.name,
                cell: (k) => (
                  <span class="two">
                    <span class="strong">{k.name}</span>
                    <small>{k.key}</small>
                  </span>
                ),
              },
              { id: 'state', title: tr('common.status'), sort: (k) => (k.valid ? 0 : 1), cell: state },
              {
                id: 'uses',
                title: tr('setup_keys.used'),
                num: true,
                sort: (k) => k.used_times,
                cell: (k) =>
                  k.usage_limit > 0 ? `${k.used_times} / ${k.usage_limit}` : tr('setup_keys.times', { n: k.used_times }),
              },
              {
                id: 'groups',
                title: tr('setup_keys.new_devices_go_to'),
                wide: true,
                cell: (k) => <Tags items={k.auto_groups.map(groups.name)} none={tr('common.not_set')} />,
              },
              {
                id: 'kind',
                title: tr('setup_keys.device_type'),
                wide: true,
                cell: (k) => (k.ephemeral ? tr('setup_keys.ephemeral_deleted_after_going') : tr('setup_keys.permanent')),
              },
              {
                id: 'last',
                title: tr('common.last_used'),
                wide: true,
                sort: (k) => (isNever(k.last_used) ? 0 : new Date(k.last_used).getTime()),
                cell: (k) => <span title={dateTime(k.last_used)}>{ago(k.last_used)}</span>,
              },
              {
                id: 'expires',
                title: tr('common.expires'),
                wide: true,
                sort: (k) => new Date(k.expires).getTime(),
                cell: (k) => (
                  <span title={dateTime(k.expires)}>{isNever(k.expires) ? tr('common.never_expires') : ago(k.expires)}</span>
                ),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (k) => (
                  <MenuButton
                    items={[
                      k.valid && can('setup_keys', 'update') && { label: tr('setup_keys.edit_groups'), run: () => setEditing(k) },
                      k.valid && can('setup_keys', 'update') && { label: tr('common.disable'), run: () => revoke(k) },
                      can('setup_keys', 'delete') && { label: tr('common.delete'), danger: true, run: () => remove(k) },
                    ]}
                  />
                ),
              },
            ]}
          />
        )}
      </Load>
      {adding && <NewKey onClose={() => setAdding(false)} />}
      {editing && <EditKey k={editing} onClose={() => setEditing(null)} />}
    </Page>
  );
}

function NewKey({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [name, setName] = useState('');
  const [type, setType] = useState<'one-off' | 'reusable'>('one-off');
  const [limit, setLimit] = useState(0);
  const [days, setDays] = useState(7);
  const [picked, setPicked] = useState<string[]>([]);
  const [ephemeral, setEphemeral] = useState(false);
  const [labels, setLabels] = useState(false);
  const [code, setCode] = useState<string | null>(null);
  if (code !== null) {
    return (
      <Dialog
        title={tr('setup_keys.is_ready', { name })}
        onClose={onClose}
        footer={
          <Button kind="primary" onClick={onClose}>
            {tr('common.done')}
          </Button>
        }
      >
        <JoinSteps code={code} />
      </Dialog>
    );
  }
  return (
    <FormDialog
      title={tr('setup_keys.new_setup_key')}
      action={tr('common.create')}
      onClose={onClose}
      validate={() =>
        !name.trim()
          ? tr('common.enter_a_name')
          : !(days >= 1 && days <= 365)
            ? tr('common.the_validity_must_be_between_1_and')
            : type === 'reusable' && !(limit >= 0)
              ? tr('setup_keys.the_number_of_uses_must_be_0_or')
              : null
      }
      submit={async () => {
        const k = await api<SetupKey>('POST', PATH, {
          name: name.trim(),
          type,
          expires_in: Math.round(days * 86400),
          auto_groups: picked,
          usage_limit: type === 'one-off' ? 1 : Math.round(limit),
          ephemeral,
          allow_extra_dns_labels: labels,
        });
        void invalidate(PATH);
        setCode(k.key);
        return false;
      }}
    >
      <TextField
        label={tr('common.name')}
        placeholder={tr('setup_keys.for_example_home_devices')}
        value={name}
        onChange={setName}
        autofocus
      />
      <SegmentedField
        label={tr('setup_keys.number_of_uses')}
        value={type}
        onChange={setType}
        options={[
          { value: 'one-off', label: tr('setup_keys.once'), hint: tr('setup_keys.stops_working_after_one_device') },
          { value: 'reusable', label: tr('setup_keys.several_times'), hint: tr('setup_keys.can_be_used_again_and_again_until') },
        ]}
      />
      {type === 'reusable' && (
        <NumberField
          label={tr('setup_keys.use_limit')}
          hint={tr('setup_keys.enter_0_for_no_limit')}
          unit={tr('setup_keys.times_2')}
          min={0}
          value={limit}
          onChange={setLimit}
        />
      )}
      <NumberField
        label={tr('common.valid_for')}
        hint={tr('setup_keys.after_that_it_cant_be_used_to_join')}
        unit={tr('common.days')}
        min={1}
        max={365}
        value={days}
        onChange={setDays}
      />
      <PickField
        label={tr('common.groups_for_the_new_devices')}
        items={groups.items.filter((g) => g.label !== 'All')}
        value={picked}
        onChange={setPicked}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
      <SwitchField
        label={tr('common.ephemeral')}
        hint={tr('setup_keys.deleted_soon_after_going_offline')}
        checked={ephemeral}
        onChange={setEphemeral}
      />
      <SwitchField
        label={tr('setup_keys.devices_may_bring_extra_domain')}
        hint={rich('setup_keys.add_them_on_the_device', {}, { code: (x) => <code>{x}</code> })}
        checked={labels}
        onChange={setLabels}
      />
    </FormDialog>
  );
}

function EditKey({ k, onClose }: { k: SetupKey; onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [picked, setPicked] = useState(k.auto_groups);
  return (
    <FormDialog
      title={tr('common.edit_2', { name: k.name })}
      action={tr('common.save')}
      center
      onClose={onClose}
      submit={async () => {
        await api('PUT', `${PATH}/${k.id}`, { revoked: k.revoked, auto_groups: picked });
        toast(tr('common.saved'));
        await invalidate(PATH);
      }}
    >
      <PickField
        label={tr('common.groups_for_the_new_devices')}
        hint={tr('setup_keys.only_affects_devices_that_join_from')}
        items={groups.items.filter((g) => g.label !== 'All')}
        value={picked}
        onChange={setPicked}
        onCreate={can('groups', 'create') ? createGroup : undefined}
        createLabel={tr('common.new_group')}
      />
    </FormDialog>
  );
}
