import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate } from '../api/query.ts';
import type { SetupKey } from '../api/types.ts';
import { clock } from '../lib/format.ts';
import { createGroup, useGroups, useSession } from '../session.tsx';
import { Button, Dialog, Secret } from '../ui/core.tsx';
import { PaneTabs } from '../ui/fold.tsx';
import { FormDialog, PickField, SegmentedField } from '../ui/form.tsx';
import { QrCode } from '../ui/qr.tsx';
import { tr } from '../lib/i18n.ts';

/** 加入密钥只显示这一次，同时说明在设备上怎样用。 */
export function JoinSteps({ code }: { code: string }) {
  const [on, setOn] = useState<'computer' | 'android'>('computer');
  return (
    <>
      <PaneTabs
        label={tr('add_peer.which_kind_of_device')}
        value={on}
        onChange={setOn}
        items={[
          { id: 'computer', label: tr('add_peer.computer_or_server') },
          { id: 'android', label: tr('add_peer.android_phone') },
        ]}
      />
      {on === 'computer' ? (
        <ol class="steps">
          <li>{tr('add_peer.install_wwg_on_that_device_its')}</li>
          <li>
            {tr('add_peer.run_this_command_replacing_laptop')}
            <Secret text="sudo wwg join --name laptop" />
          </li>
          <li>
            {tr('add_peer.paste_this_setup_key_when_asked_it')}
            <Secret text={code} label={tr('add_peer.copy_setup_key')} />
          </li>
        </ol>
      ) : (
        <ol class="steps">
          <li>{tr('add_peer.install_the_wwg_app_and_open_it')}</li>
          <li>
            {tr('add_peer.tap_scan_and_point_it_at_this_code')}
            <QrCode text={code} label={tr('add_peer.setup_key_qr_code')} />
          </li>
          <li>
            {tr('add_peer.cant_scan_paste_this_setup_key')}
            <Secret text={code} label={tr('add_peer.copy_setup_key')} />
          </li>
        </ol>
      )}
    </>
  );
}

/** 管理员现场建一个加入密钥；普通用户取一个只能给自己加一台设备的。然后说明怎样加入。 */
export function AddPeer({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  return can('setup_keys', 'create') ? <AddAny onClose={onClose} /> : <AddMine onClose={onClose} />;
}

function AddMine({ onClose }: { onClose: () => void }) {
  const [k, setK] = useState<{ key: string; expires: string } | null>(null);
  if (k)
    return (
      <Joining
        code={k.key}
        onClose={onClose}
        note={tr('add_peer.valid_until_for_one_use', { clock: clock(Date.parse(k.expires)) })}
      />
    );
  return (
    <FormDialog
      title={tr('add_peer.add_my_device')}
      action={tr('add_peer.create_setup_key')}
      center
      onClose={onClose}
      submit={async () => {
        setK(await api<{ key: string; expires: string }>('POST', '/api/wwg/enroll'));
        return false;
      }}
    >
      <p>{tr('add_peer.the_setup_key_is_valid_for_one_hour')}</p>
    </FormDialog>
  );
}

function Joining({ code, note, onClose }: { code: string; note?: string; onClose: () => void }) {
  return (
    <Dialog
      title={tr('add_peer.join_from_the_device')}
      onClose={onClose}
      footer={
        <Button kind="primary" onClick={onClose}>
          {tr('common.done')}
        </Button>
      }
    >
      <JoinSteps code={code} />
      {note && <p class="muted">{note}</p>}
    </Dialog>
  );
}

function AddAny({ onClose }: { onClose: () => void }) {
  const { can } = useSession();
  const groups = useGroups();
  const [picked, setPicked] = useState<string[]>([]);
  const [uses, setUses] = useState<'one-off' | 'reusable'>('one-off');
  const [code, setCode] = useState<string | null>(null);

  if (code !== null) return <Joining code={code} onClose={onClose} />;
  return (
    <FormDialog
      title={tr('common.add_device')}
      action={tr('add_peer.create_setup_key')}
      center
      onClose={onClose}
      submit={async () => {
        const k = await api<SetupKey>('POST', '/api/setup-keys', {
          name: uses === 'one-off' ? tr('add_peer.add_one_device') : tr('add_peer.add_several_devices'),
          type: uses,
          expires_in: 86400,
          auto_groups: picked,
          usage_limit: uses === 'one-off' ? 1 : 0,
          ephemeral: false,
          allow_extra_dns_labels: false,
        });
        void invalidate('/api/setup-keys');
        setCode(k.key);
        return false;
      }}
    >
      <SegmentedField
        label={tr('add_peer.how_many_to_add')}
        value={uses}
        onChange={setUses}
        options={[
          { value: 'one-off', label: tr('add_peer.one'), hint: tr('add_peer.the_key_stops_working_after_one_use') },
          { value: 'reusable', label: tr('add_peer.several'), hint: tr('add_peer.reusable_for_24_hours_keep_it_to') },
        ]}
      />
      {can('groups') && (
        <PickField
          label={tr('common.groups_for_the_new_devices')}
          hint={tr('add_peer.access_policies_work_by_group_if')}
          items={groups.items.filter((g) => g.label !== 'All')}
          value={picked}
          onChange={setPicked}
          onCreate={can('groups', 'create') ? createGroup : undefined}
          createLabel={tr('common.new_group')}
        />
      )}
    </FormDialog>
  );
}
