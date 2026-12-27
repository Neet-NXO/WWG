import { useState } from 'preact/hooks';
import { api } from '../api/client.ts';
import { invalidate, useQuery } from '../api/query.ts';
import type { BundleParameters, Job, Peer } from '../api/types.ts';
import { ago, count, dateTime } from '../lib/format.ts';
import { useSession } from '../session.tsx';
import { Button, confirm, Empty, Load, MenuButton, Notice, Section, Status, toast } from '../ui/core.tsx';
import { FormDialog, NumberField, SegmentedField, SelectField, SwitchField } from '../ui/form.tsx';
import { Table } from '../ui/table.tsx';
import { rich, say, tr } from '../lib/i18n.ts';

/** 接口按份数要日志，一份 1000 行，设备最多取 20 份。 */
const LINES = 1000;
const FILES = ['1', '5', '10', '20'] as const;

type Hide = 'nothing' | 'public' | 'all';
const hides: Record<Hide, Pick<BundleParameters, 'anonymize' | 'anonymize_level'>> = {
  nothing: { anonymize: false },
  public: { anonymize: true, anonymize_level: 'default' },
  all: { anonymize: true, anonymize_level: 'strict' },
};
const hidden = (p: BundleParameters) =>
  !p.anonymize
    ? tr('jobs.nothing_hidden')
    : p.anonymize_level === 'strict'
      ? tr('jobs.all_addresses_and_names_hidden')
      : tr('jobs.public_addresses_hidden');

export function Jobs({ peer }: { peer: Peer }) {
  const { can } = useSession();
  const path = `/api/peers/${peer.id}/jobs`;
  const q = useQuery<Job[]>(path, 5000);
  const [adding, setAdding] = useState(false);
  const allowed = peer.local_flags?.remote_jobs_allowed;
  const busy = !!q.data?.some((j) => j.status === 'pending');
  const remove = async (j: Job) => {
    const ok = await confirm({
      title: tr('jobs.delete_this_one'),
      body: <p>{tr('jobs.collected_and_cant_be_downloaded', { at: dateTime(j.created_at) })}</p>,
      action: tr('common.delete'),
      run: () => api('DELETE', `/api/wwg/jobs/${j.id}`),
    });
    if (!ok) return;
    toast(tr('common.deleted'));
    void invalidate(path);
  };
  return (
    <Section
      title={tr('jobs.diagnostics')}
      lead={tr('jobs.what_is_collected_and_kept')}
      actions={
        can('remote_jobs', 'create') && (
          <Button disabled={!peer.connected || allowed === false || busy} onClick={() => setAdding(true)}>
            {tr('jobs.collect_diagnostics')}
          </Button>
        )
      }
    >
      {allowed === false ? (
        <Notice>{rich('jobs.allow_it_on_the_device', {}, { code: (x) => <code>{x}</code> })}</Notice>
      ) : (
        !peer.connected && <Notice>{tr('jobs.the_device_is_offline')}</Notice>
      )}
      <Load q={q}>
        {(jobs) => (
          <Table
            label={tr('jobs.diagnostics')}
            rows={jobs}
            id={(j) => j.id}
            initialSort={{ id: 'at', desc: true }}
            empty={<Empty title={tr('jobs.nothing_collected_yet')} />}
            columns={[
              {
                id: 'at',
                title: tr('common.time'),
                sort: (j) => new Date(j.created_at).getTime(),
                cell: (j) => <span title={dateTime(j.created_at)}>{ago(j.created_at)}</span>,
              },
              {
                id: 'status',
                title: tr('common.status'),
                cell: (j) =>
                  j.status === 'pending' ? (
                    <Status tone="warn">
                      {j.workload.parameters.bundle_for
                        ? tr('jobs.recording_for_minutes', { n: j.workload.parameters.bundle_for_time })
                        : tr('common.in_progress')}
                    </Status>
                  ) : j.status === 'succeeded' ? (
                    <Status tone="good">{tr('jobs.completed')}</Status>
                  ) : (
                    <Status tone="bad">
                      {tr('jobs.failed', { reason: j.failed_reason ? say(j.failed_reason) : tr('common.unknown_reason') })}
                    </Status>
                  ),
              },
              {
                id: 'what',
                title: tr('jobs.contents'),
                wide: true,
                cell: (j) => (
                  <span class="two">
                    <span>{tr('jobs.last_lines', { n: count(j.workload.parameters.log_file_count * LINES) })}</span>
                    <small>{hidden(j.workload.parameters)}</small>
                  </span>
                ),
              },
              {
                id: 'file',
                title: '',
                class: 'tight',
                cell: (j) =>
                  j.workload.result.upload_key &&
                  can('remote_jobs', 'create') && (
                    <a class="btn quiet" href={`/api/wwg/jobs/${j.workload.result.upload_key}/bundle`} download>
                      {tr('jobs.download')}
                    </a>
                  ),
              },
              {
                id: 'menu',
                title: '',
                class: 'tight',
                cell: (j) =>
                  j.status !== 'pending' &&
                  can('remote_jobs', 'delete') && (
                    <MenuButton items={[{ label: tr('common.delete'), danger: true, run: () => void remove(j) }]} />
                  ),
              },
            ]}
          />
        )}
      </Load>
      {adding && <NewBundle path={path} onClose={() => setAdding(false)} />}
    </Section>
  );
}

function NewBundle({ path, onClose }: { path: string; onClose: () => void }) {
  const [files, setFiles] = useState<(typeof FILES)[number]>('10');
  const [wait, setWait] = useState(false);
  const [minutes, setMinutes] = useState(1);
  const [hide, setHide] = useState<Hide>('public');
  return (
    <FormDialog
      title={tr('jobs.collect_diagnostics')}
      action={tr('jobs.start')}
      center
      onClose={onClose}
      validate={() => (!wait || (minutes >= 1 && minutes <= 5) ? null : tr('jobs.the_recording_time_must_be_between'))}
      submit={async () => {
        const parameters: BundleParameters = {
          bundle_for: wait,
          bundle_for_time: wait ? minutes : 1,
          log_file_count: Number(files),
          ...hides[hide],
        };
        await api('POST', path, { workload: { type: 'bundle', parameters } });
        toast(tr('jobs.the_device_has_been_told_to_start'));
        await invalidate(path);
      }}
    >
      <SegmentedField
        label={tr('jobs.hide')}
        value={hide}
        onChange={setHide}
        options={[
          { value: 'nothing', label: tr('jobs.hide_nothing'), hint: tr('jobs.hide_nothing_hint') },
          { value: 'public', label: tr('jobs.hide_public'), hint: tr('jobs.hide_public_hint') },
          { value: 'all', label: tr('jobs.hide_all'), hint: tr('jobs.hide_all_hint') },
        ]}
      />
      <SelectField
        label={tr('jobs.logs')}
        value={files}
        onChange={setFiles}
        options={FILES.map((f) => ({ value: f, label: tr('jobs.last_lines', { n: count(Number(f) * LINES) }) }))}
      />
      <SwitchField
        label={tr('jobs.log_in_detail_for_a_while_first')}
        hint={tr('jobs.useful_when_you_can_reproduce_the')}
        checked={wait}
        onChange={setWait}
      />
      {wait && (
        <NumberField
          label={tr('jobs.recording_time')}
          value={minutes}
          onChange={setMinutes}
          min={1}
          max={5}
          unit={tr('jobs.minutes')}
        />
      )}
    </FormDialog>
  );
}
