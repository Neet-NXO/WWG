import type { ComponentType } from 'preact';
import { useState } from 'preact/hooks';
import { type Module, useSession } from '../session.tsx';
import { Button, Page, Tabs } from '../ui/core.tsx';
import { EditStream, EventStreams } from './event-streams.tsx';
import { EditChannel, Notifications } from './notifications.tsx';
import { tr } from '../lib/i18n.ts';

interface Pane {
  id: string;
  href: string;
  /** 权限模块，也是功能的名字。 */
  module: Module;
  label: string;
  lead: string;
  body: ComponentType;
  /** 右上角的按钮和它打开的表单。 */
  add: { label: string; Form: ComponentType<{ onClose: () => void }> };
}

const panes: Pane[] = [
  {
    id: 'notifications',
    href: '/integrations',
    module: 'notifications',
    label: tr('integrations.notifications'),
    lead: tr('integrations.hear_about_it_when_something'),
    body: Notifications,
    add: { label: tr('integrations.add_notification'), Form: EditChannel },
  },
  {
    id: 'events',
    href: '/integrations/events',
    module: 'event_streaming',
    label: tr('integrations.event_streaming'),
    lead: tr('integrations.sends_records_to_your_log_system'),
    body: EventStreams,
    add: { label: tr('integrations.add_destination'), Form: EditStream },
  },
];

export function Integrations({ tab }: { tab?: string }) {
  const { can } = useSession();
  const [adding, setAdding] = useState(false);
  const shown = panes.filter((p) => can(p.module));
  const at = shown.find((p) => p.id === tab) ?? shown[0];
  if (!at) return <Page title={tr('integrations.integrations')}>{tr('integrations.nothing_here_for_you')}</Page>;
  return (
    <Page
      title={tr('integrations.integrations')}
      lead={at.lead}
      actions={
        can(at.module, 'create') && (
          <Button kind="primary" onClick={() => setAdding(true)}>
            {at.add.label}
          </Button>
        )
      }
    >
      {shown.length > 1 && <Tabs current={at.id} items={shown.map(({ id, label, href }) => ({ id, label, href }))} />}
      <at.body key={at.id} />
      {adding && <at.add.Form onClose={() => setAdding(false)} />}
    </Page>
  );
}
