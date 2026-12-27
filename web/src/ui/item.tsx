import { api, errorText } from '../api/client.ts';
import { invalidate } from '../api/query.ts';
import { navigate } from '../lib/router.ts';
import { confirm, toast } from './core.tsx';
import { Switch } from './form.tsx';
import type { Column } from './table.tsx';
import { tr } from '../lib/i18n.ts';

// 各个列表页都要做的两件事：删除一项，启用或停用一项。

/** 转到别的页面，等它换好。 */
export async function leave(href: string): Promise<void> {
  navigate(href);
  await new Promise((done) => setTimeout(done));
}

// 每种说法各写整句，其他语言里动词的位置和形式都不一样。
const verbs = {
  delete: {
    action: tr('common.delete'),
    ask: (name: string) => tr('item.delete', { name }),
    done: (name: string) => tr('item.deleted', { name }),
  },
  revoke: {
    action: tr('common.revoke'),
    ask: (name: string) => tr('item.revoke', { name }),
    done: (name: string) => tr('item.revoked', { name }),
  },
  remove: {
    action: tr('common.remove'),
    ask: (name: string) => tr('item.remove', { name }),
    done: (name: string) => tr('item.removed', { name }),
  },
  recall: {
    action: tr('common.withdraw'),
    ask: (name: string) => tr('item.withdraw_the_invitation_for', { name }),
    done: (name: string) => tr('item.withdrew_the_invitation_for', { name }),
  },
};

/** 询问后删除。返回是否真的删了。 */
export async function askDelete(o: {
  name: string;
  /** 说明删除之后会怎样。 */
  effect: string;
  path: string;
  refresh: string[];
  /** 在它自己的页面上删除时，删完先转到这里，免得再去读已经没有的内容。 */
  leave?: string;
  /** 不叫“删除”时换一种说法。 */
  verb?: keyof typeof verbs;
}): Promise<boolean> {
  const say = verbs[o.verb ?? 'delete'];
  const ok = await confirm({
    title: say.ask(o.name),
    body: <p>{o.effect}</p>,
    action: say.action,
    run: () => api('DELETE', o.path),
  });
  if (ok) {
    toast(say.done(o.name));
    if (o.leave) await leave(o.leave);
    void invalidate(...o.refresh);
  }
  return ok;
}

/** 列表最左边的启用开关。save 收到新的状态，返回要提交的路径和内容。 */
export function enabledColumn<T>(o: {
  name: (row: T) => string;
  enabled: (row: T) => boolean;
  save: (row: T, enabled: boolean) => { path: string; body: unknown };
  refresh: string[];
  disabled?: boolean;
}): Column<T> {
  const toggle = async (row: T, on: boolean) => {
    const { path, body } = o.save(row, on);
    try {
      await api('PUT', path, body);
      toast(on ? tr('item.enabled', { name: o.name(row) }) : tr('common.disabled_2', { name: o.name(row) }));
    } catch (e) {
      toast(errorText(e), 'bad');
    }
    await invalidate(...o.refresh);
  };
  return {
    id: 'on',
    title: '',
    class: 'tight-left',
    cell: (row) => (
      <Switch
        label={o.enabled(row) ? tr('item.disable', { name: o.name(row) }) : tr('item.enable', { name: o.name(row) })}
        checked={o.enabled(row)}
        disabled={o.disabled}
        onChange={(v) => void toggle(row, v)}
      />
    ),
  };
}
