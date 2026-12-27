import { type ButtonHTMLAttributes, type ComponentChildren, createContext } from 'preact';
import { useContext, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { errorText } from '../api/client.ts';
import type { Query } from '../api/query.ts';
import { dateTime } from '../lib/format.ts';
import { navigate } from '../lib/router.ts';
import { FoldButton, useFold, usePhone, useTabInView } from './fold.tsx';
import { Alert, Back, Check, Close, Copy, Help, Menu, More } from './icons.tsx';
import { listText, tr } from '../lib/i18n.ts';

export type Children = ComponentChildren;

export function cx(...a: (string | false | null | undefined)[]): string {
  return a.filter(Boolean).join(' ');
}

/** 站内链接。保留新标签页打开等浏览器自带的行为。 */
export function A({
  href,
  children,
  ...rest
}: {
  href: string;
  children: Children;
  class?: string;
  'aria-current'?: 'page';
  'aria-label'?: string;
}) {
  return (
    <a
      {...rest}
      href={href}
      onClick={(e) => {
        if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        e.stopPropagation();
        navigate(href);
      }}
    >
      {children}
    </a>
  );
}

type ButtonKind = 'primary' | 'plain' | 'quiet' | 'danger';

export function Button({
  kind = 'plain',
  busy,
  children,
  class: cls,
  ...rest
}: {
  kind?: ButtonKind;
  busy?: boolean;
  children: Children;
  class?: string;
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'class' | 'className'>) {
  return (
    <button type="button" {...rest} class={cx('btn', kind, busy && 'busy', cls)} disabled={busy || rest.disabled}>
      {children}
    </button>
  );
}

export function LinkButton({ href, children }: { href: string; children: Children }) {
  return (
    <A href={href} class="btn plain">
      {children}
    </A>
  );
}

export function IconButton({
  label,
  children,
  ...rest
}: { label: string; children: Children } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" class="icon-btn" aria-label={label} title={label} {...rest}>
      {children}
    </button>
  );
}

// ---- 页面骨架 ----

/** 打开左侧菜单。手机上菜单平时收着，按钮在每页的标题左边。 */
export const MenuContext = createContext<(() => void) | null>(null);

export function Page({
  title,
  lead,
  back,
  actions,
  children,
}: {
  title: Children;
  lead?: Children;
  back?: { href: string; label: string };
  actions?: Children;
  children: Children;
}) {
  useEffect(() => {
    if (typeof title === 'string') document.title = title;
  }, [title]);
  const phone = usePhone();
  const openMenu = useContext(MenuContext);
  const [help, setHelp] = useState(false);
  // 有的语言词长，标题和按钮在手机上排不下一行。标题要认得出来，所以让按钮只剩加号。
  const head = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const { classList } = head.current!;
    classList.remove('tight');
    const h1 = head.current!.querySelector('h1')!;
    classList.toggle('tight', phone && h1.scrollWidth > h1.clientWidth);
  });
  // 一句话的说明在手机上先收起来，点标题旁边的问号再看；设备状态这类内容照常显示。
  const text = typeof lead === 'string';
  return (
    <main class="page">
      <header class="page-head" ref={head}>
        {phone && back ? (
          <A class="icon-btn" href={back.href} aria-label={tr('core.back_to', { label: back.label })}>
            <Back />
          </A>
        ) : (
          phone &&
          openMenu && (
            <button type="button" class="icon-btn" aria-label={tr('core.open_menu')} onClick={openMenu}>
              <Menu />
            </button>
          )
        )}
        <div>
          {back && !phone && (
            <A class="back" href={back.href}>
              {back.label}
            </A>
          )}
          <h1>{title}</h1>
          {lead && !phone && <p class="lead">{lead}</p>}
        </div>
        {phone && text && (
          <button
            type="button"
            class="icon-btn"
            aria-label={tr('core.what_this_page_is_for')}
            aria-expanded={help}
            onClick={() => setHelp(!help)}
          >
            <Help />
          </button>
        )}
        {actions && <div class="actions">{actions}</div>}
      </header>
      {phone && lead && (!text || help) && <p class="lead">{lead}</p>}
      {children}
    </main>
  );
}

export function Section({
  title,
  lead,
  actions,
  children,
}: {
  title: Children;
  lead?: Children;
  actions?: Children;
  children: Children;
}) {
  const fold = useFold();
  const shut = !!fold && !fold.open;
  return (
    <section class={cx('section', fold && 'fold')}>
      <header class="section-head">
        <div>
          <h2>{fold ? <FoldButton fold={fold} title={title} /> : title}</h2>
          {lead && !shut && <p class="lead">{lead}</p>}
        </div>
        {actions && !shut && <div class="actions">{actions}</div>}
      </header>
      <div id={fold?.id} class="fold-body" hidden={shut}>
        {children}
      </div>
    </section>
  );
}

export function Tabs({
  items,
  current,
}: {
  items: { id: string; label: string; href: string; count?: number }[];
  current: string;
}) {
  const strip = useTabInView(current);
  return (
    <nav class="tabs" ref={strip} aria-label={tr('core.sections_of_this_page')}>
      {items.map((t) => (
        <A key={t.id} href={t.href} aria-current={t.id === current ? 'page' : undefined}>
          {t.label}
          {t.count !== undefined && <span class="count">{t.count}</span>}
        </A>
      ))}
    </nav>
  );
}

/** 成对的名称和值。 */
export function Facts({ items }: { items: [string, Children][] }) {
  return (
    <dl class="facts">
      {items.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Empty({ title, children, action }: { title: string; children?: Children; action?: Children }) {
  return (
    <div class="empty">
      <p class="empty-title">{title}</p>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function Notice({
  kind = 'info',
  children,
  action,
}: {
  kind?: 'info' | 'warn' | 'bad';
  children: Children;
  action?: Children;
}) {
  return (
    <div class={`notice ${kind}`} role={kind === 'bad' ? 'alert' : undefined}>
      {kind !== 'info' && <Alert />}
      <div>{children}</div>
      {action}
    </div>
  );
}

/** 读取失败时给出原因和重试，读取中保持安静。 */
export function Load<T>({ q, children }: { q: Query<T>; children: (data: T) => Children }) {
  if (q.data !== undefined) {
    return (
      <>
        {q.error && (
          <Notice kind="warn" action={<Button onClick={q.reload}>{tr('common.retry')}</Button>}>
            {tr('core.couldnt_refresh_showing_the_last', { message: q.error.message })}
          </Notice>
        )}
        {children(q.data)}
      </>
    );
  }
  if (q.error) {
    return (
      <Notice kind="bad" action={q.error.status === 403 ? undefined : <Button onClick={q.reload}>{tr('common.retry')}</Button>}>
        {q.error.message}
      </Notice>
    );
  }
  return <p class="loading">{tr('core.loading')}</p>;
}

// ---- 小件 ----

export type Tone = 'good' | 'warn' | 'bad' | 'off' | 'plain';

export function Status({ tone, children }: { tone: Tone; children: Children }) {
  return (
    <span class={`status ${tone}`}>
      <i aria-hidden="true" />
      {children}
    </span>
  );
}

/** 记录列表里的时间。窄屏上不写今年的年份，留地方给别的列。 */
export function When({ t }: { t: string }) {
  const s = dateTime(t);
  const year = `${new Date().getFullYear()}-`;
  if (!s.startsWith(year)) return <span class="nowrap">{s}</span>;
  return (
    <span class="nowrap">
      <span class="wide">{year}</span>
      {s.slice(year.length)}
    </span>
  );
}

export function Tag({ children, title }: { children: Children; title?: string }) {
  return (
    <span class="tag" title={title}>
      {children}
    </span>
  );
}

/** 一串名称，多了就收起来。 */
export function Tags({ items, max = 3, none = tr('core.none') }: { items: string[]; max?: number; none?: string }) {
  if (items.length === 0) return <span class="muted">{none}</span>;
  const rest = items.slice(max);
  return (
    <span class="tags">
      {items.slice(0, max).map((x) => (
        <Tag key={x}>{x}</Tag>
      ))}
      {rest.length > 0 && <Tag title={listText(rest)}>{tr('core.more', { n: rest.length })}</Tag>}
    </span>
  );
}

export function CopyButton({ text, label = tr('core.copy') }: { text: string; label?: string }) {
  const [ok, setOk] = useState(false);
  useEffect(() => {
    if (!ok) return;
    const t = window.setTimeout(() => setOk(false), 1600);
    return () => window.clearTimeout(t);
  }, [ok]);
  return (
    <IconButton
      label={ok ? tr('core.copied') : label}
      onClick={(e) => {
        e.stopPropagation();
        void copyText(text).then((done) => (done ? setOk(true) : toast(tr('core.the_browser_blocked_copying_select'), 'bad')));
      }}
    >
      {ok ? <Check /> : <Copy />}
    </IconButton>
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // 不是 HTTPS 时没有剪贴板接口，退回老办法。
    const t = document.createElement('textarea');
    t.value = text;
    (document.querySelector('dialog[open]') ?? document.body).append(t);
    t.select();
    const ok = document.execCommand('copy');
    t.remove();
    return ok;
  }
}

export function Mono({ children, copy }: { children: string; copy?: boolean }) {
  return (
    <span class="addr">
      {children}
      {copy && <CopyButton text={children} />}
    </span>
  );
}

/** 需要逐字抄写的内容：密钥、命令、恢复码。 */
export function Secret({ text, label }: { text: string; label?: string }) {
  return (
    <div class="secret">
      <code>{text}</code>
      <CopyButton text={text} label={label} />
    </div>
  );
}

export interface MenuItem {
  label: string;
  run: () => void;
  danger?: boolean;
  disabled?: boolean;
  /** 几项里选一项时，正在用的那一项。 */
  current?: boolean;
}

export function MenuButton({
  items,
  label = tr('core.more_actions'),
  icon = <More />,
  children,
}: {
  items: (MenuItem | false | undefined)[];
  label?: string;
  icon?: Children;
  children?: Children;
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useDismiss(box, open, () => setOpen(false));
  const list = items.filter((x): x is MenuItem => !!x);
  if (list.length === 0) return null;
  const move = (e: KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const all = [...(box.current?.querySelectorAll<HTMLButtonElement>('[role=menuitem]:not(:disabled)') ?? [])];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    all[(i + (e.key === 'ArrowDown' ? 1 : -1) + all.length) % all.length]?.focus();
  };
  return (
    <div class="menu-box" ref={box} onKeyDown={move} onClick={(e) => e.stopPropagation()}>
      <button
        type="button"
        class={children ? 'menu-trigger' : 'icon-btn'}
        aria-label={children ? undefined : label}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {children ?? icon}
      </button>
      {open && (
        <div class="menu" role="menu">
          {list.map((m) => (
            <button
              type="button"
              role="menuitem"
              key={m.label}
              class={m.danger ? 'danger' : undefined}
              disabled={m.disabled}
              aria-current={m.current || undefined}
              onClick={() => {
                setOpen(false);
                m.run();
              }}
            >
              {m.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** 点外面或按 Esc 时收起。 */
export function useDismiss(ref: { current: HTMLElement | null }, active: boolean, close: () => void) {
  const f = useRef(close);
  f.current = close;
  useEffect(() => {
    if (!active) return;
    const down = (e: PointerEvent) => {
      if (!ref.current?.contains(e.target as Node)) f.current();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      f.current();
    };
    document.addEventListener('pointerdown', down, true);
    document.addEventListener('keydown', key, true);
    return () => {
      document.removeEventListener('pointerdown', down, true);
      document.removeEventListener('keydown', key, true);
    };
  }, [active, ref]);
}

// ---- 对话框 ----

export function Dialog({
  title,
  side,
  onClose,
  children,
  footer,
}: {
  title: string;
  /** 从右侧拉出，用于较长的表单。 */
  side?: boolean;
  onClose: () => void;
  children: Children;
  footer?: Children;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const pressed = useRef(false);
  useEffect(() => {
    const d = ref.current!;
    if (!d.open) d.showModal();
    // 没有指定焦点时，浏览器会选中右上角的关闭按钮；改为选中对话框本身。
    if (!d.querySelector('[autofocus]')) body.current!.focus();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={ref}
      class={side ? 'sheet' : 'center'}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      // 只有按下和松开都在背景上才算点了外面，拖选文字时不会误关。
      onPointerDown={(e) => {
        pressed.current = e.target === ref.current;
      }}
      onClick={(e) => {
        if (pressed.current && e.target === ref.current && !side) onClose();
      }}
    >
      <div class="dialog-body" ref={body} tabIndex={-1}>
        <header>
          <h2>{title}</h2>
          <IconButton label={tr('common.off')} onClick={onClose}>
            <Close />
          </IconButton>
        </header>
        <div class="dialog-content">{children}</div>
        {footer && <footer>{footer}</footer>}
      </div>
    </dialog>
  );
}

// ---- 提示与确认，放在最外层显示 ----

interface ToastItem {
  id: number;
  text: string;
  tone: 'good' | 'bad';
}
interface ConfirmItem {
  title: string;
  body: Children;
  action: string;
  danger: boolean;
  /** 要求输入这几个字才能继续。 */
  type?: string;
  run?: () => Promise<unknown>;
  done: (ok: boolean) => void;
}

let toasts: ToastItem[] = [];
let asking: ConfirmItem | null = null;
let seq = 0;
let render: () => void = () => {};

export function toast(text: string, tone: 'good' | 'bad' = 'good') {
  const id = ++seq;
  toasts = [...toasts.slice(-2), { id, text, tone }];
  render();
  window.setTimeout(
    () => {
      toasts = toasts.filter((t) => t.id !== id);
      render();
    },
    tone === 'bad' ? 8000 : 3500,
  );
}

/** 询问后执行 run；失败时把原因留在对话框里。返回是否做成了。 */
export function confirm(o: Omit<ConfirmItem, 'done' | 'danger'> & { danger?: boolean }): Promise<boolean> {
  return new Promise((resolve) => {
    asking = {
      danger: true,
      ...o,
      done: (ok) => {
        asking = null;
        render();
        resolve(ok);
      },
    };
    render();
  });
}

function ConfirmDialog({ item }: { item: ConfirmItem }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [typed, setTyped] = useState('');
  const go = async () => {
    setBusy(true);
    setError('');
    try {
      await item.run?.();
      item.done(true);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };
  return (
    <Dialog
      title={item.title}
      onClose={() => !busy && item.done(false)}
      footer={
        <>
          <Button onClick={() => item.done(false)} disabled={busy}>
            {tr('common.cancel')}
          </Button>
          <Button
            kind={item.danger ? 'danger' : 'primary'}
            busy={busy}
            disabled={!!item.type && typed !== item.type}
            onClick={go}
          >
            {item.action}
          </Button>
        </>
      }
    >
      <div class="prose">{item.body}</div>
      {item.type && (
        <label class="field">
          <span class="label">{tr('core.type_to_confirm', { type: item.type })}</span>
          <input value={typed} onInput={(e) => setTyped(e.currentTarget.value)} autocomplete="off" />
        </label>
      )}
      {error && <Notice kind="bad">{error}</Notice>}
    </Dialog>
  );
}

export function Overlays() {
  const [, bump] = useState(0);
  useEffect(() => {
    render = () => bump((n) => n + 1);
    return () => {
      render = () => {};
    };
  }, []);
  return (
    <>
      {asking && <ConfirmDialog key={asking.title} item={asking} />}
      <div class="toasts" role="status">
        {toasts.map((t) => (
          <div key={t.id} class={`toast ${t.tone}`}>
            {t.tone === 'good' ? <Check /> : <Alert />}
            {t.text}
          </div>
        ))}
      </div>
    </>
  );
}
