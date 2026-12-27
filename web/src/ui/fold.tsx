import { type ComponentChildren, createContext, type Ref } from 'preact';
import { useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { Chevron } from './icons.tsx';

// 手机上一页尽量不超过一屏：内容分成几节，一次只展开一节。宽屏照常全部排出来。

/** 与 styles.css 里“窄屏”的宽度相同。 */
const narrow = window.matchMedia('(max-width: 820px)');

export function usePhone(): boolean {
  const [on, set] = useState(narrow.matches);
  useEffect(() => {
    const f = () => set(narrow.matches);
    narrow.addEventListener('change', f);
    return () => narrow.removeEventListener('change', f);
  }, []);
  return on;
}

interface FoldState {
  phone: boolean;
  /** undefined 表示还没有点过，这时展开第一节。 */
  open: string | null | undefined;
  setOpen: (id: string | null) => void;
  first: { current: string | null };
  /** 第一次显示完之后为真，再出现的都是后来加上的。 */
  ready: { current: boolean };
}

const FoldContext = createContext<FoldState | null>(null);

export function Folds({ children }: { children: ComponentChildren }) {
  const phone = usePhone();
  const [open, setOpen] = useState<string | null | undefined>(undefined);
  const first = useRef<string | null>(null);
  const ready = useRef(false);
  useEffect(() => {
    ready.current = true;
  }, []);
  const value = useMemo(() => ({ phone, open, setOpen, first, ready }), [phone, open]);
  return <FoldContext.Provider value={value}>{children}</FoldContext.Provider>;
}

/** 一节自己要不要折起来。不在 Folds 里或者在宽屏上时返回 null。 */
export function useFold(openNew = false) {
  const c = useContext(FoldContext);
  const id = useId();
  if (c) c.first.current ??= id;
  useEffect(() => {
    if (openNew && c?.ready.current) c.setOpen(id);
  }, []);
  if (!c?.phone) return null;
  const open = (c.open === undefined ? c.first.current : c.open) === id;
  return { id, open, toggle: () => c.setOpen(open ? null : id) };
}

type Fold = NonNullable<ReturnType<typeof useFold>>;

export function FoldButton({ fold, title, summary }: { fold: Fold; title: ComponentChildren; summary?: ComponentChildren }) {
  const ref = useRef<HTMLButtonElement>(null);
  const shown = useRef(fold.open);
  useEffect(() => {
    // 上面那节收起后，刚展开的这节可能跑到屏幕外面。
    if (fold.open && !shown.current) ref.current?.scrollIntoView({ block: 'nearest' });
    shown.current = fold.open;
  }, [fold.open]);
  return (
    <button ref={ref} type="button" class="fold-head" aria-expanded={fold.open} aria-controls={fold.id} onClick={fold.toggle}>
      <span>{title}</span>
      {!fold.open && summary && <small>{summary}</small>}
      <Chevron />
    </button>
  );
}

/** 长表单里的一节。 */
export function Part({
  title,
  summary,
  action,
  quiet,
  openNew,
  children,
}: {
  title: string;
  /** 折起来时写在标题后面，不用展开就知道里面是什么。 */
  summary?: ComponentChildren;
  /** 标题右边的按钮，例如删除。 */
  action?: ComponentChildren;
  /** 宽屏上不写标题，也不画分隔线。 */
  quiet?: boolean;
  /** 后来加上的一节，加上就展开。 */
  openNew?: boolean;
  children: ComponentChildren;
}) {
  const fold = useFold(openNew);
  return (
    <fieldset class={`rule-edit ${quiet ? 'quiet' : ''} ${fold ? 'fold' : ''}`} aria-label={title}>
      {(fold || !quiet) && (
        <legend>
          {fold ? <FoldButton fold={fold} title={title} summary={summary} /> : title}
          {action}
        </legend>
      )}
      <div id={fold?.id} class="fold-body" hidden={!!fold && !fold.open}>
        {children}
      </div>
    </fieldset>
  );
}

/** 标签排不下一行时，把正在看的那个滚到中间。 */
export function useTabInView(current: string) {
  const ref = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const strip = ref.current!;
    const tab = strip.querySelector<HTMLElement>('[aria-current=page], [aria-selected=true]');
    if (tab) strip.scrollLeft = tab.offsetLeft - strip.offsetLeft - (strip.clientWidth - tab.offsetWidth) / 2;
  }, [current]);
  return ref;
}

/** 手机上几块内容只看其中一块，用它切换。 */
export function PaneTabs<T extends string>({
  label,
  value,
  onChange,
  items,
}: {
  label: string;
  value: T;
  onChange: (v: T) => void;
  items: { id: T; label: string }[];
}) {
  const strip = useTabInView(value);
  return (
    <div class="tabs" role="tablist" aria-label={label} ref={strip as Ref<HTMLDivElement>}>
      {items.map((t) => (
        <button key={t.id} type="button" role="tab" aria-selected={t.id === value} onClick={() => onChange(t.id)}>
          {t.label}
        </button>
      ))}
    </div>
  );
}
