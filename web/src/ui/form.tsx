import { useEffect, useId, useMemo, useRef, useState } from 'preact/hooks';
import { errorText } from '../api/client.ts';
import { Button, type Children, cx, Dialog, Notice, useDismiss } from './core.tsx';
import { Folds, usePhone } from './fold.tsx';
import { Check, Chevron, Close } from './icons.tsx';
import { tr } from '../lib/i18n.ts';

export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  children: (id: string) => Children;
}) {
  const id = useId();
  return (
    <div class={cx('field', error && 'invalid')}>
      <label class="label" for={id}>
        {label}
      </label>
      {children(id)}
      {error ? (
        <p class="error" role="alert">
          {error}
        </p>
      ) : (
        hint && <p class="hint">{hint}</p>
      )}
    </div>
  );
}

export function TextField({
  label,
  hint,
  error,
  value,
  onChange,
  type = 'text',
  ...rest
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  value: string;
  onChange: (v: string) => void;
  type?: 'text' | 'email' | 'password';
  name?: string;
  placeholder?: string;
  autocomplete?: 'username' | 'current-password' | 'new-password' | 'one-time-code' | 'name' | 'off';
  inputMode?: 'numeric';
  required?: boolean;
  autofocus?: boolean;
}) {
  return (
    <Field label={label} hint={hint} error={error}>
      {(id) => (
        <input
          autocomplete="off"
          spellcheck={false}
          {...rest}
          type={type as 'text'}
          id={id}
          value={value}
          aria-invalid={!!error}
          onInput={(e) => onChange(e.currentTarget.value)}
        />
      )}
    </Field>
  );
}

export function AreaField({
  label,
  hint,
  error,
  value,
  onChange,
  rows = 3,
  placeholder,
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  value: string;
  onChange: (v: string) => void;
  rows?: number;
  placeholder?: string;
}) {
  return (
    <Field label={label} hint={hint} error={error}>
      {(id) => (
        <textarea
          id={id}
          rows={rows}
          spellcheck={false}
          placeholder={placeholder}
          value={value}
          aria-invalid={!!error}
          onInput={(e) => onChange(e.currentTarget.value)}
        />
      )}
    </Field>
  );
}

export function NumberField({
  label,
  hint,
  error,
  value,
  onChange,
  unit,
  min,
  max,
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  value: number;
  onChange: (v: number) => void;
  unit?: string;
  min?: number;
  max?: number;
}) {
  return (
    <Field label={label} hint={hint} error={error}>
      {(id) => (
        <span class="with-unit">
          <input
            id={id}
            type="number"
            min={min}
            max={max}
            value={Number.isNaN(value) ? '' : value}
            aria-invalid={!!error}
            onInput={(e) => onChange(e.currentTarget.valueAsNumber)}
          />
          {unit && <span>{unit}</span>}
        </span>
      )}
    </Field>
  );
}

export interface Option<V extends string = string> {
  value: V;
  label: string;
  hint?: string;
}

export function SelectField<V extends string>({
  label,
  hint,
  error,
  value,
  onChange,
  options,
  placeholder,
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  value: V | '';
  onChange: (v: V) => void;
  options: Option<V>[];
  placeholder?: string;
}) {
  return (
    <Field label={label} hint={hint} error={error}>
      {(id) => <Select id={id} value={value} onChange={onChange} options={options} placeholder={placeholder} />}
    </Field>
  );
}

export function Select<V extends string>({
  id,
  value,
  onChange,
  options,
  placeholder,
  label,
}: {
  id?: string;
  value: V | '';
  onChange: (v: V) => void;
  options: Option<V>[];
  placeholder?: string;
  label?: string;
}) {
  return (
    <span class="select">
      <select id={id} value={value} aria-label={label} onChange={(e) => onChange(e.currentTarget.value as V)}>
        {placeholder !== undefined && (
          <option value="" disabled>
            {placeholder}
          </option>
        )}
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      <Chevron />
    </span>
  );
}

/** 几个选项并排，一眼能看全。 */
/** 列表上方的筛选。宽屏上并排列出，手机上放不下，改用下拉框。 */
export function Filter<V extends string>(p: { label: string; value: V; onChange: (v: V) => void; options: Option<V>[] }) {
  return usePhone() ? <Select {...p} /> : <Segmented {...p} />;
}

export function Segmented<V extends string>({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: V;
  onChange: (v: V) => void;
  options: Option<V>[];
}) {
  const name = useId();
  return (
    <div class="segmented" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <label key={o.value} class={cx(o.value === value && 'on')}>
          <input type="radio" name={name} checked={o.value === value} onChange={() => onChange(o.value)} />
          {o.label}
        </label>
      ))}
    </div>
  );
}

export function SegmentedField<V extends string>(p: {
  label: string;
  hint?: Children;
  value: V;
  onChange: (v: V) => void;
  options: Option<V>[];
}) {
  const now = p.options.find((o) => o.value === p.value);
  return (
    <div class="field">
      <span class="label">{p.label}</span>
      <Segmented {...p} />
      {(now?.hint || p.hint) && <p class="hint">{now?.hint ?? p.hint}</p>}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <input
      type="checkbox"
      role="switch"
      class="switch"
      aria-label={label}
      title={label}
      checked={checked}
      disabled={disabled}
      onClick={(e) => e.stopPropagation()}
      onChange={(e) => onChange(e.currentTarget.checked)}
    />
  );
}

export function SwitchField({
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  hint?: Children;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div class="field switch-field">
      <input
        type="checkbox"
        role="switch"
        class="switch"
        id={id}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.currentTarget.checked)}
      />
      <div>
        <label class="label" for={id}>
          {label}
        </label>
        {hint && <p class="hint">{hint}</p>}
      </div>
    </div>
  );
}

export interface PickItem {
  id: string;
  label: string;
  note?: string;
}

/** 下拉列表里最多画这么多项。 */
const MOST = 60;

/**
 * 从列表里挑一个或多个，可以搜索。
 * onCreate 给出后，可以把搜索的文字直接建成新的一项。
 */
export function PickField({
  label,
  hint,
  error,
  items,
  value,
  onChange,
  multiple = true,
  placeholder = tr('form.select'),
  onCreate,
  createLabel = tr('common.create'),
  onOpen,
  loading,
}: {
  label: string;
  hint?: Children;
  error?: string | null;
  items: PickItem[];
  value: string[];
  onChange: (v: string[]) => void;
  multiple?: boolean;
  placeholder?: string;
  onCreate?: (name: string) => Promise<string>;
  createLabel?: string;
  /** 打开列表时才去读内容很多的选项。 */
  onOpen?: () => void;
  loading?: boolean;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const [at, setAt] = useState(0);
  const [failed, setFailed] = useState('');
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const close = () => {
    setOpen(false);
    setText('');
  };
  useDismiss(box, open, close);
  useEffect(() => {
    if (open) onOpen?.();
  }, [open]);

  const names = useMemo(() => new Map(items.map((i) => [i.id, i])), [items]);
  const q = text.trim().toLowerCase();
  const matches = items.filter((i) => `${i.label} ${i.note ?? ''}`.toLowerCase().includes(q));
  // 有的列表上万项，全画出来会卡住，也没法翻着找。开头就对上的排在前面。
  if (q && matches.length > MOST)
    matches.sort((a, b) => Number(b.label.toLowerCase().startsWith(q)) - Number(a.label.toLowerCase().startsWith(q)));
  const found = matches.slice(0, MOST);
  const canCreate = !!onCreate && q !== '' && !items.some((i) => i.label.toLowerCase() === q);
  const total = found.length + (canCreate ? 1 : 0);

  const toggle = (v: string) => {
    if (!multiple) {
      onChange([v]);
      close();
      return;
    }
    onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
    setText('');
    input.current?.focus();
  };
  const create = async () => {
    setFailed('');
    try {
      const made = await onCreate!(text.trim());
      onChange(multiple ? [...value, made] : [made]);
      setText('');
      if (!multiple) close();
    } catch (e) {
      setFailed(errorText(e));
    }
  };
  const choose = (i: number) => {
    if (i < found.length) toggle(found[i]!.id);
    else if (canCreate) void create();
  };
  const key = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) setOpen(true);
      else if (total) setAt((at + (e.key === 'ArrowDown' ? 1 : -1) + total) % total);
    } else if (e.key === 'Enter') {
      if (open && total) {
        e.preventDefault();
        choose(Math.min(at, total - 1));
      }
    } else if (e.key === 'Backspace' && !text && multiple && value.length) {
      onChange(value.slice(0, -1));
    } else if (e.key === 'Tab') {
      close();
    }
  };
  // 列表还没读到时，不把编号显示出来。
  const labelOf = (v: string) => names.get(v)?.label ?? (items.length > 0 ? v : '…');
  const single = !multiple && value[0] ? names.get(value[0]) : undefined;

  return (
    <div class={cx('field', error && 'invalid')}>
      <label class="label" for={id}>
        {label}
      </label>
      <div class={cx('pick', open && 'open')} ref={box}>
        <div
          class="pick-input"
          onClick={() => {
            setOpen(true);
            input.current?.focus();
          }}
        >
          {multiple &&
            value.map((v) => (
              <span class="tag" key={v}>
                {labelOf(v)}
                <button
                  type="button"
                  aria-label={tr('form.remove', { name: labelOf(v) })}
                  onClick={(e) => {
                    e.stopPropagation();
                    onChange(value.filter((x) => x !== v));
                  }}
                >
                  <Close />
                </button>
              </span>
            ))}
          <input
            ref={input}
            id={id}
            role="combobox"
            aria-expanded={open}
            aria-controls={`${id}-list`}
            aria-activedescendant={open && total ? `${id}-${Math.min(at, total - 1)}` : undefined}
            aria-invalid={!!error}
            autocomplete="off"
            spellcheck={false}
            placeholder={single && !open ? undefined : multiple && value.length ? '' : placeholder}
            value={open ? text : (single?.label ?? text)}
            onFocus={() => setOpen(true)}
            onInput={(e) => {
              setText(e.currentTarget.value);
              setAt(0);
              setOpen(true);
            }}
            onKeyDown={key}
          />
          <Chevron />
        </div>
        {open && (
          <ul class="pick-list" id={`${id}-list`} role="listbox" aria-multiselectable={multiple}>
            {found.map((i, n) => (
              <li
                key={i.id}
                id={`${id}-${n}`}
                role="option"
                aria-selected={value.includes(i.id)}
                class={cx(n === at && 'at')}
                onPointerMove={() => n !== at && setAt(n)}
                onClick={() => toggle(i.id)}
              >
                <span>{i.label}</span>
                {i.note && <small>{i.note}</small>}
                {value.includes(i.id) && <Check />}
              </li>
            ))}
            {canCreate && (
              <li
                id={`${id}-${found.length}`}
                role="option"
                aria-selected={false}
                class={cx(at >= found.length && 'at')}
                onClick={() => void create()}
              >
                {createLabel}“{text.trim()}”
              </li>
            )}
            {matches.length > MOST && <li class="none">{tr('form.more_keep_typing', { n: matches.length - MOST })}</li>}
            {total === 0 && (
              <li class="none">
                {loading ? tr('core.loading') : q ? tr('form.no_matches') : tr('form.nothing_to_choose_from_yet')}
              </li>
            )}
          </ul>
        )}
      </div>
      {error || failed ? (
        <p class="error" role="alert">
          {error || failed}
        </p>
      ) : (
        hint && <p class="hint">{hint}</p>
      )}
    </div>
  );
}

/**
 * 从右侧拉出的表单。submit 抛错时把原因显示在按钮上方，已填的内容不丢。
 * validate 返回说明文字时不提交。submit 返回 false 时不关闭，由调用者接着显示别的内容。
 */
export function FormDialog({
  title,
  action,
  onClose,
  validate,
  submit,
  children,
  center,
}: {
  title: string;
  action: string;
  onClose: () => void;
  validate?: () => string | null | undefined;
  submit: () => Promise<unknown>;
  children: Children;
  center?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const form = useId();
  const go = async (e: Event) => {
    e.preventDefault();
    const bad = validate?.();
    if (bad) {
      setError(bad);
      return;
    }
    setBusy(true);
    setError('');
    try {
      if ((await submit()) !== false) onClose();
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };
  return (
    <Dialog
      title={title}
      side={!center}
      onClose={() => !busy && onClose()}
      footer={
        <>
          {error && <Notice kind="bad">{error}</Notice>}
          <Button onClick={onClose} disabled={busy}>
            {tr('common.cancel')}
          </Button>
          <Button kind="primary" type="submit" form={form} busy={busy}>
            {action}
          </Button>
        </>
      }
    >
      <form id={form} class="form" onSubmit={(e) => void go(e)} noValidate>
        <Folds>{children}</Folds>
      </form>
    </Dialog>
  );
}
