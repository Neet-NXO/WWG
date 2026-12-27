import type { ComponentChildren } from 'preact';
import type zh from '../locales/zh-Hans.json';

// 界面文字。每种语言一个文件，放在 src/locales/，写法见那里的 README.md。
// 语言在打开页面时定下来，换语言会重新载入页面，所以哪里都可以直接用 tr()，包括模块顶层的常量。

type Messages = typeof zh;
/** “页面.名称”，以简体中文的文件为准，写错会编译不过。 */
export type Key = { [S in keyof Messages & string]: `${S}.${keyof Messages[S] & string}` }[keyof Messages & string];
type Table = Record<string, Record<string, string>>;
type Vars = Record<string, string | number | null | undefined>;

/** 当前语言，可以直接交给 Intl。 */
export let lang = 'zh-Hans';
let table: Table = {};
let plural = new Intl.PluralRules(lang);

/** 换成一种语言。要在载入其他模块之前调用。 */
export function setMessages(name: string, messages: Table) {
  lang = name;
  table = messages;
  plural = new Intl.PluralRules(name);
  patterns = null;
}

/** 有单复数之分的语言，按 {n} 选“名称_one”这样的变体，没有就用原来的。 */
function find(key: Key, n: unknown): string {
  const dot = key.indexOf('.');
  const section = table[key.slice(0, dot)];
  const name = key.slice(dot + 1);
  return (typeof n === 'number' && section?.[`${name}_${plural.select(n)}`]) || (section?.[name] ?? key);
}

const fill = (s: string, vars: Vars) => s.replace(/\{(\w+)\}/g, (_, k: string) => String(vars[k] ?? ''));

/** 取一句文字，填上 {变量}。 */
export function tr(key: Key, vars: Vars = {}): string {
  return fill(find(key, vars.n), vars);
}

/** 句子里有链接或等宽文字时用：译文写成“见 <a>许可证</a>”，tags.a 负责画出这一段。 */
export function rich(key: Key, vars: Vars, tags: Record<string, (inner: string) => ComponentChildren>): ComponentChildren[] {
  const s = find(key, vars.n);
  const out: ComponentChildren[] = [];
  let from = 0;
  for (const m of s.matchAll(/<([a-z]+)>(.*?)<\/\1>/g)) {
    const inner = fill(m[2]!, vars);
    out.push(fill(s.slice(from, m.index), vars), tags[m[1]!]?.(inner) ?? inner);
    from = m.index + m[0].length;
  }
  out.push(fill(s.slice(from), vars));
  return out;
}

/** 把几项连成一句，跳过空的。 */
export function listText(items: (string | false | null | undefined)[]): string {
  return items.filter(Boolean).join(tr('common.list_separator'));
}

// ---- 控制器给出的说明 ----

interface Pattern {
  re: RegExp;
  to: string;
  ended: boolean;
  /** 变量以外有多少个字。 */
  fixed: number;
  /** 占位符原来写在引号里，是用户起的名字，不能翻译。 */
  quoted: boolean[];
}
let patterns: Pattern[] | null = null;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function compile(): Pattern[] {
  return (
    Object.entries(table.server ?? {})
      .filter(([from]) => from.includes('{'))
      .map(([from, to]) => {
        const parts = from.split(/\{\d\}/);
        return {
          re: new RegExp(`^${parts.map(escape).join('(.+?)')}$`, 's'),
          to,
          ended: from.endsWith('。'),
          fixed: parts.join('').length,
          quoted: parts.map((p) => p.endsWith('“')),
        };
      })
      // 固定文字多的先试，免得被更宽松的句式抢先。
      .sort((a, b) => b.fixed - a.fixed)
  );
}

/**
 * 翻译控制器给出的说明，例如出错原因和操作记录。控制器只写简体中文，译文在语言文件的 server 一节，
 * 以原文为键，变量写成 {0} {1}。没有收录的原样显示。
 */
export function say(text: string): string {
  const known = lookup(text);
  if (known) return known;
  // 同一句话单独显示时有句号，写在别的话里时没有，语言文件里只收录一种。
  if (!text.endsWith('。')) return lookup(`${text}。`)?.replace(/[。.]$/, '') ?? text;
  const s = lookup(text.slice(0, -1));
  return s ? s.replace(/^[a-z]+(?=[\s’])/, (w) => w[0]!.toUpperCase() + w.slice(1)) + tr('common.full_stop') : text;
}

function lookup(text: string): string | null {
  const exact = table.server?.[text];
  if (exact) return exact;
  patterns ??= compile();
  const ended = text.endsWith('。');
  for (const p of patterns) {
    // 末尾是变量的句式会把句号也吞进去，留给去掉句号以后再查。
    const m = p.ended === ended ? p.re.exec(text) : null;
    if (m) return p.to.replace(/\{(\d)\}/g, (_, i: string) => (p.quoted[+i] ? m[+i + 1]! : say(m[+i + 1]!)));
  }
  return null;
}
