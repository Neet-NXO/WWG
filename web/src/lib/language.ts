import { setMessages } from './i18n.ts';

// 选语言。src/locales/ 里有几个文件，就有几种语言可选，不用在别处登记。

const KEY = 'lang';
const FALLBACK = 'en';
const files = import.meta.glob<Record<string, Record<string, string>>>('../locales/*.json', { import: 'default' });
const path = (id: string) => `../locales/${id}.json`;

export const languages = Object.keys(files).map((f) => {
  const id = f.slice(f.lastIndexOf('/') + 1, -'.json'.length);
  return { id, label: new Intl.DisplayNames([id], { type: 'language' }).of(id) ?? id };
});

/** 语言加文字。zh-TW、zh-HK 都是 zh-Hant，zh-SG 是 zh-Hans。 */
function script(tag: string): string {
  try {
    const l = new Intl.Locale(tag).maximize();
    return `${l.language}-${l.script}`;
  } catch {
    return tag;
  }
}

function saved(): string | null {
  try {
    return localStorage.getItem(KEY);
  } catch {
    return null;
  }
}

/** 先用自己选过的，再按浏览器里排好的顺序找，都没有就用英文。 */
function pick(): string {
  const mine = saved();
  if (mine && languages.some((l) => l.id === mine)) return mine;
  for (const want of navigator.languages) {
    const found = languages.find((l) => script(l.id) === script(want));
    if (found) return found.id;
  }
  return FALLBACK;
}

export async function loadLanguage(): Promise<void> {
  const id = pick();
  setMessages(id, await files[path(id)]!());
  document.documentElement.lang = id;
}

/** 换语言要重新载入页面。没有保存的改动会丢掉，所以只放在菜单和登录页，不放在表单里。 */
export function setLanguage(id: string) {
  try {
    localStorage.setItem(KEY, id);
  } catch {
    // 浏览器禁止本地存储时换不了，仍按浏览器的语言显示。
  }
  location.reload();
}
