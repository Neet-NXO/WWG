export type Theme = 'auto' | 'light' | 'dark';

const KEY = 'theme';

export function getTheme(): Theme {
  try {
    const t = localStorage.getItem(KEY);
    return t === 'light' || t === 'dark' ? t : 'auto';
  } catch {
    return 'auto';
  }
}

export function setTheme(t: Theme) {
  try {
    if (t === 'auto') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, t);
  } catch {
    // 浏览器禁止本地存储时，只在这次打开期间有效。
  }
  applyTheme(t);
}

export function applyTheme(t: Theme = getTheme()) {
  if (t === 'auto') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
}
