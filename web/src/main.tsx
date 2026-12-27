import '@fontsource-variable/archivo/wdth.css';
import './styles.css';
import { render } from 'preact';
import { loadLanguage } from './lib/language.ts';
import { applyTheme } from './lib/theme.ts';

applyTheme();
// 界面的模块在载入时就会取文字，所以要等语言文件到了再载入。
await loadLanguage();
const { App } = await import('./app.tsx');
render(<App />, document.getElementById('app')!);
