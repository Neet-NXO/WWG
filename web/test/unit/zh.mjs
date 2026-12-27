// 要写在被测模块的前面：有些模块在载入时就会取文字。
import { readFileSync } from 'node:fs';
import { setMessages } from '../../src/lib/i18n.ts';

setMessages('zh-Hans', JSON.parse(readFileSync(new URL('../../src/locales/zh-Hans.json', import.meta.url))));
