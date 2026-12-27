import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { listText, rich, say, setMessages, tr } from '../../src/lib/i18n.ts';

const root = join(import.meta.dirname, '../..');
const dir = join(root, 'src/locales');
const locales = Object.fromEntries(
  readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => [f.slice(0, -5), JSON.parse(readFileSync(join(dir, f)))]),
);
const base = locales['zh-Hans'];
const others = Object.entries(locales).filter(([id]) => id !== 'zh-Hans');

/** 一句里的 {变量} 和 <标签>，译文里一个不能多，一个不能少。 */
const marks = (s) => [...s.matchAll(/\{\w+\}|<(\w+)>.*?<\/\1>/g)].map((m) => (m[1] ? `<${m[1]}>` : m[0])).sort();
const flat = (m) =>
  Object.entries(m).flatMap(([s, o]) => (s === 'server' ? [] : Object.entries(o).map(([k, v]) => [`${s}.${k}`, v])));

for (const [id, messages] of others) {
  test(`语言文件 ${id}：一条不缺，变量和标签都对得上`, () => {
    const mine = new Map(flat(messages));
    const forms = new Intl.PluralRules(id).resolvedOptions().pluralCategories;
    const wrong = [];
    for (const [key, text] of flat(base)) {
      if (!mine.get(key)) wrong.push(`缺少 ${key}（${text}）`);
      for (const k of [key, ...forms.map((f) => `${key}_${f}`)]) {
        if (mine.has(k)) assert.deepEqual(marks(mine.get(k)), marks(text), `${id} 的 ${k} 变量或标签不同：${mine.get(k)}`);
        mine.delete(k);
      }
    }
    wrong.push(...[...mine.keys()].map((k) => `多出 ${k}`));
    assert.deepEqual(wrong, []);
  });
}

test('控制器给出的说明：每种语言收录得一样多，变量对得上', () => {
  const all = Object.keys(locales.en.server);
  for (const [id, { server }] of others) {
    assert.deepEqual(Object.keys(server).sort(), [...all].sort(), id);
    for (const [from, to] of Object.entries(server)) assert.deepEqual(marks(to), marks(from), `${id}：${from}`);
  }
  // 简体中文本来就是原文，只写需要换个叫法的。
  for (const from of Object.keys(base.server)) assert.ok(all.includes(from), from);
});

const sources = readdirSync(join(root, 'src'), { recursive: true })
  .filter((f) => /\.tsx?$/.test(f))
  .map((f) => [f, readFileSync(join(root, 'src', f), 'utf8')]);

test('源码里没有直接写中文的界面文字', () => {
  for (const [f, text] of sources) {
    const code = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '');
    const found = code.split('\n').filter((l) => /[\u3400-\u9fff]/.test(l));
    assert.deepEqual(found, [], `${f} 里的文字要放进 src/locales/`);
  }
});

test('语言文件里没有用不到的文字', () => {
  const code = sources.map(([, s]) => s).join('\n');
  const unused = flat(base).filter(([k]) => !code.includes(`'${k}'`));
  assert.deepEqual(
    unused.map(([k]) => k),
    [],
  );
});

test('取文字：单复数、列举、句子里的链接', () => {
  setMessages('en', locales.en);
  assert.equal(tr('format.days_ago', { n: 1 }), '1 day ago');
  assert.equal(tr('format.days_ago', { n: 0 }), '0 days ago');
  assert.equal(listText(['a', undefined, 'b', '']), 'a, b');
  const a = (x) => `[${x}]`;
  assert.equal(
    rich('overview.devices_are_waiting_for_approval', { n: 1, list: 'nas', more: '' }, { a }).join(''),
    '[1 device is waiting for approval]: nas',
  );
  setMessages('zh-Hans', base);
  assert.equal(listText(['甲', '乙']), '甲、乙');
  assert.equal(tr('format.days_ago', { n: 1 }), '1 天前');
});

test('翻译控制器的说明：带变量、套着别的说明、用户起的名字不翻译', () => {
  setMessages('en', locales.en);
  assert.equal(say('邮箱或密码不对。'), 'The email or password is wrong.');
  assert.equal(
    say('组“控制台”还在被策略“修改组”使用，请先从那里移除。'),
    'Group “控制台” is still used by policy “修改组”. Remove it there first.',
  );
  assert.equal(say('没有登录成功：身份令牌里没有用户编号。'), 'Sign-in failed: the ID token has no user ID.');
  assert.equal(
    say('用不了这个签发地址：连不上 id.example.com：os error 111。'),
    'This issuer can’t be used: can’t reach id.example.com: os error 111.',
  );
  assert.equal(say('以后新加的说明'), '以后新加的说明');
  // 同一句话，单独显示时有句号，嵌在别的话里时没有。
  assert.equal(say('测试事件没有送到：对方答了 403。'), 'The test event didn’t arrive: the other end answered 403.');
  assert.equal(say('对方答了 503。'), 'The other end answered 503.');
  assert.equal(say('hooks.example.com 太久没有应答。'), 'hooks.example.com took too long to answer.');
  assert.equal(say('还没有设置发信服务器'), 'No mail server is set up');
  assert.equal(
    say('发信服务器不接受收件人 a@x.com：550 5.7.1 go away。'),
    'The mail server refused the recipient a@x.com: 550 5.7.1 go away.',
  );
  setMessages('zh-Hans', base);
  assert.equal(say('新建安装密钥'), '新建加入密钥');
  assert.equal(say('邮箱或密码不对。'), '邮箱或密码不对。');
});
