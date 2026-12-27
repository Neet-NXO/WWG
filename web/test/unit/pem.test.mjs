import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hasPrivateKey, splitCas } from '../../src/lib/pem.ts';

const cert = (x) => `-----BEGIN CERTIFICATE-----\n${x}\n-----END CERTIFICATE-----`;

test('CA 证书：连着贴的分成一份份，别的文字不算', () => {
  assert.deepEqual(splitCas(''), []);
  assert.deepEqual(splitCas(`说明\n${cert('a')}\n${cert('b')}\n`), [cert('a'), cert('b')]);
});

test('CA 证书：没有改动的照原文交回', () => {
  // 一份里有两张证书、用回车换行、末尾多一个换行，都不能变。
  const was = [`${cert('a')}\n${cert('b')}\n`, `${cert('c')}\n`.replaceAll('\n', '\r\n')];
  assert.deepEqual(splitCas(was.join('\n'), was), was);
  // 浏览器的文本框把回车换行都变成换行。
  const typed = `${was.join('\n')}\n${cert('d')}`.replaceAll('\r\n', '\n');
  assert.deepEqual(splitCas(typed, was), [...was, cert('d')]);
  assert.deepEqual(splitCas(cert('d'), was), [cert('d')]);
});

test('CA 证书：认得出混进来的私钥', () => {
  for (const kind of ['', 'EC ', 'RSA ', 'ENCRYPTED ']) assert.ok(hasPrivateKey(`-----BEGIN ${kind}PRIVATE KEY-----\nx`));
  assert.ok(!hasPrivateKey(cert('a')));
});
