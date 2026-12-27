import assert from 'node:assert/strict';
import { test } from 'node:test';
import './zh.mjs';
import { parseHeaders } from '../../src/lib/integrations.ts';

test('请求头每行一个', () => {
  assert.deepEqual(parseHeaders('X-A: 1\n\n X-B :a: b \n'), { 'X-A': '1', 'X-B': 'a: b' });
  assert.deepEqual(parseHeaders(''), {});
  assert.equal(parseHeaders('X-A: 1\n没有冒号'), '没有冒号');
  assert.equal(parseHeaders('X A: 1'), 'X A: 1');
});
