import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadContract } from '../contract.mjs';

const group = { id: 'a', name: '组', peers_count: 0, resources_count: 0, peers: [], resources: [], issued: 'api' };
const get = (response, status = 200) => ({ method: 'GET', path: '/api/groups/a', status, response });

test('核对接口的工具自己要查得出错', async () => {
  const c = await loadContract();
  const errors = (x) => c.exchange(x).length;
  assert.equal(errors(get(group)), 0);
  assert.equal(errors(get({ ...group, name: 1 })), 1, '类型不对');
  assert.equal(errors(get({ ...group, name: undefined })), 1, '缺少必填项');
  assert.equal(errors(get({ ...group, colour: 'red' })), 1, '多出定义里没有的字段');
  assert.equal(errors(get(group, 201)), 1, '状态码不在定义里');
  assert.equal(errors({ ...get(group), path: '/api/no-such-thing' }), 1, '没有这个接口');
  assert.equal(errors(get({ message: '没有', code: 404 }, 404)), 0);
  assert.equal(errors(get({ message: '没有', code: 500 }, 404)), 1, '错误的 code 与状态码不同');
  assert.equal(
    errors({ method: 'POST', path: '/api/groups', status: 200, request: { peers: [] }, response: group }),
    1,
    '请求缺少名称',
  );
});
