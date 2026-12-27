import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isCidr,
  isCtlAddr,
  isDomain,
  isIP,
  parsePorts,
  parseServer,
  portFields,
  portText,
  serverText,
  splitList,
} from '../../src/lib/net.ts';

const all = (f, good, bad) => {
  for (const x of good) assert.equal(f(x), true, `应该接受 ${x}`);
  for (const x of bad) assert.equal(f(x), false, `应该拒绝 ${x}`);
};

test('IP 地址', () => {
  all(
    isIP,
    ['0.0.0.0', '192.168.1.255', '::', '2001:db8::1', '::ffff:1.2.3.4'],
    ['', '1.2.3', '1.2.3.256', '01.2.3.4', '1.2.3.4.5', 'fe80::1%eth0', ':::', '12345::'],
  );
});

test('网段', () => {
  all(
    isCidr,
    ['0.0.0.0/0', '10.0.0.0/8', '2001:db8::/128'],
    ['10.0.0.0', '10.0.0.0/33', '10.0.0.0/', '2001:db8::/129', 'a/8', '10.0.0.0/-1'],
  );
});

test('域名', () => {
  all(
    isDomain,
    ['example.com', '*.example.com', 'nas', 'a-b.c', '例子.测试', '1a.com'],
    ['', '-a.com', 'a-.com', 'a..com', '*', 'a.*.com', '1.2.3.4', `${'a'.repeat(64)}.com`],
  );
});

test('控制器地址要写明承载方式和端口', () => {
  all(
    isCtlAddr,
    ['udp://203.0.113.10:4433', 'tls://ctl.example.com:443', 'tcp://[2001:db8::1]:443', 'raw://203.0.113.10:4433'],
    [
      '203.0.113.10:4433',
      'udp://203.0.113.10',
      'udp://203.0.113.10:0',
      'udp://203.0.113.10:70000',
      'http://a.com:80',
      'udp://2001:db8::1:443',
      'udp://1.2.3.400:1',
    ],
  );
});

test('端口：单个、范围、混用', () => {
  assert.deepEqual(portFields(parsePorts('443, 22')), { ports: ['443', '22'] });
  assert.deepEqual(portFields(parsePorts('')), { ports: [] });
  // 接口不允许 ports 和 port_ranges 同时出现。
  assert.deepEqual(portFields(parsePorts('22，8000-8100 9-9')), {
    port_ranges: [
      { start: 22, end: 22 },
      { start: 9, end: 9 },
      { start: 8000, end: 8100 },
    ],
  });
  for (const bad of ['0', '65536', '9-8', 'http', '1-', '-1', '1-2-3']) assert.equal(typeof parsePorts(bad), 'string', bad);
  assert.equal(portText({ ports: ['22'], port_ranges: null }), '22');
  assert.equal(
    portText({
      port_ranges: [
        { start: 1, end: 1 },
        { start: 2, end: 3 },
      ],
    }),
    '1, 2-3',
  );
});

test('DNS 服务器地址能写出来再读回去', () => {
  for (const s of ['1.1.1.1', '1.1.1.1:5353', '2001:db8::1', '[2001:db8::1]:5353']) assert.equal(serverText(parseServer(s)), s);
  assert.equal(serverText(parseServer('[2001:db8::1]')), '2001:db8::1');
  for (const s of ['', '1.1.1.1:0', '1.1.1.1:65536', 'dns.example.com', '[1.1.1', '1.1.1.1:'])
    assert.equal(parseServer(s), null, s);
});

test('多个值用逗号、空格或换行分开，重复的只留一个', () => {
  assert.deepEqual(splitList(' a,b\n\nc，a  b '), ['a', 'b', 'c']);
  assert.deepEqual(splitList('  '), []);
});
