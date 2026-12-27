// 逐字段核对一次接口往返：路径、方法、状态码、请求内容和应答内容都要与接口定义一致。
// /api/wwg/ 按 wwg-schema.mjs，其余按 NetBird 的 OpenAPI。定义里没有的字段也算错。

import { parse } from 'yaml';
import { spec } from './fetch-spec.mjs';
import { wwgPaths, wwgSchemas } from './wwg-schema.mjs';

/**
 * 接口定义与实际不符、或 WWG 另外约定的地方。每条都要写明原因。
 */
const extra = {
  // 首次使用时的建立码，见 API.md“首次使用”。
  InstanceStatus: { setup_code_required: { type: 'boolean' } },
  SetupRequest: { setup_code: { type: 'string' } },
  // 最近一次没有送到的原因，见 API.md“通知和发信服务器”“事件外发”。
  NotificationChannelResponse: { last_error: { type: 'string' } },
  IntegrationResponse: { last_error: { type: 'string' } },
  // 服务端实现了哪些可选功能，普通用户能不能看别人的设备，见 API.md“权限”。
  UserPermissions: { features: { type: 'array', items: { type: 'string' } }, view_blocked: { type: 'boolean' } },
};
/** 操作记录另有 WWG 自己的代码，见 API.md“NetBird 字段在 WWG 里的取值”。 */
const wwgCodes = [
  'exit.route.create',
  'exit.route.update',
  'exit.route.delete',
  'settings.update',
  'key.rotate',
  'speedtest.start',
  'mfa.enable',
  'mfa.disable',
  'login.fail',
  'peer.leave',
  'peer.pending',
  'job.download',
  'job.delete',
  ...['enable', 'disable', 'update'].map((op) => `traffic.${op}`),
  'mail.update',
].map((c) => `wwg.${c}`);
const responses = {
  // 定义写成字符串，NetBird 自己的客户端按对象读。
  'GET /api/locations/countries': { type: 'array', items: { $ref: '#/components/schemas/Country' } },
  // 定义写成单个对象，实际是数组。
  'GET /api/locations/countries/{country}/cities': { type: 'array', items: { $ref: '#/components/schemas/City' } },
  // 定义没写结构。
  'GET /api/dns/settings': { $ref: '#/components/schemas/DNSSettings' },
};

export async function loadContract() {
  const doc = parse(await spec());
  const schemas = { ...doc.components.schemas, ...wwgSchemas };
  // 定义把 id 列为 RouteRequest 的必填项，却没有这个字段；新建时也不可能有编号。
  schemas.RouteRequest = { ...schemas.RouteRequest, required: schemas.RouteRequest.required.filter((k) => k !== 'id') };
  // 修改身份服务时密钥可以不填，不填就保留原来的，见 API.md“单点登录”。密钥只写不读，页面拿不到原来的值。
  schemas.IdentityProviderRequest = {
    ...schemas.IdentityProviderRequest,
    required: schemas.IdentityProviderRequest.required.filter((k) => k !== 'client_secret'),
  };
  // 定义把 id 和 receive_timestamp 列为必填，却没有写它们是什么。
  schemas.NetworkTrafficEvent = {
    ...schemas.NetworkTrafficEvent,
    properties: {
      ...schemas.NetworkTrafficEvent.properties,
      id: { type: 'string' },
      receive_timestamp: { type: 'string', format: 'date-time' },
    },
  };
  for (const [name, props] of Object.entries(extra)) {
    if (!schemas[name]) throw new Error(`接口定义里没有 ${name}`);
    schemas[name] = { ...schemas[name], properties: { ...schemas[name].properties, ...props } };
  }
  const code = schemas.Event.properties.activity_code;
  schemas.Event = {
    ...schemas.Event,
    properties: { ...schemas.Event.properties, activity_code: { ...code, enum: [...code.enum, ...wwgCodes] } },
  };
  const deref = (s) => {
    while (s?.$ref) s = schemas[s.$ref.split('/').pop()];
    return s;
  };

  /** allOf 合成一个对象来看，才能判断哪些字段是多出来的。 */
  function merged(s) {
    s = deref(s);
    if (!s?.allOf) return s;
    const { allOf, ...own } = s;
    const out = { ...own, type: 'object', properties: { ...own.properties }, required: [...(own.required ?? [])] };
    for (const part of allOf.map(merged)) {
      Object.assign(out.properties, part.properties);
      out.required.push(...(part.required ?? []));
      if (part.additionalProperties) out.additionalProperties = part.additionalProperties;
    }
    return out;
  }

  function check(schema, v, at, errors) {
    const s = merged(schema);
    const bad = (m) => errors.push(`${at || '内容'}：${m}`);
    if (v === null && schema?.nullable) return;
    if (!s) return bad('接口定义里没有说明');
    const any = s.oneOf ?? s.anyOf;
    if (any) {
      const tries = any.map((x) => {
        const e = [];
        check(x, v, at, e);
        return e;
      });
      if (!tries.some((e) => e.length === 0)) bad(`不符合任何一种格式（${tries[0][0]}）`);
      return;
    }
    if (v === null) {
      if (!s.nullable && !(Array.isArray(s.type) && s.type.includes('null'))) bad('不能是 null');
      return;
    }
    if (s.enum && !s.enum.includes(v)) return bad(`“${v}”不在允许的取值里`);
    const type = Array.isArray(s.type) ? s.type.find((t) => t !== 'null') : (s.type ?? (s.properties ? 'object' : undefined));
    switch (type) {
      case 'string':
        if (typeof v !== 'string') return bad(`应为文字，实际是 ${typeof v}`);
        if (s.format === 'date-time' && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/.test(v))
          bad(`“${v}”不是 RFC 3339 时间`);
        if (s.minLength && v.length < s.minLength) bad(`太短，至少 ${s.minLength} 个字符`);
        if (s.pattern && !new RegExp(s.pattern, 'u').test(v)) bad(`“${v}”的写法不对，应符合 ${s.pattern}`);
        if (s.maxLength && [...v].length > s.maxLength) bad(`太长，最多 ${s.maxLength} 个字符`);
        return;
      case 'integer':
      case 'number':
        if (typeof v !== 'number') return bad(`应为数字，实际是 ${typeof v}`);
        if (type === 'integer' && !Number.isInteger(v)) bad(`${v} 不是整数`);
        if (s.minimum !== undefined && v < s.minimum) bad(`${v} 小于 ${s.minimum}`);
        if (s.maximum !== undefined && v > s.maximum) bad(`${v} 大于 ${s.maximum}`);
        return;
      case 'boolean':
        if (typeof v !== 'boolean') bad(`应为布尔值，实际是 ${typeof v}`);
        return;
      case 'array':
        if (!Array.isArray(v)) return bad('应为数组');
        v.forEach((x, i) => check(s.items, x, `${at}[${i}]`, errors));
        return;
      case 'object': {
        if (typeof v !== 'object' || Array.isArray(v)) return bad('应为对象');
        const props = s.properties ?? {};
        for (const k of s.required ?? []) if (v[k] === undefined) bad(`缺少 ${k}`);
        for (const [k, x] of Object.entries(v)) {
          if (x === undefined) continue;
          const name = at ? `${at}.${k}` : k;
          if (props[k]) check(props[k], x, name, errors);
          else if (typeof s.additionalProperties === 'object') check(s.additionalProperties, x, name, errors);
          else if (!s.additionalProperties && s.properties) errors.push(`${name}：定义里没有这个字段`);
        }
        return;
      }
    }
  }

  const ops = [];
  const add = (path, method, op, wwg) =>
    ops.push({
      key: `${method.toUpperCase()} ${path}`,
      method: method.toUpperCase(),
      re: new RegExp(`^${path.replace(/\{[^}]+\}/g, '[^/]+')}$`),
      fixed: !path.includes('{'),
      op,
      wwg,
    });
  for (const [path, item] of Object.entries(doc.paths))
    for (const m of ['get', 'post', 'put', 'patch', 'delete']) if (item[m]) add(path, m, item[m], false);
  for (const [key, op] of Object.entries(wwgPaths)) {
    const [m, path] = key.split(' ');
    add(path, m, op, true);
  }
  // 写死的路径比带参数的优先。
  ops.sort((a, b) => Number(b.fixed) - Number(a.fixed));

  const seen = new Set();
  return {
    seen,
    ops,
    validate(schema, value) {
      const errors = [];
      check(schema, value, '', errors);
      return errors;
    },
    /** 核对一次往返，返回错误列表。 */
    exchange({ method, path, request, status, response }) {
      const op = ops.find((o) => o.method === method && o.re.test(path));
      if (!op) return [`${method} ${path}：接口定义里没有`];
      seen.add(op.key);
      const errors = [];
      const body = op.op.requestBody?.content?.['application/json']?.schema ?? op.op.request;
      if (request !== undefined && status < 400) {
        if (body) check(body, request, '请求', errors);
        else errors.push('请求：定义里没有请求内容');
      }
      if (status >= 400) {
        check(wwgSchemas.WwgError, response, '错误', errors);
        if (response?.code !== status) errors.push(`错误的 code 是 ${response?.code}，状态码是 ${status}`);
      } else {
        const listed = op.op.responses?.[status];
        if (!listed && !(op.wwg && op.op.status === status)) errors.push(`状态码 ${status} 不在定义里`);
        const out = responses[op.key] ?? listed?.content?.['application/json']?.schema ?? op.op.response;
        if (out) check(out, response, '应答', errors);
      }
      return errors.map((e) => `${op.key} ${e}`);
    },
  };
}
