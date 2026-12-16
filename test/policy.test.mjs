import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES,
  validatePolicy, opaqueDials, getDial, clonePolicy, setDial,
} from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';

const MIN = { schema: 'seccompproof.policy.v1' };
const FULL = {
  schema: 'seccompproof.policy.v1',
  name: 'full',
  default: { defaultAction: 'kill' },
  allowlist: { highRisk: 'allowed', argFilters: 'unfiltered', ioUring: 'allowed' },
  arch: { compatArch: 'native-only' },
  ordering: { explicitDeny: 'log-only' },
  binding: { scope: 'opt-in' },
};

test('policy：常量 SCHEMA / SECTIONS / OPAQUE 固定', () => {
  assert.equal(SCHEMA, 'seccompproof.policy.v1');
  assert.deepEqual(SECTIONS, ['default', 'allowlist', 'arch', 'ordering', 'binding']);
  assert.equal(OPAQUE, 'opaque');
  assert.deepEqual(DIAL_NAMES, ['defaultAction', 'highRisk', 'argFilters', 'ioUring', 'compatArch', 'explicitDeny', 'scope']);
  assert.deepEqual(ENUM_DIAL_NAMES, DIAL_NAMES);
  assert.equal(ENUM_DIAL_NAMES.length, 7);
  assert.equal(DIAL_SPECS.length, 7);
  assert.deepEqual(DIAL_SPECS.map((s) => s.section), ['default', 'allowlist', 'allowlist', 'allowlist', 'arch', 'ordering', 'binding']);
  for (const s of DIAL_SPECS) {
    assert.equal(s.type, 'enum', s.name);
    assert.equal(s.values.includes('opaque'), false, s.name);
    assert.equal(s.values.includes(s.default), true, s.name);
  }
});

test('policy：默认值是一份严格策略（DIAL_SPECS 7 项，默认与 DEFAULTS 一致）', () => {
  assert.deepEqual(DEFAULTS, {
    defaultAction: 'errno', highRisk: 'denied', argFilters: 'masked', ioUring: 'denied',
    compatArch: 'complete', explicitDeny: 'after-allow', scope: 'enforced',
  });
  for (const s of DIAL_SPECS) assert.equal(DEFAULTS[s.name], s.default);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'defaultAction').values, ['errno', 'kill', 'allow', 'log']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'highRisk').values, ['denied', 'allowed']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'argFilters').values, ['masked', 'user-ns-open', 'personality-open', 'unfiltered']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'ioUring').values, ['denied', 'allowed']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'compatArch').values, ['complete', 'no-x32', 'native-only']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'explicitDeny').values, ['after-allow', 'before-allow', 'log-only']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'scope').values, ['enforced', 'opt-in']);
});

test('policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入', () => {
  const raw = { schema: 'seccompproof.policy.v1' };
  const before = JSON.stringify(raw);
  const p = validatePolicy(raw);
  assert.deepEqual(p, {
    schema: 'seccompproof.policy.v1',
    name: 'unnamed',
    default: { defaultAction: 'errno' },
    allowlist: { highRisk: 'denied', argFilters: 'masked', ioUring: 'denied' },
    arch: { compatArch: 'complete' },
    ordering: { explicitDeny: 'after-allow' },
    binding: { scope: 'enforced' },
  });
  assert.deepEqual(Object.keys(p), ['schema', 'name', 'default', 'allowlist', 'arch', 'ordering', 'binding']);
  assert.deepEqual(Object.keys(p.allowlist), ['highRisk', 'argFilters', 'ioUring']);
  assert.equal(JSON.stringify(raw), before);
  assert.equal(raw.name, undefined);
  assert.equal(validatePolicy({ schema: 'seccompproof.policy.v1', name: 'x' }).name, 'x');
});

test('policy：enum dial 非法取值 / 非字符串抛 PolicyError', () => {
  const bad = [
    [{ default: { defaultAction: 'deny' } }, 'defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 "deny"）'],
    [{ default: { defaultAction: 'ALLOW' } }, 'defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 "ALLOW"）'],
    [{ allowlist: { highRisk: 'blocked' } }, 'highRisk 必须是 denied / allowed 或 "opaque"（收到 "blocked"）'],
    [{ allowlist: { argFilters: 'filtered' } }, 'argFilters 必须是 masked / user-ns-open / personality-open / unfiltered 或 "opaque"（收到 "filtered"）'],
    [{ allowlist: { ioUring: 'yes' } }, 'ioUring 必须是 denied / allowed 或 "opaque"（收到 "yes"）'],
    [{ arch: { compatArch: 'both' } }, 'compatArch 必须是 complete / no-x32 / native-only 或 "opaque"（收到 "both"）'],
    [{ ordering: { explicitDeny: 'first' } }, 'explicitDeny 必须是 after-allow / before-allow / log-only 或 "opaque"（收到 "first"）'],
    [{ binding: { scope: 'optional' } }, 'scope 必须是 enforced / opt-in 或 "opaque"（收到 "optional"）'],
    [{ default: { defaultAction: 1 } }, 'defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 1）'],
    [{ allowlist: { highRisk: null } }, 'highRisk 必须是 denied / allowed 或 "opaque"（收到 null）'],
    [{ allowlist: { ioUring: true } }, 'ioUring 必须是 denied / allowed 或 "opaque"（收到 true）'],
    [{ binding: { scope: ['enforced'] } }, 'scope 必须是 enforced / opt-in 或 "opaque"（收到 ["enforced"]）'],
  ];
  for (const [patch, message] of bad) {
    assert.throws(() => validatePolicy({ ...MIN, ...patch }),
      (e) => e instanceof PolicyError && e.message === message, JSON.stringify(patch));
  }
});

test('policy：opaque 对全部 dial 都合法，opaqueDials 按登记顺序', () => {
  for (const s of DIAL_SPECS) {
    const p = validatePolicy({ ...MIN, [s.section]: { [s.key]: OPAQUE } });
    assert.equal(getDial(p, s.name), OPAQUE, s.name);
    assert.deepEqual(opaqueDials(p), [s.name], s.name);
  }
  const multi = validatePolicy({
    schema: 'seccompproof.policy.v1',
    default: { defaultAction: 'opaque' },
    allowlist: { argFilters: 'opaque', ioUring: 'opaque' },
    arch: { compatArch: 'opaque' },
    ordering: { explicitDeny: 'opaque' },
    binding: { scope: 'opaque' },
  });
  assert.deepEqual(opaqueDials(multi), ['defaultAction', 'argFilters', 'ioUring', 'compatArch', 'explicitDeny', 'scope']);
  assert.deepEqual(opaqueDials(validatePolicy(MIN)), []);
});

test('policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError', () => {
  assert.throws(() => validatePolicy({ ...MIN, description: 'x' }),
    (e) => e instanceof PolicyError && e.message === '策略里不认识的字段：description');
  assert.throws(() => validatePolicy({ ...MIN, filesystem: {} }),
    (e) => e instanceof PolicyError && e.message === '策略里不认识的字段：filesystem');
  assert.throws(() => validatePolicy({ ...MIN, allowlist: { bogus: 'x' } }),
    (e) => e instanceof PolicyError && e.message === 'allowlist 里不认识的字段：bogus');
  assert.throws(() => validatePolicy({ ...MIN, default: { highRisk: 'allowed' } }),
    (e) => e instanceof PolicyError && e.message === 'default 里不认识的字段：highRisk');
  assert.throws(() => validatePolicy({ ...MIN, allowlist: null }),
    (e) => e instanceof PolicyError && e.message === 'allowlist 必须是 JSON 对象');
  assert.throws(() => validatePolicy({ ...MIN, default: [] }),
    (e) => e instanceof PolicyError && e.message === 'default 必须是 JSON 对象');
  assert.throws(() => validatePolicy({ ...MIN, binding: 'opt-in' }),
    (e) => e instanceof PolicyError && e.message === 'binding 必须是 JSON 对象');
  for (const raw of [null, [], 'x', 1, true, undefined]) {
    assert.throws(() => validatePolicy(raw),
      (e) => e instanceof PolicyError && e.message === '策略必须是 JSON 对象', JSON.stringify(raw));
  }
});

test('policy：schema 不符 / name 非空字符串校验', () => {
  assert.throws(() => validatePolicy({}),
    (e) => e instanceof PolicyError && e.message === 'schema 必须是 "seccompproof.policy.v1"（收到 undefined）');
  assert.throws(() => validatePolicy({ schema: 'seccompproof.policy.v2' }),
    (e) => e instanceof PolicyError && e.message === 'schema 必须是 "seccompproof.policy.v1"（收到 "seccompproof.policy.v2"）');
  assert.throws(() => validatePolicy({ schema: 1 }),
    (e) => e instanceof PolicyError && e.message === 'schema 必须是 "seccompproof.policy.v1"（收到 1）');
  for (const name of ['', 1, null, [], {}]) {
    assert.throws(() => validatePolicy({ ...MIN, name }),
      (e) => e instanceof PolicyError && e.message === 'name 必须是非空字符串', JSON.stringify(name));
  }
  assert.equal(validatePolicy({ ...MIN, name: 'ok' }).name, 'ok');
});

test('policy：getDial 读原始值（含 opaque）并拒绝未登记 dial', () => {
  const p = validatePolicy(FULL);
  assert.equal(getDial(p, 'defaultAction'), 'kill');
  assert.equal(getDial(p, 'highRisk'), 'allowed');
  assert.equal(getDial(p, 'argFilters'), 'unfiltered');
  assert.equal(getDial(p, 'ioUring'), 'allowed');
  assert.equal(getDial(p, 'compatArch'), 'native-only');
  assert.equal(getDial(p, 'explicitDeny'), 'log-only');
  assert.equal(getDial(p, 'scope'), 'opt-in');
  const o = validatePolicy({ ...MIN, binding: { scope: 'opaque' } });
  assert.equal(getDial(o, 'scope'), 'opaque');
  assert.throws(() => getDial(p, 'bogus'),
    (e) => e instanceof PolicyError && e.message === '未登记的 dial：bogus');
  assert.throws(() => getDial(p, 'defaultActionx'),
    (e) => e instanceof PolicyError && e.message === '未登记的 dial：defaultActionx');
});

test('policy：setDial 返回新策略、不修改原策略', () => {
  const p = validatePolicy(MIN);
  const before = JSON.stringify(p);
  const q = setDial(p, 'highRisk', 'allowed');
  assert.notEqual(q, p);
  assert.equal(getDial(q, 'highRisk'), 'allowed');
  assert.equal(getDial(p, 'highRisk'), 'denied');
  assert.equal(JSON.stringify(p), before);
  assert.notEqual(q.allowlist, p.allowlist);
  assert.notEqual(q.default, p.default);
  // 可以设为 opaque
  assert.equal(getDial(setDial(p, 'scope', 'opaque'), 'scope'), 'opaque');
  assert.throws(() => setDial(p, 'bogus', 'x'),
    (e) => e instanceof PolicyError && e.message === '未登记的 dial：bogus');
  assert.throws(() => setDial(p, 'bogus', 'x'), PolicyError);
});

test('policy：clonePolicy 深拷贝且键序稳定', () => {
  const p = validatePolicy(FULL);
  const c = clonePolicy(p);
  assert.deepEqual(c, p);
  assert.notEqual(c, p);
  assert.notEqual(c.allowlist, p.allowlist);
  assert.deepEqual(Object.keys(c), ['schema', 'name', 'default', 'allowlist', 'arch', 'ordering', 'binding']);
  assert.deepEqual(Object.keys(c.allowlist), ['highRisk', 'argFilters', 'ioUring']);
  c.allowlist.highRisk = 'denied';
  assert.equal(p.allowlist.highRisk, 'allowed');
  assert.equal(JSON.stringify(p), JSON.stringify(FULL));
});

test('policy：opaque 之外的非法值文案带可选值与收到值', () => {
  try {
    validatePolicy({ ...MIN, arch: { compatArch: 'weird' } });
    assert.fail('应当抛错');
  } catch (e) {
    assert.equal(e instanceof PolicyError, true);
    assert.equal(e.message, 'compatArch 必须是 complete / no-x32 / native-only 或 "opaque"（收到 "weird"）');
    assert.equal(e.message.includes('complete / no-x32 / native-only'), true);
    assert.equal(e.message.includes('"opaque"'), true);
    assert.equal(e.message.includes('"weird"'), true);
  }
});

test('policy：每个 section 的 dial 都能独立缺省', () => {
  const p = validatePolicy({
    schema: 'seccompproof.policy.v1',
    name: 'partial',
    allowlist: { ioUring: 'allowed' },
    ordering: { explicitDeny: 'log-only' },
  });
  assert.deepEqual(p.default, { defaultAction: 'errno' });
  assert.deepEqual(p.allowlist, { highRisk: 'denied', argFilters: 'masked', ioUring: 'allowed' });
  assert.deepEqual(p.arch, { compatArch: 'complete' });
  assert.deepEqual(p.ordering, { explicitDeny: 'log-only' });
  assert.deepEqual(p.binding, { scope: 'enforced' });
  // 空节对象也合法（全取默认）
  const e = validatePolicy({ ...MIN, default: {}, allowlist: {}, arch: {}, ordering: {}, binding: {} });
  assert.deepEqual(e, validatePolicy(MIN));
});
