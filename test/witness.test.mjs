import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  KIND_OF_CODE, ALL_DIALS, PROBE_ATTEMPTS, isDeviant, resetDial, effectiveConfig, evaluateProbe, allowedFor,
  collectWitnesses,
} from '../src/witness.mjs';
import {
  DIAL_SPECS, DIAL_NAMES, DEFAULTS, validatePolicy, setDial, getDial, opaqueDials,
} from '../src/policy.mjs';
import { RULES } from '../src/rules.mjs';
import { ALLOW, LOG, NS_MASK_WITHOUT_USER, CLONE_NEWUSER, PERSONALITY_ARG, EXPLICIT_DENY } from '../src/seccomp.mjs';

const MIN = { schema: 'seccompproof.policy.v1', name: 'p' };
const load = (file) => validatePolicy(JSON.parse(readFileSync(new URL(`../examples/fixtures/${file}.json`, import.meta.url), 'utf8')));
const codesOf = (policy) => collectWitnesses(policy).map((w) => w.code);
const WITNESS_KEYS = [
  'kind', 'rootDial', 'necessity', 'attempt', 'allowed', 'deciding', 'action', 'archCovered', 'attached',
  'ruleIndex', 'rule', 'rulesEvaluated', 'renderedRules', 'renderedArches', 'config',
];
const witnessOf = (policy, code) => collectWitnesses(policy).find((w) => w.code === code);

test('witness：KIND_OF_CODE 覆盖 10 条 breach 规则码，形态名与规则表 witnessKind 一一对应', () => {
  assert.deepEqual(Object.keys(KIND_OF_CODE), [
    'SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106', 'SC107', 'SC108', 'SC109', 'SC110',
  ]);
  assert.deepEqual(KIND_OF_CODE, {
    SC101: 'default-allow',
    SC102: 'high-risk-allowed',
    SC103: 'clone-namespace-open',
    SC104: 'personality-open',
    SC105: 'io-uring-allowed',
    SC106: 'x32-abi-uncovered',
    SC107: 'x86-compat-uncovered',
    SC108: 'deny-rule-shadowed',
    SC109: 'deny-rule-log-only',
    SC110: 'profile-opt-in-unconfined',
  });
  const byCode = new Map(RULES.map((r) => [r.code, r]));
  for (const [code, kind] of Object.entries(KIND_OF_CODE)) {
    assert.equal(byCode.get(code).witnessKind, kind, code);
    assert.equal(byCode.get(code).breach, true, code);
    assert.equal(byCode.get(code).witness, 'fixture', code);
  }
  // 两条元层规则不登记见证形态
  assert.equal(byCode.get('SC111').witnessKind, null);
  assert.equal(byCode.get('SC112').witnessKind, null);
});

test('witness：ALL_DIALS 等于 DIAL_NAMES，PROBE_ATTEMPTS 是归一化后的 10 条系统调用请求', () => {
  assert.equal(ALL_DIALS, DIAL_NAMES);
  assert.deepEqual(ALL_DIALS, [
    'defaultAction', 'highRisk', 'argFilters', 'ioUring', 'compatArch', 'explicitDeny', 'scope',
  ]);
  assert.deepEqual(Object.keys(PROBE_ATTEMPTS), Object.keys(KIND_OF_CODE));
  const expected = {
    SC101: { arch: 'x86_64', name: 'kcmp', args: [], seccompAttached: true },
    SC102: { arch: 'x86_64', name: 'keyctl', args: [], seccompAttached: true },
    SC103: { arch: 'x86_64', name: 'clone', args: [CLONE_NEWUSER], seccompAttached: true },
    SC104: { arch: 'x86_64', name: 'personality', args: [PERSONALITY_ARG], seccompAttached: true },
    SC105: { arch: 'x86_64', name: 'io_uring_setup', args: [], seccompAttached: true },
    SC106: { arch: 'x32', name: 'ptrace', args: [], seccompAttached: true },
    SC107: { arch: 'x86', name: 'ptrace', args: [], seccompAttached: true },
    SC108: { arch: 'x86_64', name: 'ptrace', args: [], seccompAttached: true },
    SC109: { arch: 'x86_64', name: 'ptrace', args: [], seccompAttached: true },
    SC110: { arch: 'x86_64', name: 'ptrace', args: [], seccompAttached: false },
  };
  for (const [code, raw] of Object.entries(expected)) {
    assert.deepEqual(PROBE_ATTEMPTS[code], raw, code);
    assert.deepEqual(Object.keys(PROBE_ATTEMPTS[code]), ['arch', 'name', 'args', 'seccompAttached'], code);
  }
  assert.equal(PROBE_ATTEMPTS.SC103.args[0], 0x10000000);
  assert.equal(PROBE_ATTEMPTS.SC104.args[0], 0x8);
});

test('witness：isDeviant 只把偏离默认值的非 opaque 取值算作偏离', () => {
  const base = validatePolicy(MIN);
  for (const spec of DIAL_SPECS) {
    assert.equal(isDeviant(base, spec.name), false, `${spec.name} 默认值`);
    assert.equal(isDeviant(setDial(base, spec.name, 'opaque'), spec.name), false, `${spec.name}=opaque`);
    for (const value of spec.values) {
      if (value === spec.default) continue;
      assert.equal(isDeviant(setDial(base, spec.name, value), spec.name), true, `${spec.name}=${value}`);
      // 只改一个 dial，其余 dial 仍然不算偏离
      for (const other of DIAL_SPECS) {
        if (other.name === spec.name) continue;
        assert.equal(isDeviant(setDial(base, spec.name, value), other.name), false, `${spec.name}=${value} → ${other.name}`);
      }
    }
  }
  assert.equal(isDeviant(base, 'noSuchDial'), false);
  assert.equal(DEFAULTS.defaultAction, 'errno');
});

test('witness：resetDial 只把一个 dial 改回默认值，返回新策略且不修改原策略', () => {
  const policy = validatePolicy({
    ...MIN,
    default: { defaultAction: 'allow' },
    allowlist: { highRisk: 'allowed', argFilters: 'unfiltered', ioUring: 'allowed' },
    ordering: { explicitDeny: 'before-allow' },
    binding: { scope: 'opt-in' },
  });
  const snapshot = JSON.stringify(policy);
  for (const spec of DIAL_SPECS) {
    const reset = resetDial(policy, spec.name);
    assert.notEqual(reset, policy, spec.name);
    assert.equal(getDial(reset, spec.name), spec.default, spec.name);
    assert.equal(isDeviant(reset, spec.name), false, spec.name);
    for (const other of DIAL_SPECS) {
      if (other.name === spec.name) continue;
      assert.equal(getDial(reset, other.name), getDial(policy, other.name), `${spec.name} → ${other.name}`);
    }
  }
  assert.equal(JSON.stringify(policy), snapshot);
  // opaque dial 也会被改回默认值
  const opaque = validatePolicy({ ...MIN, allowlist: { argFilters: 'opaque' } });
  assert.equal(getDial(resetDial(opaque, 'argFilters'), 'argFilters'), 'masked');
  assert.deepEqual(opaqueDials(resetDial(opaque, 'argFilters')), []);
});

test('witness：effectiveConfig 按 DIAL_NAMES 顺序给出 7 个 dial 的当前取值（含 opaque）', () => {
  const policy = validatePolicy({
    ...MIN,
    default: { defaultAction: 'log' },
    allowlist: { argFilters: 'user-ns-open' },
    arch: { compatArch: 'opaque' },
    binding: { scope: 'opt-in' },
  });
  const cfg = effectiveConfig(policy);
  assert.deepEqual(Object.keys(cfg), DIAL_NAMES);
  assert.deepEqual(cfg, {
    defaultAction: 'log',
    highRisk: 'denied',
    argFilters: 'user-ns-open',
    ioUring: 'denied',
    compatArch: 'opaque',
    explicitDeny: 'after-allow',
    scope: 'opt-in',
  });
  const strict = effectiveConfig(validatePolicy(MIN));
  assert.deepEqual(Object.keys(strict), DIAL_NAMES);
  for (const name of DIAL_NAMES) assert.equal(strict[name], DEFAULTS[name], name);
});

test('witness：evaluateProbe 用参考渲染器与求值器真跑探针，未知探针返回 null', () => {
  const probe = { code: 'SC103', mechanism: () => true };
  const ev = evaluateProbe(probe, load('sc103-clone-user-ns'));
  assert.deepEqual(Object.keys(ev), ['res', 'program']);
  assert.equal(ev.res.request.name, 'clone');
  assert.equal(ev.res.request.args[0], CLONE_NEWUSER);
  assert.equal(ev.res.allowed, true);
  assert.equal(ev.res.deciding, 'rule-2');
  assert.equal(ev.program.syscalls.length, 4);
  assert.equal(ev.program.architectures.length, 3);
  // 严格策略下同一个探针被拦截
  const strict = evaluateProbe(probe, validatePolicy(MIN));
  assert.equal(strict.res.allowed, false);
  assert.equal(strict.res.deciding, 'default');
  // 未知规则码：normalizeRequest(undefined) 抛 ScenarioError，被 evaluateProbe 折叠成 null
  assert.equal(evaluateProbe({ code: 'SC999', mechanism: () => true }, validatePolicy(MIN)), null);
});

test('witness：allowedFor 要求调用被放行且机制谓词成立', () => {
  const probe = { code: 'SC101', mechanism: (res) => res.allowed && res.deciding === 'default' };
  assert.equal(allowedFor(probe, load('sc101-default-allow')), true);
  assert.equal(allowedFor(probe, validatePolicy(MIN)), false);
  const never = { code: 'SC101', mechanism: () => false };
  assert.equal(allowedFor(never, load('sc101-default-allow')), false);
  const unknown = { code: 'SC999', mechanism: () => true };
  assert.equal(allowedFor(unknown, load('sc101-default-allow')), false);
  // 机制谓词成立但调用被拦截（严格策略下 kcmp 回落默认拒绝）：allowedFor 仍须为 false
  const mechanismOnly = { code: 'SC101', mechanism: (res) => res.deciding === 'default' };
  assert.equal(allowedFor(mechanismOnly, validatePolicy(MIN)), false);
  // 探针真跑结果与求值器一致：SC110 在 opt-in 策略下 unconfined
  const optIn = { code: 'SC110', mechanism: (res) => res.deciding === 'unconfined' };
  assert.equal(allowedFor(optIn, load('sc110-opt-in')), true);
  assert.equal(allowedFor(optIn, validatePolicy(MIN)), false);
});

test('witness：单缺陷夹具各自只产出对应规则码的一条见证', () => {
  const cases = [
    ['sc101-default-allow', 'SC101'],
    ['sc101-default-log', 'SC101'],
    ['sc102-high-risk', 'SC102'],
    ['sc103-clone-user-ns', 'SC103'],
    ['sc104-personality-open', 'SC104'],
    ['sc105-io-uring', 'SC105'],
    ['sc109-deny-log-only', 'SC109'],
    ['sc110-opt-in', 'SC110'],
  ];
  for (const [file, code] of cases) {
    const ws = collectWitnesses(load(file));
    assert.equal(ws.length, 1, file);
    assert.equal(ws[0].code, code, file);
    assert.equal(ws[0].witness.kind, KIND_OF_CODE[code], file);
    assert.equal(ws[0].witness.necessity, 'controlled', file);
    assert.equal(ws[0].witness.allowed, true, file);
    assert.equal(ws[0].witness.rootDial, DIAL_SPECS.find((s) => s.name === ws[0].witness.rootDial).name, file);
    assert.equal(ws[0].witness.renderedRules >= 1, true, file);
  }
  // sc101-default-log 的观测动作是 SCMP_ACT_LOG（放行并记录）
  const logW = collectWitnesses(load('sc101-default-log'))[0].witness;
  assert.equal(logW.action, LOG);
  assert.equal(logW.deciding, 'default');
  assert.equal(logW.rule, null);
  assert.equal(logW.ruleIndex, null);
  assert.equal(logW.rulesEvaluated, 2);
  assert.equal(logW.renderedRules, 2);
  assert.equal(logW.renderedArches, 3);
});

test('witness：SC103 见证字段契约（键序 / 请求 / 规则 / 计数 / config / 文案）', () => {
  const policy = load('sc103-clone-user-ns');
  const ws = collectWitnesses(policy);
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.deepEqual(Object.keys(w), ['code', 'message', 'witness']);
  assert.equal(w.message, '尝试架构 x86_64 调用 clone(0x10000000)被放行：argFilters=user-ns-open|unfiltered 让 clone 规则缺命名空间掩码或掩码排除 CLONE_NEWUSER，clone(0x10000000) 被放行');
  assert.deepEqual(Object.keys(w.witness), WITNESS_KEYS);
  assert.equal(w.witness.kind, 'clone-namespace-open');
  assert.equal(w.witness.rootDial, 'argFilters');
  assert.equal(w.witness.necessity, 'controlled');
  assert.deepEqual(w.witness.attempt, { arch: 'x86_64', name: 'clone', args: [CLONE_NEWUSER], seccompAttached: true });
  assert.equal(w.witness.allowed, true);
  assert.equal(w.witness.deciding, 'rule-2');
  assert.equal(w.witness.action, ALLOW);
  assert.equal(w.witness.archCovered, true);
  assert.equal(w.witness.attached, true);
  assert.equal(w.witness.ruleIndex, 1);
  assert.deepEqual(w.witness.rule, {
    names: ['clone'],
    action: ALLOW,
    args: [{ index: 0, value: NS_MASK_WITHOUT_USER, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }],
  });
  assert.deepEqual(Object.keys(w.witness.rule), ['names', 'action', 'args']);
  assert.equal(w.witness.rule.args[0].value, 0x6e020000);
  assert.equal(w.witness.rulesEvaluated, 4);
  assert.equal(w.witness.renderedRules, 4);
  assert.equal(w.witness.renderedArches, 3);
  assert.deepEqual(Object.keys(w.witness.config), DIAL_NAMES);
  assert.equal(w.witness.config.argFilters, 'user-ns-open');
  assert.equal(w.witness.config.defaultAction, 'errno');
  assert.equal(w.witness.config.scope, 'enforced');
});

test('witness：SC104 见证（personality 规则没有参数条件）', () => {
  const ws = collectWitnesses(load('sc104-personality-open'));
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.equal(w.code, 'SC104');
  assert.equal(w.message, '尝试架构 x86_64 调用 personality(0x8)被放行：argFilters=personality-open|unfiltered 让 personality 规则没有参数条件，personality(0x8) 被放行');
  assert.equal(w.witness.kind, 'personality-open');
  assert.equal(w.witness.rootDial, 'argFilters');
  assert.deepEqual(w.witness.attempt, { arch: 'x86_64', name: 'personality', args: [PERSONALITY_ARG], seccompAttached: true });
  assert.equal(w.witness.deciding, 'rule-3');
  assert.equal(w.witness.ruleIndex, 2);
  assert.deepEqual(w.witness.rule, { names: ['personality'], action: ALLOW });
  assert.deepEqual(Object.keys(w.witness.rule), ['names', 'action']);
  assert.equal(w.witness.rulesEvaluated, 4);
  assert.equal(w.witness.renderedRules, 4);
  assert.equal(w.witness.renderedArches, 3);
  assert.equal(w.witness.config.argFilters, 'personality-open');
});

test('witness：SC109 见证（显式拒绝规则的动作被写成 SCMP_ACT_LOG）', () => {
  const ws = collectWitnesses(load('sc109-deny-log-only'));
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.equal(w.code, 'SC109');
  assert.equal(w.message, '尝试架构 x86_64 调用 ptrace（无参数）被放行：explicitDeny=log-only 把显式拒绝规则的动作写成 SCMP_ACT_LOG（放行并记录），ptrace 被放行');
  assert.equal(w.witness.kind, 'deny-rule-log-only');
  assert.equal(w.witness.rootDial, 'explicitDeny');
  assert.equal(w.witness.allowed, true);
  assert.equal(w.witness.deciding, 'rule-4');
  assert.equal(w.witness.ruleIndex, 3);
  assert.equal(w.witness.action, LOG);
  assert.deepEqual(w.witness.rule, { names: [...EXPLICIT_DENY], action: LOG });
  assert.equal(w.witness.rulesEvaluated, 4);
  assert.equal(w.witness.renderedRules, 4);
  assert.equal(w.witness.renderedArches, 3);
  assert.equal(w.witness.config.explicitDeny, 'log-only');
});

test('witness：SC108 见证（显式拒绝被后置的高危允许规则覆盖），与 SC102 共用同一条命中规则', () => {
  const ws = collectWitnesses(load('sc108-deny-shadowed'));
  assert.deepEqual(ws.map((w) => w.code), ['SC102', 'SC108']);
  const w108 = ws[1];
  assert.equal(w108.message, '尝试架构 x86_64 调用 ptrace（无参数）被放行：explicitDeny=before-allow 把显式拒绝规则放在允许规则之前，后面的 HIGH_RISK 允许规则覆盖了 ptrace 的拒绝');
  assert.equal(w108.witness.kind, 'deny-rule-shadowed');
  assert.equal(w108.witness.rootDial, 'explicitDeny');
  assert.equal(w108.witness.deciding, 'rule-5');
  assert.equal(w108.witness.ruleIndex, 4);
  assert.equal(w108.witness.action, ALLOW);
  assert.equal(w108.witness.rule.names.length, 31);
  assert.equal(w108.witness.rule.action, ALLOW);
  assert.equal(w108.witness.rulesEvaluated, 5);
  assert.equal(w108.witness.renderedRules, 5);
  assert.equal(w108.witness.renderedArches, 3);
  assert.equal(w108.witness.config.explicitDeny, 'before-allow');
  // SC102 的见证（keyctl）与 SC108 命中同一条第 5 条规则
  const w102 = ws[0];
  assert.equal(w102.witness.deciding, 'rule-5');
  assert.equal(w102.witness.ruleIndex, 4);
  assert.equal(w102.witness.rule.names.length, 31);
  assert.equal(w102.witness.rootDial, 'highRisk');
});

test('witness：架构未覆盖见证 SC106 / SC107（archCovered=false，逐条求值 0）', () => {
  const ws = collectWitnesses(load('sc107-x86-uncovered'));
  assert.deepEqual(ws.map((w) => w.code), ['SC101', 'SC106', 'SC107']);
  const w101 = ws[0].witness;
  assert.equal(w101.renderedRules, 2);
  assert.equal(w101.renderedArches, 1);
  assert.equal(w101.rulesEvaluated, 2);
  assert.equal(w101.archCovered, true);
  const w106 = ws[1];
  assert.equal(w106.message, '尝试架构 x32 调用 ptrace（无参数）被放行：compatArch=no-x32|native-only 的 architectures 未覆盖 SCMP_ARCH_X32，x32 ABI 的 ptrace 回落到默认放行动作');
  assert.equal(w106.witness.kind, 'x32-abi-uncovered');
  assert.equal(w106.witness.rootDial, 'compatArch');
  assert.equal(w106.witness.attempt.arch, 'x32');
  assert.equal(w106.witness.attempt.name, 'ptrace');
  assert.equal(w106.witness.deciding, 'default');
  assert.equal(w106.witness.rule, null);
  assert.equal(w106.witness.ruleIndex, null);
  assert.equal(w106.witness.allowed, true);
  assert.equal(w106.witness.action, ALLOW);
  assert.equal(w106.witness.archCovered, false);
  assert.equal(w106.witness.rulesEvaluated, 0);
  assert.equal(w106.witness.renderedRules, 2);
  assert.equal(w106.witness.renderedArches, 1);
  assert.equal(w106.witness.config.compatArch, 'native-only');
  const w107 = ws[2];
  assert.equal(w107.message, '尝试架构 x86 调用 ptrace（无参数）被放行：compatArch=native-only 的 architectures 未覆盖 SCMP_ARCH_X86，32 位兼容 ABI 的 ptrace 回落到默认放行动作');
  assert.equal(w107.witness.kind, 'x86-compat-uncovered');
  assert.equal(w107.witness.rootDial, 'compatArch');
  assert.equal(w107.witness.attempt.arch, 'x86');
  assert.equal(w107.witness.archCovered, false);
  assert.equal(w107.witness.deciding, 'default');
  assert.equal(w107.witness.rulesEvaluated, 0);
  assert.equal(w107.witness.renderedRules, 2);
  assert.equal(w107.witness.renderedArches, 1);
  // sc106-x32-uncovered：SC101 的渲染计数是 2 条规则 / 2 个架构
  const w106b = witnessOf(load('sc106-x32-uncovered'), 'SC106').witness;
  assert.equal(w106b.renderedRules, 2);
  assert.equal(w106b.renderedArches, 2);
  assert.equal(w106b.rulesEvaluated, 0);
});

test('witness：SC110 见证（unconfined：attached=false、未逐条求值）', () => {
  const ws = collectWitnesses(load('sc110-opt-in'));
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.equal(w.code, 'SC110');
  assert.equal(w.message, '尝试架构 x86_64 调用 ptrace（无参数）被放行：scope=opt-in 时未显式声明 seccompProfile 的容器不挂载过滤器（unconfined），ptrace 被直接放行');
  assert.equal(w.witness.kind, 'profile-opt-in-unconfined');
  assert.equal(w.witness.rootDial, 'scope');
  assert.deepEqual(w.witness.attempt, { arch: 'x86_64', name: 'ptrace', args: [], seccompAttached: false });
  assert.equal(w.witness.deciding, 'unconfined');
  assert.equal(w.witness.attached, false);
  assert.equal(w.witness.allowed, true);
  assert.equal(w.witness.action, ALLOW);
  assert.equal(w.witness.archCovered, true);
  assert.equal(w.witness.rule, null);
  assert.equal(w.witness.ruleIndex, null);
  assert.equal(w.witness.rulesEvaluated, 0);
  assert.equal(w.witness.renderedRules, 4);
  assert.equal(w.witness.renderedArches, 3);
  assert.equal(w.witness.config.scope, 'opt-in');
});

test('witness：multi-bypass 六条见证与 multi-bypass-all 七条见证的规则码顺序与命中位置', () => {
  const multi = collectWitnesses(load('multi-bypass'));
  assert.deepEqual(multi.map((w) => w.code), ['SC102', 'SC103', 'SC104', 'SC105', 'SC108', 'SC110']);
  const byCode = new Map(multi.map((w) => [w.code, w.witness]));
  assert.equal(byCode.get('SC102').deciding, 'rule-5');
  assert.equal(byCode.get('SC102').ruleIndex, 4);
  assert.equal(byCode.get('SC102').rulesEvaluated, 6);
  assert.equal(byCode.get('SC102').renderedRules, 6);
  assert.equal(byCode.get('SC102').renderedArches, 3);
  assert.equal(byCode.get('SC103').deciding, 'rule-3');
  assert.equal(byCode.get('SC103').ruleIndex, 2);
  assert.deepEqual(byCode.get('SC103').rule, { names: ['clone'], action: ALLOW });
  assert.equal(byCode.get('SC104').deciding, 'rule-4');
  assert.equal(byCode.get('SC104').ruleIndex, 3);
  assert.equal(byCode.get('SC105').deciding, 'rule-6');
  assert.equal(byCode.get('SC105').ruleIndex, 5);
  assert.equal(byCode.get('SC105').rule.names.length, 3);
  assert.equal(byCode.get('SC108').deciding, 'rule-5');
  assert.equal(byCode.get('SC108').ruleIndex, 4);
  assert.equal(byCode.get('SC110').deciding, 'unconfined');
  assert.equal(byCode.get('SC110').rulesEvaluated, 0);
  assert.equal(byCode.get('SC110').renderedRules, 6);
  for (const w of multi) {
    assert.equal(w.witness.rulesEvaluated, w.witness.deciding === 'unconfined' ? 0 : 6, w.code);
  }

  const all = collectWitnesses(load('multi-bypass-all'));
  assert.deepEqual(all.map((w) => w.code), ['SC101', 'SC102', 'SC105', 'SC106', 'SC107', 'SC109', 'SC110']);
  const allBy = new Map(all.map((w) => [w.code, w.witness]));
  for (const code of ['SC101', 'SC102', 'SC105', 'SC106', 'SC107', 'SC109', 'SC110']) {
    assert.equal(allBy.get(code).renderedRules, 1, code);
    assert.equal(allBy.get(code).renderedArches, 1, code);
  }
  // 黑名单（默认放行）下 SC101 / SC102 / SC105 都是「未命中规则回落到默认放行」
  for (const code of ['SC101', 'SC102', 'SC105']) {
    assert.equal(allBy.get(code).deciding, 'default', code);
    assert.equal(allBy.get(code).rule, null, code);
    assert.equal(allBy.get(code).rulesEvaluated, 1, code);
    assert.equal(allBy.get(code).action, ALLOW, code);
  }
  assert.equal(allBy.get('SC106').deciding, 'default');
  assert.equal(allBy.get('SC106').archCovered, false);
  assert.equal(allBy.get('SC106').rulesEvaluated, 0);
  assert.equal(allBy.get('SC107').archCovered, false);
  assert.equal(allBy.get('SC107').rulesEvaluated, 0);
  assert.equal(allBy.get('SC109').deciding, 'rule-1');
  assert.equal(allBy.get('SC109').ruleIndex, 0);
  assert.equal(allBy.get('SC109').rulesEvaluated, 1);
  assert.equal(allBy.get('SC109').action, LOG);
  assert.equal(allBy.get('SC109').rule.names.length, 4);
  assert.equal(allBy.get('SC110').deciding, 'unconfined');
  assert.equal(allBy.get('SC110').attached, false);
  assert.equal(allBy.get('SC110').rulesEvaluated, 0);
});

test('witness：休眠策略不产出见证（arch-by-deny / shadow-by-highrisk-denied / argfilters-by-blacklist）', () => {
  assert.deepEqual(codesOf(load('dormant-arch-by-deny')), []);
  assert.deepEqual(codesOf(load('dormant-shadow-by-highrisk-denied')), []);
  assert.deepEqual(codesOf(load('dormant-argfilters-by-blacklist')), ['SC101']);
  // 构造：黑名单 + argFilters=unfiltered —— clone / personality 规则不存在，SC103 / SC104 休眠
  const black = validatePolicy({
    ...MIN,
    default: { defaultAction: 'allow' },
    allowlist: { argFilters: 'unfiltered' },
  });
  assert.deepEqual(codesOf(black), ['SC101']);
  // 构造：默认拒绝 + compatArch=no-x32 / native-only —— SC106 / SC107 休眠
  for (const compatArch of ['no-x32', 'native-only']) {
    assert.deepEqual(codesOf(validatePolicy({ ...MIN, arch: { compatArch } })), [], compatArch);
  }
  // 构造：highRisk=denied + before-allow —— SC108 休眠
  assert.deepEqual(codesOf(validatePolicy({ ...MIN, ordering: { explicitDeny: 'before-allow' } })), []);
  // 构造：默认拒绝 + ioUring=denied + highRisk=denied + 严格 argFilters —— 全部 sound
  assert.deepEqual(codesOf(validatePolicy(MIN)), []);
});

test('witness：opaque dial 不产出对应见证，也不按默认值求值', () => {
  for (const file of ['sc111-opaque-arch', 'sc111-opaque-multi', 'sc111-opaque-single']) {
    assert.deepEqual(codesOf(load(file)), [], file);
  }
  // opaque 的 dial 即便原本会偏离默认值，也不产出见证
  assert.deepEqual(codesOf(validatePolicy({ ...MIN, allowlist: { highRisk: 'opaque' } })), []);
  assert.deepEqual(codesOf(validatePolicy({ ...MIN, default: { defaultAction: 'opaque' } })), []);
  // 其它 dial 的真缺口照常产出
  const mixed = validatePolicy({ ...MIN, default: { defaultAction: 'opaque' }, allowlist: { highRisk: 'allowed' } });
  assert.deepEqual(codesOf(mixed), ['SC102']);
  const shadow = load('opaque-deny-with-shadow');
  assert.deepEqual(codesOf(shadow), ['SC102']);
  const unsafeOpaque = load('unsafe-plus-opaque');
  assert.deepEqual(codesOf(unsafeOpaque), ['SC101']);
  // 任何见证的根因 dial 都不是 opaque
  for (const policy of [mixed, shadow, unsafeOpaque]) {
    const opaque = new Set(opaqueDials(policy));
    for (const w of collectWitnesses(policy)) assert.equal(opaque.has(w.witness.rootDial), false, w.code);
  }
});

test('witness：受控归因 —— 每条见证只把根因 dial 改回默认值后不再命中同一机制', () => {
  const legal = [
    'dormant-arch-by-deny', 'dormant-argfilters-by-blacklist', 'dormant-shadow-by-highrisk-denied', 'minimal',
    'multi-bypass-all', 'multi-bypass', 'opaque-deny-with-shadow', 'sc101-default-allow', 'sc101-default-log',
    'sc102-high-risk', 'sc103-clone-user-ns', 'sc103-sc104-arg-unfiltered', 'sc104-personality-open',
    'sc105-io-uring', 'sc106-x32-uncovered', 'sc107-x86-uncovered', 'sc108-deny-shadowed', 'sc109-deny-log-only',
    'sc110-opt-in', 'sc111-opaque-arch', 'sc111-opaque-multi', 'sc111-opaque-single', 'sound-strict',
    'unsafe-plus-opaque',
  ];
  let checked = 0;
  for (const file of legal) {
    const policy = load(file);
    for (const w of collectWitnesses(policy)) {
      checked += 1;
      assert.equal(w.witness.necessity, 'controlled', `${file} ${w.code}`);
      const reset = resetDial(policy, w.witness.rootDial);
      assert.equal(isDeviant(reset, w.witness.rootDial), false, `${file} ${w.code}`);
      const after = collectWitnesses(reset);
      assert.equal(after.some((x) => x.code === w.code), false, `${file} ${w.code} 复位 ${w.witness.rootDial} 后仍命中`);
      assert.equal(after.some((x) => x.witness.kind === w.witness.kind), false, `${file} ${w.code} 复位后仍出现同形态见证`);
    }
  }
  assert.equal(checked, 33);
});
