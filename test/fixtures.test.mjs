import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';
import { RULES, RULES_BY_CODE, RULE_ORDER } from '../src/rules.mjs';
import { exitCodeForVerdict } from '../src/verdict.mjs';
import { SCHEMA } from '../src/policy.mjs';

const DIR = new URL('../examples/fixtures/', import.meta.url);
const FILES = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort();
const INVALID = FILES.filter((f) => f.startsWith('invalid-'));
const LEGAL = FILES.filter((f) => !f.startsWith('invalid-'));
const readText = (file) => readFileSync(new URL(file.endsWith('.json') ? file : `${file}.json`, DIR), 'utf8');
const rawOf = (file) => JSON.parse(readText(file));
const policyOf = (file) => validatePolicy(rawOf(file));
const auditOf = (file) => auditPolicy(policyOf(file));
const codesOf = (file) => auditOf(file).findings.map((f) => f.code);
const LEGAL_KEYS = [
  'dormant-arch-by-deny', 'dormant-argfilters-by-blacklist', 'dormant-shadow-by-highrisk-denied', 'minimal',
  'multi-bypass-all', 'multi-bypass', 'opaque-deny-with-shadow', 'sc101-default-allow', 'sc101-default-log',
  'sc102-high-risk', 'sc103-clone-user-ns', 'sc103-sc104-arg-unfiltered', 'sc104-personality-open',
  'sc105-io-uring', 'sc106-x32-uncovered', 'sc107-x86-uncovered', 'sc108-deny-shadowed', 'sc109-deny-log-only',
  'sc110-opt-in', 'sc111-opaque-arch', 'sc111-opaque-multi', 'sc111-opaque-single', 'sound-strict',
  'unsafe-plus-opaque',
];

test('fixtures：目录共 42 份（24 合法 + 18 非法），文件名与清单一致', () => {
  assert.equal(FILES.length, 42);
  assert.equal(LEGAL.length, 24);
  assert.equal(INVALID.length, 18);
  assert.deepEqual(LEGAL.map((f) => f.replace(/\.json$/, '')), LEGAL_KEYS);
  assert.deepEqual(INVALID, [
    'invalid-allowlist-null.json', 'invalid-argfilters-value.json', 'invalid-bad-json.json', 'invalid-default-type.json',
    'invalid-defaultAction-number.json', 'invalid-enum-value.json', 'invalid-extra-top-key.json',
    'invalid-missing-schema.json', 'invalid-name-empty.json', 'invalid-name-type.json', 'invalid-opaque-typo.json',
    'invalid-schema-type.json', 'invalid-schema-version.json', 'invalid-top-array.json', 'invalid-top-null.json',
    'invalid-type-section.json', 'invalid-unknown-dial.json', 'invalid-unknown-section.json',
  ]);
  assert.equal(new Set(FILES).size, 42);
});

test('fixtures：每份合法夹具都能通过 validatePolicy，schema 正确、name 非空（minimal 归一为 unnamed）', () => {
  for (const file of LEGAL) {
    const policy = policyOf(file);
    assert.equal(policy.schema, SCHEMA, file);
    assert.equal(typeof policy.name, 'string', file);
    assert.equal(policy.name.length > 0, true, file);
    assert.deepEqual(Object.keys(policy), ['schema', 'name', 'default', 'allowlist', 'arch', 'ordering', 'binding'], file);
    if (file === 'minimal.json') assert.equal(policy.name, 'unnamed');
    else assert.equal(policy.name, file.replace(/\.json$/, ''));
    // 夹具文件本身是原始声明（未补默认值），只有 minimal 省略了 name
    const raw = rawOf(file);
    assert.equal(raw.schema, SCHEMA, file);
  }
  // 每份合法夹具都可重复审计（确定性）
  for (const file of LEGAL) {
    assert.deepEqual(auditPolicy(policyOf(file)), auditPolicy(policyOf(file)), file);
  }
});

test('fixtures：18 份非法夹具全部被拒 —— 17 份 PolicyError + 1 份 SyntaxError', () => {
  for (const file of INVALID) {
    if (file === 'invalid-bad-json.json') {
      assert.throws(() => JSON.parse(readText(file)), SyntaxError, file);
      continue;
    }
    assert.doesNotThrow(() => JSON.parse(readText(file)), file);
    assert.throws(() => validatePolicy(rawOf(file)),
      (e) => e instanceof PolicyError && e.name === 'PolicyError' && e.code === 'ERR_POLICY' && e.message.length > 0, file);
  }
  const messages = {
    'invalid-allowlist-null.json': 'allowlist 必须是 JSON 对象',
    'invalid-argfilters-value.json': 'argFilters 必须是 masked / user-ns-open / personality-open / unfiltered 或 "opaque"（收到 "everyone"）',
    'invalid-default-type.json': 'default 必须是 JSON 对象',
    'invalid-defaultAction-number.json': 'defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 1）',
    'invalid-enum-value.json': 'defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 "trap"）',
    'invalid-extra-top-key.json': '策略里不认识的字段：description',
    'invalid-missing-schema.json': 'schema 必须是 "seccompproof.policy.v1"（收到 undefined）',
    'invalid-name-empty.json': 'name 必须是非空字符串',
    'invalid-name-type.json': 'name 必须是非空字符串',
    'invalid-opaque-typo.json': 'highRisk 必须是 denied / allowed 或 "opaque"（收到 "opaqe"）',
    'invalid-schema-type.json': 'schema 必须是 "seccompproof.policy.v1"（收到 1）',
    'invalid-schema-version.json': 'schema 必须是 "seccompproof.policy.v1"（收到 "seccompproof.policy.v2"）',
    'invalid-top-array.json': '策略必须是 JSON 对象',
    'invalid-top-null.json': '策略必须是 JSON 对象',
    'invalid-type-section.json': 'allowlist 必须是 JSON 对象',
    'invalid-unknown-dial.json': 'allowlist 里不认识的字段：bogus',
    'invalid-unknown-section.json': '策略里不认识的字段：filesystem',
  };
  for (const [file, msg] of Object.entries(messages)) {
    assert.throws(() => validatePolicy(rawOf(file)),
      (e) => e instanceof PolicyError && e.message === msg, file);
  }
  // invalid-enum-value 的具体文案由夹具取值决定：格式与其它枚举错误一致
  const enumErr = (() => { try { validatePolicy(rawOf('invalid-enum-value.json')); return null; } catch (e) { return e; } })();
  assert.equal(enumErr instanceof PolicyError, true);
  assert.equal(enumErr.message.startsWith('defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 '), true);
});

test('fixtures：单缺陷夹具只命中对应规则码且恰 1 条见证', () => {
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
    const result = auditOf(file);
    assert.deepEqual(result.findings.map((f) => f.code), [code], file);
    assert.equal(result.witnesses.length, 1, file);
    assert.equal(result.witnesses[0].code, code, file);
    assert.equal(result.verdict, 'bypassable', file);
    assert.equal(exitCodeForVerdict(result.verdict), 1, file);
    assert.equal(result.proof.status, 'unsound', file);
    assert.deepEqual(result.opaqueDials, [], file);
    // 只有一条义务 unsound，其余 sound
    assert.equal(result.proof.obligations.filter((o) => o.status === 'unsound').length, 1, file);
    assert.equal(result.proof.obligations.filter((o) => o.status === 'sound').length, 9, file);
    // 发现带 witness，且 subject 是根因 dial
    assert.equal(result.findings[0].subject, result.witnesses[0].witness.rootDial, file);
    assert.equal(result.findings[0].witness, result.witnesses[0].witness, file);
  }
});

test('fixtures：组合夹具的规则码集合固定（按 RULE_ORDER 排序）', () => {
  assert.deepEqual(codesOf('sc103-sc104-arg-unfiltered'), ['SC103', 'SC104']);
  assert.deepEqual(codesOf('sc106-x32-uncovered'), ['SC101', 'SC106']);
  assert.deepEqual(codesOf('sc107-x86-uncovered'), ['SC101', 'SC106', 'SC107']);
  assert.deepEqual(codesOf('sc108-deny-shadowed'), ['SC102', 'SC108']);
  assert.deepEqual(codesOf('multi-bypass'), ['SC102', 'SC103', 'SC104', 'SC105', 'SC108', 'SC110']);
  assert.deepEqual(codesOf('multi-bypass-all'), ['SC101', 'SC102', 'SC105', 'SC106', 'SC107', 'SC109', 'SC110']);
  for (const [file, codes] of [
    ['sc103-sc104-arg-unfiltered', 2], ['sc106-x32-uncovered', 2], ['sc107-x86-uncovered', 3],
    ['sc108-deny-shadowed', 2], ['multi-bypass', 6], ['multi-bypass-all', 7],
  ]) {
    const result = auditOf(file);
    assert.equal(result.witnesses.length, codes, file);
    assert.equal(result.verdict, 'bypassable', file);
    assert.deepEqual(result.findings.map((f) => f.witness.rootDial), result.witnesses.map((w) => w.witness.rootDial), file);
    assert.equal(result.findings.some((f) => f.code === 'SC112'), false, file);
  }
  // sc107 的证明层：SC101、SC106、SC107 三条义务 unsound
  const p107 = auditOf('sc107-x86-uncovered').proof;
  assert.deepEqual(p107.obligations.filter((o) => o.status === 'unsound').map((o) => o.id),
    ['P-DEFAULT-DENY', 'P-X32-COVERED', 'P-X86-COVERED']);
});

test('fixtures：opaque 夹具只产出 SC111、witness 0、opaqueDials 对应、退出码 3', () => {
  const cases = [
    ['sc111-opaque-arch', ['compatArch']],
    ['sc111-opaque-multi', ['defaultAction', 'scope']],
    ['sc111-opaque-single', ['argFilters']],
  ];
  for (const [file, dials] of cases) {
    const result = auditOf(file);
    assert.deepEqual(result.opaqueDials, dials, file);
    assert.deepEqual(result.findings.map((f) => f.code), ['SC111'], file);
    assert.equal(result.witnesses.length, 0, file);
    assert.equal(result.verdict, 'unproven', file);
    assert.equal(exitCodeForVerdict(result.verdict), 3, file);
    assert.equal(result.proof.status, 'unproven', file);
    assert.equal('witness' in result.findings[0], false, file);
    assert.equal(result.findings[0].subject, 'policy', file);
    assert.equal(result.findings[0].message, `策略声明了模型外行为：${dials.join('、')}`, file);
    // OPAQUE-* 义务排在最前，且只阻塞依赖该 dial 的义务
    const ob = result.proof.obligations;
    assert.deepEqual(ob.slice(0, dials.length).map((o) => o.id), dials.map((d) => `OPAQUE-${d}`), file);
    assert.equal(ob.length, 10 + dials.length, file);
    for (const o of ob) {
      if (o.id.startsWith('OPAQUE-')) assert.equal(o.status, 'unproven', file);
    }
  }
  // arch opaque 阻塞 SC106 / SC107 两条义务
  const archOb = auditOf('sc111-opaque-arch').proof.obligations;
  assert.equal(archOb.find((o) => o.id === 'P-X32-COVERED').status, 'unproven');
  assert.equal(archOb.find((o) => o.id === 'P-X86-COVERED').status, 'unproven');
  assert.equal(archOb.filter((o) => o.status === 'sound').length, 8);
  // argFilters opaque 阻塞 SC103 / SC104 两条义务
  const argOb = auditOf('sc111-opaque-single').proof.obligations;
  assert.equal(argOb.find((o) => o.id === 'P-CLONE-NS-BLOCKED').status, 'unproven');
  assert.equal(argOb.find((o) => o.id === 'P-PERSONALITY-RESTRICTED').status, 'unproven');
  assert.equal(argOb.filter((o) => o.status === 'sound').length, 8);
});

test('fixtures：unsafe-plus-opaque 与 opaque-deny-with-shadow 同时有真发现与 SC111（bypassable 优先）', () => {
  const unsafe = auditOf('unsafe-plus-opaque');
  assert.deepEqual(unsafe.findings.map((f) => f.code), ['SC101', 'SC111']);
  assert.deepEqual(unsafe.opaqueDials, ['compatArch']);
  assert.equal(unsafe.witnesses.length, 1);
  assert.equal(unsafe.verdict, 'bypassable');
  assert.equal(unsafe.proof.status, 'unsound');
  assert.equal(exitCodeForVerdict(unsafe.verdict), 1);
  assert.equal(unsafe.findings[0].message, unsafe.witnesses[0].message);
  assert.equal(unsafe.findings[1].message, '策略声明了模型外行为：compatArch');

  const shadow = auditOf('opaque-deny-with-shadow');
  assert.deepEqual(shadow.findings.map((f) => f.code), ['SC102', 'SC111']);
  assert.deepEqual(shadow.opaqueDials, ['explicitDeny']);
  assert.equal(shadow.witnesses.length, 1);
  assert.equal(shadow.verdict, 'bypassable');
  assert.equal(shadow.proof.status, 'unsound');
  assert.equal(shadow.findings[0].witness.renderedRules, 5);
  assert.equal(shadow.findings[1].message, '策略声明了模型外行为：explicitDeny');
});

test('fixtures：休眠夹具 —— 一条真缺口（dormant-argfilters-by-blacklist）与两份 sound', () => {
  const dormantArg = auditOf('dormant-argfilters-by-blacklist');
  assert.deepEqual(dormantArg.findings.map((f) => f.code), ['SC101']);
  assert.equal(dormantArg.witnesses.length, 1);
  assert.equal(dormantArg.verdict, 'bypassable');
  assert.equal(dormantArg.proof.obligations.find((o) => o.id === 'P-CLONE-NS-BLOCKED').status, 'sound');
  assert.equal(dormantArg.proof.obligations.find((o) => o.id === 'P-PERSONALITY-RESTRICTED').status, 'sound');

  for (const file of ['dormant-arch-by-deny', 'dormant-shadow-by-highrisk-denied']) {
    const result = auditOf(file);
    assert.deepEqual(result.findings, [], file);
    assert.deepEqual(result.witnesses, [], file);
    assert.equal(result.verdict, 'sound', file);
    assert.equal(result.proof.status, 'sound', file);
    assert.equal(exitCodeForVerdict(result.verdict), 0, file);
    assert.equal(result.proof.obligations.length, 10, file);
    assert.equal(result.proof.obligations.every((o) => o.status === 'sound'), true, file);
  }
  const arch = auditOf('dormant-arch-by-deny').proof.obligations;
  assert.equal(arch.find((o) => o.id === 'P-X32-COVERED').detail, '默认动作拒绝：x32 请求回落到拒绝动作，未覆盖不构成放行');
  assert.equal(arch.find((o) => o.id === 'P-X86-COVERED').detail, '默认动作拒绝：x86 请求回落到拒绝动作，未覆盖不构成放行');
  const shadow = auditOf('dormant-shadow-by-highrisk-denied').proof.obligations;
  assert.equal(shadow.find((o) => o.id === 'P-DENY-NOT-SHADOWED').detail, 'highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');
});

test('fixtures：sound 夹具恰为 4 份（minimal / sound-strict / 两份 dormant）', () => {
  const sound = LEGAL.filter((f) => auditOf(f).verdict === 'sound').map((f) => f.replace(/\.json$/, ''));
  assert.deepEqual(sound, ['dormant-arch-by-deny', 'dormant-shadow-by-highrisk-denied', 'minimal', 'sound-strict']);
  const bypassable = LEGAL.filter((f) => auditOf(f).verdict === 'bypassable').map((f) => f.replace(/\.json$/, ''));
  assert.equal(bypassable.length, 17);
  const unproven = LEGAL.filter((f) => auditOf(f).verdict === 'unproven').map((f) => f.replace(/\.json$/, ''));
  assert.deepEqual(unproven, ['sc111-opaque-arch', 'sc111-opaque-multi', 'sc111-opaque-single']);
  assert.equal(sound.length + bypassable.length + unproven.length, 24);
  // sound-strict 的渲染是严格策略：10 条义务 sound、0 发现
  const strict = auditOf('sound-strict');
  assert.deepEqual(strict.opaqueDials, []);
  assert.equal(strict.findings.length, 0);
  assert.equal(strict.proof.obligations.every((o) => o.status === 'sound'), true);
});

test('fixtures：每条 witness=fixture 的规则码都被合法夹具命中，SC112 从不被夹具触发', () => {
  const hit = new Map();
  for (const file of LEGAL) {
    const result = auditOf(file);
    for (const f of result.findings) {
      if (!hit.has(f.code)) hit.set(f.code, []);
      hit.get(f.code).push(file.replace(/\.json$/, ''));
    }
    // 没有 SC112
    assert.equal(result.findings.some((f) => f.code === 'SC112'), false, file);
    // 每条带 witnessKind 的发现都有 witness 且形态正确；元层发现没有 witness 键
    for (const f of result.findings) {
      const rule = RULES_BY_CODE.get(f.code);
      if (rule.witnessKind) {
        assert.equal(f.witness !== undefined, true, `${file} ${f.code}`);
        assert.equal(f.witness.kind, rule.witnessKind, `${file} ${f.code}`);
        assert.equal(f.witness.necessity, 'controlled', `${file} ${f.code}`);
      } else {
        assert.equal('witness' in f, false, `${file} ${f.code}`);
      }
    }
    // witnesses 与带 witness 的发现一一对应（顺序一致）
    const withWitness = result.findings.filter((f) => f.witness !== undefined);
    assert.equal(result.witnesses.length, withWitness.length, file);
    assert.deepEqual(withWitness.map((f) => f.witness), result.witnesses.map((w) => w.witness), file);
  }
  const fixtureRules = RULES.filter((r) => r.witness === 'fixture');
  assert.equal(fixtureRules.length, 11);
  assert.deepEqual(fixtureRules.map((r) => r.code), ['SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106', 'SC107', 'SC108', 'SC109', 'SC110', 'SC111']);
  for (const rule of fixtureRules) {
    assert.equal(hit.has(rule.code), true, `${rule.code} 没有任何合法夹具命中`);
    assert.equal(hit.get(rule.code).length >= 1, true, rule.code);
  }
  assert.equal(hit.has('SC112'), false);
  // 单缺陷夹具映射：每条 breach 规则码都有一份专属夹具（SC108 与 SC102 共用 sc108-deny-shadowed；SC103/104 共用组合夹具）
  assert.deepEqual(hit.get('SC101'), ['dormant-argfilters-by-blacklist', 'multi-bypass-all', 'sc101-default-allow', 'sc101-default-log', 'sc106-x32-uncovered', 'sc107-x86-uncovered', 'unsafe-plus-opaque']);
  assert.deepEqual(hit.get('SC102'), ['multi-bypass-all', 'multi-bypass', 'opaque-deny-with-shadow', 'sc102-high-risk', 'sc108-deny-shadowed']);
  assert.deepEqual(hit.get('SC110'), ['multi-bypass-all', 'multi-bypass', 'sc110-opt-in']);
  assert.deepEqual(hit.get('SC111'), ['opaque-deny-with-shadow', 'sc111-opaque-arch', 'sc111-opaque-multi', 'sc111-opaque-single', 'unsafe-plus-opaque']);
  assert.equal(RULES.filter((r) => r.witness === 'mutation').map((r) => r.code).join(','), 'SC112');
});

test('fixtures：所有合法夹具的发现排序、退出码映射与证明状态一致，无 SC112', () => {
  for (const file of LEGAL) {
    const result = auditOf(file);
    assert.equal(exitCodeForVerdict(result.verdict), { sound: 0, bypassable: 1, unproven: 3 }[result.verdict], file);
    const order = result.findings.map((f) => RULE_ORDER.get(f.code));
    assert.deepEqual(order, [...order].sort((a, b) => a - b), file);
    assert.equal(new Set(result.findings.map((f) => f.code)).size, result.findings.length, file);
    assert.equal(result.proof.status, result.verdict === 'bypassable' ? 'unsound' : result.verdict, file);
    assert.deepEqual(Object.keys(result), ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict'], file);
    // SC111 当且仅当存在 opaque dial
    assert.equal(result.findings.some((f) => f.code === 'SC111'), result.opaqueDials.length > 0, file);
    // bypassable 当且仅当至少有一条 breach 发现（critical / error）
    const breach = result.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
    assert.equal(result.verdict === 'bypassable', breach, file);
    // 每条 unsound 义务都有对应规则码的见证（crossCheck 第一判据的夹具级体现）
    const witnessCodes = new Set(result.witnesses.map((w) => w.code));
    for (const o of result.proof.obligations) {
      if (o.status !== 'unsound') continue;
      const code = o.id === 'P-DEFAULT-DENY' ? 'SC101' : o.id === 'P-HIGH-RISK-DENIED' ? 'SC102'
        : o.id === 'P-CLONE-NS-BLOCKED' ? 'SC103' : o.id === 'P-PERSONALITY-RESTRICTED' ? 'SC104'
          : o.id === 'P-IO-URING-DENIED' ? 'SC105' : o.id === 'P-X32-COVERED' ? 'SC106'
            : o.id === 'P-X86-COVERED' ? 'SC107' : o.id === 'P-DENY-NOT-SHADOWED' ? 'SC108'
              : o.id === 'P-DENY-ACTION-ERRNO' ? 'SC109' : 'SC110';
      assert.equal(witnessCodes.has(code), true, `${file} ${o.id} → ${code}`);
    }
  }
});
