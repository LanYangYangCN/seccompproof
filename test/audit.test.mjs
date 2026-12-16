import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck, auditPolicy } from '../src/audit.mjs';
import { OBLIGATION_SPECS, provePolicy } from '../src/proof.mjs';
import { validatePolicy, opaqueDials } from '../src/policy.mjs';
import { finding, RULES, RULES_BY_CODE, RULE_ORDER } from '../src/rules.mjs';
import { exitCodeForVerdict } from '../src/verdict.mjs';
import { collectWitnesses } from '../src/witness.mjs';

const MIN = { schema: 'seccompproof.policy.v1', name: 'p' };
const load = (file) => validatePolicy(JSON.parse(readFileSync(new URL(`../examples/fixtures/${file}.json`, import.meta.url), 'utf8')));
const codesOf = (result) => result.findings.map((f) => f.code);
const WITNESS_FINDING_KEYS = ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness'];
const META_FINDING_KEYS = ['code', 'layer', 'severity', 'title', 'subject', 'message'];

test('audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 把每条义务映射到唯一规则码', () => {
  assert.deepEqual(Object.keys(OBLIGATION_CODES), OBLIGATION_SPECS.map((s) => s.id));
  for (const spec of OBLIGATION_SPECS) {
    assert.deepEqual(OBLIGATION_CODES[spec.id], [spec.code], spec.id);
  }
  assert.equal(OBLIGATION_CODES['P-CLONE-NS-BLOCKED'][0], 'SC103');
  assert.equal(OBLIGATION_CODES['P-PERSONALITY-RESTRICTED'][0], 'SC104');
  assert.equal(OBLIGATION_CODES['P-X32-COVERED'][0], 'SC106');
  assert.equal(OBLIGATION_CODES['P-X86-COVERED'][0], 'SC107');
  assert.equal(CODE_TO_OBLIGATION.size, 10);
  assert.equal(CODE_TO_OBLIGATION.get('SC101'), 'P-DEFAULT-DENY');
  assert.equal(CODE_TO_OBLIGATION.get('SC102'), 'P-HIGH-RISK-DENIED');
  assert.equal(CODE_TO_OBLIGATION.get('SC103'), 'P-CLONE-NS-BLOCKED');
  assert.equal(CODE_TO_OBLIGATION.get('SC104'), 'P-PERSONALITY-RESTRICTED');
  assert.equal(CODE_TO_OBLIGATION.get('SC105'), 'P-IO-URING-DENIED');
  assert.equal(CODE_TO_OBLIGATION.get('SC106'), 'P-X32-COVERED');
  assert.equal(CODE_TO_OBLIGATION.get('SC107'), 'P-X86-COVERED');
  assert.equal(CODE_TO_OBLIGATION.get('SC108'), 'P-DENY-NOT-SHADOWED');
  assert.equal(CODE_TO_OBLIGATION.get('SC109'), 'P-DENY-ACTION-ERRNO');
  assert.equal(CODE_TO_OBLIGATION.get('SC110'), 'P-PROFILE-ENFORCED');
  // 元层规则码没有对应义务
  assert.equal(CODE_TO_OBLIGATION.get('SC111'), undefined);
  assert.equal(CODE_TO_OBLIGATION.get('SC112'), undefined);
});

test('audit：crossCheck 在两层证据一致时返回 null', () => {
  const strict = validatePolicy(MIN);
  assert.equal(crossCheck(provePolicy(strict), [], []), null);
  for (const file of ['sc103-clone-user-ns', 'sc108-deny-shadowed', 'multi-bypass', 'multi-bypass-all', 'sc110-opt-in']) {
    const policy = load(file);
    const proof = provePolicy(policy);
    const witnesses = collectWitnesses(policy);
    const findings = witnesses.map((w) => finding(w.code, w.witness.rootDial, w.message, w.witness));
    assert.equal(crossCheck(proof, witnesses, findings), null, file);
  }
  // 只有 opaque 发现（元层，无 witnessKind）不构成矛盾
  const opaque = load('sc111-opaque-multi');
  const op = provePolicy(opaque);
  assert.equal(op.status, 'unproven');
  assert.equal(crossCheck(op, [], [finding('SC111', 'policy', '策略声明了模型外行为：defaultAction、scope')]), null);
  // unsound 与 unproven 混合：每个 unsound 义务都有对应见证即可
  const mixed = load('unsafe-plus-opaque');
  const mp = provePolicy(mixed);
  const mw = collectWitnesses(mixed);
  const mf = mw.map((w) => finding(w.code, w.witness.rootDial, w.message, w.witness));
  mf.push(finding('SC111', 'policy', '策略声明了模型外行为：compatArch'));
  assert.equal(crossCheck(mp, mw, mf), null);
});

test('audit：crossCheck 义务 unsound 但没有对应见证时报矛盾', () => {
  const proof = provePolicy(validatePolicy({ ...MIN, allowlist: { highRisk: 'allowed' } }));
  assert.equal(crossCheck(proof, [], []),
    '义务 P-HIGH-RISK-DENIED 判 unsound，但没有构造出任何对应规则码（SC102）的见证');
  // 有别的规则码的见证也不算数
  const other = [{ code: 'SC101', witness: { kind: 'default-allow' } }];
  assert.equal(crossCheck(proof, other, []),
    '义务 P-HIGH-RISK-DENIED 判 unsound，但没有构造出任何对应规则码（SC102）的见证');
  // argFilters=unfiltered 有两条 unsound 义务：只给出 SC103 时仍报 SC104
  const proof2 = provePolicy(validatePolicy({ ...MIN, allowlist: { argFilters: 'unfiltered' } }));
  assert.equal(crossCheck(proof2, [{ code: 'SC103', witness: { kind: 'clone-namespace-open' } }], []),
    '义务 P-PERSONALITY-RESTRICTED 判 unsound，但没有构造出任何对应规则码（SC104）的见证');
  assert.equal(crossCheck(proof2, [
    { code: 'SC103', witness: { kind: 'clone-namespace-open' } },
    { code: 'SC104', witness: { kind: 'personality-open' } },
  ], []), null);
});

test('audit：crossCheck 有见证但结构证明判 sound 时报矛盾', () => {
  const sound = provePolicy(validatePolicy(MIN));
  assert.equal(sound.status, 'sound');
  assert.equal(crossCheck(sound, [{ code: 'SC101', witness: { kind: 'default-allow' } }], []),
    '存在 1 条见证，但结构证明判定 sound');
  assert.equal(crossCheck(sound, [
    { code: 'SC101', witness: { kind: 'default-allow' } },
    { code: 'SC102', witness: { kind: 'high-risk-allowed' } },
  ], []), '存在 2 条见证，但结构证明判定 sound');
  // 证明 unproven 且有见证不触发这条（由第四条判据兜底）
  const unproven = provePolicy(validatePolicy({ ...MIN, binding: { scope: 'opaque' } }));
  assert.equal(unproven.status, 'unproven');
  assert.equal(crossCheck(unproven, [{ code: 'SC111', witness: { kind: 'x' } }], []), null);
});

test('audit：crossCheck 发现缺少见证或见证形态不符时报矛盾', () => {
  const proof = provePolicy(validatePolicy({ ...MIN, allowlist: { highRisk: 'allowed' } }));
  const good = { code: 'SC102', witness: { kind: 'high-risk-allowed' } };
  // 发现没有 witness 字段：同样落入形态不符判据
  assert.equal(crossCheck(proof, [good], [finding('SC102', 'highRisk', 'm')]),
    '发现 SC102 的见证形态不是 high-risk-allowed');
  // 发现 witness.kind 不对
  assert.equal(crossCheck(proof, [good], [finding('SC102', 'highRisk', 'm', { kind: 'default-allow' })]),
    '发现 SC102 的见证形态不是 high-risk-allowed');
  // 见证本身的 kind 不对
  assert.equal(crossCheck(proof, [{ code: 'SC102', witness: { kind: 'wrong' } }],
    [finding('SC102', 'highRisk', 'm', { kind: 'high-risk-allowed' })]),
  '发现 SC102 的见证形态不是 high-risk-allowed');
  // 见证列表里没有该规则码
  assert.equal(crossCheck(proof, [], [finding('SC102', 'highRisk', 'm', { kind: 'high-risk-allowed' })]),
    '义务 P-HIGH-RISK-DENIED 判 unsound，但没有构造出任何对应规则码（SC102）的见证');
  // unsound 义务都有见证，但发现引用的规则码不在见证列表里 → 缺少对应形态的见证
  const scoped = provePolicy(validatePolicy({ ...MIN, binding: { scope: 'opt-in' } }));
  assert.equal(crossCheck(scoped, [{ code: 'SC110', witness: { kind: 'profile-opt-in-unconfined' } }],
    [finding('SC102', 'highRisk', 'm', { kind: 'high-risk-allowed' })]),
  '发现 SC102 缺少对应形态的见证');
  // 元层发现没有 witnessKind，跳过第三判据
  const unproven = provePolicy(validatePolicy({ ...MIN, allowlist: { highRisk: 'opaque' } }));
  assert.equal(crossCheck(unproven, [], [finding('SC111', 'policy', '策略声明了模型外行为：highRisk')]), null);
});

test('audit：crossCheck 见证对应的义务不是 unsound 时报矛盾', () => {
  const policy = validatePolicy({ ...MIN, allowlist: { highRisk: 'allowed' }, binding: { scope: 'opt-in' } });
  const result = auditPolicy(policy);
  assert.deepEqual(codesOf(result), ['SC102', 'SC110']);
  const extraWitness = { code: 'SC101', witness: { kind: 'default-allow' } };
  const extraFinding = finding('SC101', 'defaultAction', 'm', { kind: 'default-allow' });
  assert.equal(crossCheck(result.proof, [...result.witnesses, extraWitness], [...result.findings, extraFinding]),
    '见证复现了 SC101，但对应义务 P-DEFAULT-DENY 的状态是 sound 而不是 unsound');
  // 见证对应义务是 unproven 也报矛盾
  const opaquePolicy = validatePolicy({ ...MIN, allowlist: { argFilters: 'opaque' }, binding: { scope: 'opt-in' } });
  const opaqueResult = auditPolicy(opaquePolicy);
  assert.deepEqual(codesOf(opaqueResult), ['SC110', 'SC111']);
  assert.equal(crossCheck(opaqueResult.proof,
    [...opaqueResult.witnesses, { code: 'SC103', witness: { kind: 'clone-namespace-open' } }],
    opaqueResult.findings),
  '见证复现了 SC103，但对应义务 P-CLONE-NS-BLOCKED 的状态是 unproven 而不是 unsound');
  // 未登记对应义务的规则码（SC111 / SC112）在第四判据里跳过
  assert.equal(crossCheck(opaqueResult.proof,
    [...opaqueResult.witnesses, { code: 'SC111', witness: { kind: 'x' } }],
    opaqueResult.findings), null);
});

test('audit：auditPolicy 输出键序与字段契约（minimal 严格策略）', () => {
  const policy = validatePolicy({ schema: 'seccompproof.policy.v1' });
  const result = auditPolicy(policy);
  assert.deepEqual(Object.keys(result), ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict']);
  assert.equal(result.policy, 'unnamed');
  assert.deepEqual(Object.keys(result.proof), ['status', 'obligations']);
  assert.equal(result.proof.status, 'sound');
  assert.equal(result.proof.obligations.length, 10);
  assert.deepEqual(result.witnesses, []);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.opaqueDials, []);
  assert.equal(result.verdict, 'sound');
  assert.equal(exitCodeForVerdict(result.verdict), 0);
  // 传入的策略对象不被修改
  assert.deepEqual(policy, validatePolicy({ schema: 'seccompproof.policy.v1' }));
});

test('audit：auditPolicy 对单缺陷夹具产出一条发现（subject=根因 dial，witness 透传）', () => {
  const result = auditPolicy(load('sc103-clone-user-ns'));
  assert.equal(result.policy, 'sc103-clone-user-ns');
  assert.equal(result.verdict, 'bypassable');
  assert.equal(result.witnesses.length, 1);
  assert.equal(result.findings.length, 1);
  const f = result.findings[0];
  assert.deepEqual(Object.keys(f), WITNESS_FINDING_KEYS);
  assert.equal(f.code, 'SC103');
  assert.equal(f.layer, 'allowlist');
  assert.equal(f.severity, 'critical');
  assert.equal(f.title, 'clone-namespace-open');
  assert.equal(f.subject, 'argFilters');
  assert.equal(f.message, result.witnesses[0].message);
  assert.equal(f.witness, result.witnesses[0].witness);
  assert.equal(f.witness.rootDial, 'argFilters');
  assert.equal(f.witness.kind, 'clone-namespace-open');
  // 另一份单缺陷夹具：SC109 的 subject 是 explicitDeny
  const deny = auditPolicy(load('sc109-deny-log-only')).findings[0];
  assert.equal(deny.code, 'SC109');
  assert.equal(deny.subject, 'explicitDeny');
  assert.equal(deny.layer, 'ordering');
  assert.equal(deny.severity, 'critical');
  // SC105 是 error 级
  const uring = auditPolicy(load('sc105-io-uring')).findings[0];
  assert.equal(uring.code, 'SC105');
  assert.equal(uring.severity, 'error');
  assert.equal(uring.subject, 'ioUring');
});

test('audit：auditPolicy 的发现按 RULE_ORDER 排序（多发现夹具）', () => {
  const multi = auditPolicy(load('multi-bypass'));
  assert.deepEqual(codesOf(multi), ['SC102', 'SC103', 'SC104', 'SC105', 'SC108', 'SC110']);
  assert.deepEqual(multi.witnesses.map((w) => w.code), codesOf(multi));
  for (const f of multi.findings) {
    assert.equal(f.witness.kind, RULES_BY_CODE.get(f.code).witnessKind, f.code);
    assert.equal(f.subject, f.witness.rootDial, f.code);
  }
  const all = auditPolicy(load('multi-bypass-all'));
  assert.deepEqual(codesOf(all), ['SC101', 'SC102', 'SC105', 'SC106', 'SC107', 'SC109', 'SC110']);
  const sorted = [...all.findings].sort((a, b) => RULE_ORDER.get(a.code) - RULE_ORDER.get(b.code));
  assert.deepEqual(all.findings.map((f) => f.code), sorted.map((f) => f.code));
  const sc107 = auditPolicy(load('sc107-x86-uncovered'));
  assert.deepEqual(codesOf(sc107), ['SC101', 'SC106', 'SC107']);
  // SC106 / SC107 的 subject 都是根因 dial compatArch
  assert.equal(sc107.findings[1].subject, 'compatArch');
  assert.equal(sc107.findings[2].subject, 'compatArch');
});

test('audit：auditPolicy 的 SC111（opaque）—— subject=policy、无 witness 键、opaqueDials 按登记顺序', () => {
  const single = auditPolicy(load('sc111-opaque-single'));
  assert.equal(single.verdict, 'unproven');
  assert.deepEqual(single.opaqueDials, ['argFilters']);
  assert.deepEqual(single.witnesses, []);
  assert.equal(single.findings.length, 1);
  const f = single.findings[0];
  assert.deepEqual(Object.keys(f), META_FINDING_KEYS);
  assert.equal(f.code, 'SC111');
  assert.equal(f.layer, 'meta');
  assert.equal(f.severity, 'unproven');
  assert.equal(f.title, 'opaque-dial');
  assert.equal(f.subject, 'policy');
  assert.equal(f.message, '策略声明了模型外行为：argFilters');
  assert.equal('witness' in f, false);

  const multi = auditPolicy(load('sc111-opaque-multi'));
  assert.equal(multi.verdict, 'unproven');
  assert.deepEqual(multi.opaqueDials, ['defaultAction', 'scope']);
  assert.deepEqual(codesOf(multi), ['SC111']);
  assert.equal(multi.findings[0].message, '策略声明了模型外行为：defaultAction、scope');

  const arch = auditPolicy(load('sc111-opaque-arch'));
  assert.deepEqual(arch.opaqueDials, ['compatArch']);
  assert.equal(arch.proof.status, 'unproven');
  assert.equal(arch.findings[0].message, '策略声明了模型外行为：compatArch');
  assert.deepEqual(opaqueDials(load('sc111-opaque-arch')), ['compatArch']);
});

test('audit：unsafe-plus-opaque 与 opaque-deny-with-shadow 同时给出真发现与 SC111', () => {
  const unsafe = auditPolicy(load('unsafe-plus-opaque'));
  assert.equal(unsafe.verdict, 'bypassable');
  assert.deepEqual(codesOf(unsafe), ['SC101', 'SC111']);
  assert.deepEqual(unsafe.opaqueDials, ['compatArch']);
  assert.equal(unsafe.witnesses.length, 1);
  assert.equal(unsafe.findings[0].subject, 'defaultAction');
  assert.deepEqual(Object.keys(unsafe.findings[0]), WITNESS_FINDING_KEYS);
  assert.deepEqual(Object.keys(unsafe.findings[1]), META_FINDING_KEYS);
  assert.equal(unsafe.findings[1].subject, 'policy');
  assert.equal(unsafe.findings[1].message, '策略声明了模型外行为：compatArch');
  // 证明层：P-DEFAULT-DENY unsound，P-X32/P-X86 unproven，合成 unsound
  assert.equal(unsafe.proof.status, 'unsound');
  assert.equal(unsafe.proof.obligations.find((o) => o.id === 'P-DEFAULT-DENY').status, 'unsound');
  assert.equal(unsafe.proof.obligations.find((o) => o.id === 'P-X32-COVERED').status, 'unproven');

  const shadow = auditPolicy(load('opaque-deny-with-shadow'));
  assert.equal(shadow.verdict, 'bypassable');
  assert.deepEqual(codesOf(shadow), ['SC102', 'SC111']);
  assert.deepEqual(shadow.opaqueDials, ['explicitDeny']);
  assert.equal(shadow.findings[0].subject, 'highRisk');
  assert.equal(shadow.findings[1].message, '策略声明了模型外行为：explicitDeny');
  assert.equal(shadow.proof.obligations.find((o) => o.id === 'OPAQUE-explicitDeny').status, 'unproven');
  assert.equal(shadow.proof.obligations.find((o) => o.id === 'P-DENY-ACTION-ERRNO').status, 'unproven');
  assert.equal(shadow.proof.obligations.find((o) => o.id === 'P-DENY-NOT-SHADOWED').status, 'unproven');
});

test('audit：auditPolicy 三值结论与退出码映射（全部 24 份合法夹具）', () => {
  const expected = {
    'dormant-arch-by-deny': ['sound', 0],
    'dormant-argfilters-by-blacklist': ['bypassable', 1],
    'dormant-shadow-by-highrisk-denied': ['sound', 0],
    minimal: ['sound', 0],
    'multi-bypass-all': ['bypassable', 1],
    'multi-bypass': ['bypassable', 1],
    'opaque-deny-with-shadow': ['bypassable', 1],
    'sc101-default-allow': ['bypassable', 1],
    'sc101-default-log': ['bypassable', 1],
    'sc102-high-risk': ['bypassable', 1],
    'sc103-clone-user-ns': ['bypassable', 1],
    'sc103-sc104-arg-unfiltered': ['bypassable', 1],
    'sc104-personality-open': ['bypassable', 1],
    'sc105-io-uring': ['bypassable', 1],
    'sc106-x32-uncovered': ['bypassable', 1],
    'sc107-x86-uncovered': ['bypassable', 1],
    'sc108-deny-shadowed': ['bypassable', 1],
    'sc109-deny-log-only': ['bypassable', 1],
    'sc110-opt-in': ['bypassable', 1],
    'sc111-opaque-arch': ['unproven', 3],
    'sc111-opaque-multi': ['unproven', 3],
    'sc111-opaque-single': ['unproven', 3],
    'sound-strict': ['sound', 0],
    'unsafe-plus-opaque': ['bypassable', 1],
  };
  assert.equal(Object.keys(expected).length, 24);
  for (const [file, [verdict, exit]] of Object.entries(expected)) {
    const result = auditPolicy(load(file));
    assert.equal(result.verdict, verdict, file);
    assert.equal(exitCodeForVerdict(result.verdict), exit, file);
    // 结构证明与见证层不能自相矛盾：夹具从不触发 SC112
    assert.equal(result.findings.some((f) => f.code === 'SC112'), false, file);
    // 结论与证明状态一致：sound 必有 proof sound；unproven 必有 proof unproven；bypassable 必有 proof unsound
    assert.equal(result.proof.status, verdict === 'bypassable' ? 'unsound' : verdict, file);
    // 发现码严格递增（按 RULE_ORDER）
    const idx = result.findings.map((f) => RULE_ORDER.get(f.code));
    assert.deepEqual(idx, [...idx].sort((a, b) => a - b), file);
  }
});

test('audit：SC112 是元层 unproven 规则（witness=mutation、无 witnessKind、finding 不带 witness）', () => {
  const rule = RULES_BY_CODE.get('SC112');
  assert.equal(rule.layer, 'meta');
  assert.equal(rule.severity, 'unproven');
  assert.equal(rule.breach, false);
  assert.equal(rule.witness, 'mutation');
  assert.equal(rule.witnessKind, null);
  const f = finding('SC112', 'crosscheck', '存在 1 条见证，但结构证明判定 sound');
  assert.deepEqual(Object.keys(f), META_FINDING_KEYS);
  assert.equal(f.code, 'SC112');
  assert.equal(f.subject, 'crosscheck');
  assert.equal('witness' in f, false);
  assert.equal(RULES.filter((r) => r.witness === 'mutation').map((r) => r.code).join(','), 'SC112');
  assert.equal(RULES.filter((r) => r.code === 'SC112').length, 1);
});
