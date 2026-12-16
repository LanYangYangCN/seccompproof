import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES,
  WITNESS_KINDS, finding,
} from '../src/rules.mjs';

test('rules：finding 构造 —— 键序固定、witness 条件展开、未知规则码抛错', () => {
  const f = finding('SC101', 'defaultAction', '说明文字');
  assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.deepEqual(f, {
    code: 'SC101', layer: 'default', severity: 'critical', title: 'default-allow',
    subject: 'defaultAction', message: '说明文字',
  });
  assert.equal('witness' in f, false);
  const w = finding('SC101', 'defaultAction', '说明文字', { kind: 'default-allow' });
  assert.deepEqual(Object.keys(w), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.deepEqual(w.witness, { kind: 'default-allow' });
  // witness 传 null 时同样不展开
  assert.equal('witness' in finding('SC101', 's', 'm', null), false);
  assert.throws(() => finding('SC999', 's', 'm'), /未登记的规则码：SC999/);
  assert.throws(() => finding('SC999', 's', 'm'), Error);
});

test('finding：带 witness 才出现 witness 键，字段与规则表一致', () => {
  for (const r of RULES) {
    const f = finding(r.code, 'subject', 'message');
    assert.equal(f.code, r.code);
    assert.equal(f.layer, r.layer);
    assert.equal(f.severity, r.severity);
    assert.equal(f.title, r.title);
    assert.equal(f.subject, 'subject');
    assert.equal(f.message, 'message');
    assert.equal('witness' in f, false, r.code);
    const fw = finding(r.code, 'subject', 'message', { kind: r.witnessKind });
    assert.deepEqual(fw.witness, { kind: r.witnessKind });
    assert.equal(Object.keys(fw).at(-1), 'witness');
  }
});

test('rules：层级 / 严重度分布固定', () => {
  assert.deepEqual(LAYERS, ['default', 'allowlist', 'arch', 'ordering', 'binding', 'meta']);
  assert.deepEqual(SEVERITIES, ['critical', 'error', 'warning', 'unproven']);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error']);
  const byLayer = {};
  const bySeverity = {};
  for (const r of RULES) {
    byLayer[r.layer] = (byLayer[r.layer] ?? 0) + 1;
    bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
  }
  assert.deepEqual(byLayer, { default: 1, allowlist: 4, arch: 2, ordering: 2, binding: 1, meta: 2 });
  assert.deepEqual(bySeverity, { critical: 7, error: 3, unproven: 2 });
  assert.equal(RULES.length, 12);
});

test('规则表：层级分布（default/allowlist/arch/ordering/binding/meta）与 meta 只放弃权', () => {
  const meta = RULES.filter((r) => r.layer === 'meta');
  assert.deepEqual(meta.map((r) => r.code), ['SC111', 'SC112']);
  for (const r of meta) {
    assert.equal(r.severity, 'unproven');
    assert.equal(r.breach, false);
    assert.equal(r.witnessKind, null);
  }
  assert.deepEqual(RULES.filter((r) => r.layer === 'default').map((r) => r.code), ['SC101']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'allowlist').map((r) => r.code), ['SC102', 'SC103', 'SC104', 'SC105']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'arch').map((r) => r.code), ['SC106', 'SC107']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'ordering').map((r) => r.code), ['SC108', 'SC109']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'binding').map((r) => r.code), ['SC110']);
  // 非 meta 的 10 条规则全部 breach 且带形态
  for (const r of RULES.filter((x) => x.layer !== 'meta')) {
    assert.equal(r.breach, true, r.code);
    assert.equal(typeof r.witnessKind, 'string', r.code);
  }
});

test('规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复', () => {
  assert.equal(WITNESS_KINDS.length, 10);
  assert.equal(new Set(WITNESS_KINDS).size, 10);
  const kinds = RULES.filter((r) => r.witnessKind !== null).map((r) => r.witnessKind);
  assert.deepEqual(kinds, WITNESS_KINDS);
  assert.deepEqual(RULES.filter((r) => r.witnessKind === null).map((r) => r.code), ['SC111', 'SC112']);
  // 形态名与标题一一对应（title 是形态名加 -syscall-allowed 之类后缀的扩展，形态名必须能从 title 或固定表找到）
  assert.equal(RULES_BY_CODE.get('SC101').witnessKind, 'default-allow');
  assert.equal(RULES_BY_CODE.get('SC102').witnessKind, 'high-risk-allowed');
  assert.equal(RULES_BY_CODE.get('SC110').witnessKind, 'profile-opt-in-unconfined');
});

test('规则表：LAYER_LABELS 覆盖每个层级且含中文说明', () => {
  assert.deepEqual(Object.keys(LAYER_LABELS), LAYERS);
  for (const layer of LAYERS) {
    assert.equal(typeof LAYER_LABELS[layer], 'string', layer);
    assert.equal(LAYER_LABELS[layer].includes(' —— '), true, layer);
    assert.equal(/[\u4e00-\u9fff]/.test(LAYER_LABELS[layer]), true, layer);
  }
  assert.equal(LAYER_LABELS.default.startsWith('默认动作层 —— '), true);
  assert.equal(LAYER_LABELS.meta, '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权');
});

test('规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码', () => {
  assert.deepEqual(BREACH_CODES, ['SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106', 'SC107', 'SC108', 'SC109', 'SC110']);
  const expected = RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code);
  assert.deepEqual(BREACH_CODES, expected);
  assert.equal(BREACH_CODES.includes('SC111'), false);
  assert.equal(BREACH_CODES.includes('SC112'), false);
});

test('rules：12 条规则码 SC101..SC112 按登记顺序排列', () => {
  assert.deepEqual(RULES.map((r) => r.code), [
    'SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106',
    'SC107', 'SC108', 'SC109', 'SC110', 'SC111', 'SC112',
  ]);
  RULES.forEach((r, i) => {
    assert.equal(RULE_ORDER.get(r.code), i);
    assert.equal(RULES_BY_CODE.get(r.code), r);
    assert.equal(typeof r.summary, 'string');
    assert.equal(r.summary.length > 10, true, r.code);
  });
  assert.equal(RULE_ORDER.size, 12);
  assert.equal(RULES_BY_CODE.size, 12);
  assert.equal(RULES[10].witness, 'fixture');
  assert.equal(RULES[11].witness, 'mutation');
  assert.equal(RULES[11].title, 'proof-witness-contradiction');
});
