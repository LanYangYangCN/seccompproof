// 审计编排：结构证明 + 见证搜索 + 交叉核对四条判据。
// 发现只来自三处：见证（SC101..SC110，带 witness）、opaque（SC111）、两层证据矛盾（SC112）。
import { OBLIGATION_SPECS, provePolicy } from './proof.mjs';
import { collectWitnesses } from './witness.mjs';
import { finding, RULES_BY_CODE, RULE_ORDER } from './rules.mjs';
import { verdictFromFindings } from './verdict.mjs';
import { opaqueDials } from './policy.mjs';

export const OBLIGATION_CODES = Object.fromEntries(OBLIGATION_SPECS.map((s) => [s.id, [s.code]]));

export const CODE_TO_OBLIGATION = new Map();
for (const spec of OBLIGATION_SPECS) {
  for (const code of OBLIGATION_CODES[spec.id]) CODE_TO_OBLIGATION.set(code, spec.id);
}

export function crossCheck(proof, witnesses, findings = []) {
  const witnessByCode = new Map();
  for (const w of witnesses) witnessByCode.set(w.code, w);

  for (const o of proof.obligations) {
    if (o.status !== 'unsound') continue;
    const codes = OBLIGATION_CODES[o.id] ?? [];
    if (codes.length > 0 && !codes.some((c) => witnessByCode.has(c))) {
      return `义务 ${o.id} 判 unsound，但没有构造出任何对应规则码（${codes.join('、')}）的见证`;
    }
  }
  if (witnesses.length > 0 && proof.status === 'sound') {
    return `存在 ${witnesses.length} 条见证，但结构证明判定 sound`;
  }
  for (const f of findings) {
    const rule = RULES_BY_CODE.get(f.code);
    if (!rule || !rule.witnessKind) continue;
    const w = witnessByCode.get(f.code);
    if (!w) return `发现 ${f.code} 缺少对应形态的见证`;
    if (!f.witness || f.witness.kind !== rule.witnessKind || w.witness.kind !== rule.witnessKind) {
      return `发现 ${f.code} 的见证形态不是 ${rule.witnessKind}`;
    }
  }
  for (const w of witnesses) {
    const obId = CODE_TO_OBLIGATION.get(w.code);
    if (!obId) continue;
    const ob = proof.obligations.find((o) => o.id === obId);
    if (!ob) continue;
    if (ob.status !== 'unsound') {
      return `见证复现了 ${w.code}，但对应义务 ${obId} 的状态是 ${ob.status} 而不是 unsound`;
    }
  }
  return null;
}

export function auditPolicy(policy) {
  const proof = provePolicy(policy);
  const witnesses = collectWitnesses(policy);
  const findings = [];
  for (const w of witnesses) {
    findings.push(finding(w.code, w.witness.rootDial, w.message, w.witness));
  }
  const opaque = opaqueDials(policy);
  if (opaque.length > 0) {
    findings.push(finding('SC111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));
  }
  const contradiction = crossCheck(proof, witnesses, findings);
  if (contradiction) findings.push(finding('SC112', 'crosscheck', contradiction));
  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 0) - (RULE_ORDER.get(b.code) ?? 0));
  const verdict = verdictFromFindings(findings);
  return {
    policy: policy.name,
    proof: { status: proof.status, obligations: proof.obligations },
    witnesses,
    findings,
    opaqueDials: opaque,
    verdict,
  };
}
