// 报告渲染：text / json / markdown 三种格式，全部确定性（无时钟、无路径、无随机）。
// 屏幕渲染也是输出契约：首行策略名、次行结论、分组发现、末行退出码行。
import { LAYER_LABELS } from './rules.mjs';
import { exitCodeForVerdict } from './verdict.mjs';
import { describeSyscall, ruleLabel } from './seccomp.mjs';

export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };
export const PROOF_MARK = { sound: '成立', unsound: '不成立', unproven: '未决' };

const SEVERITY_TAGS = { critical: '严重', error: '错误', warning: '提示', unproven: '未决' };

export function severityTag(severity) {
  return SEVERITY_TAGS[severity] ?? severity;
}

export function layerShort(layer) {
  const label = LAYER_LABELS[layer];
  return label ? label.split(' —— ')[0] : layer;
}

export function requestLabel(w) {
  return describeSyscall(w.attempt);
}

export function observationLabel(w) {
  if (w.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined）';
  const verb = w.allowed ? '放行' : '拦截';
  if (w.rule) {
    const idx = typeof w.ruleIndex === 'number' ? w.ruleIndex + 1 : '?';
    return `${verb}｜命中第 ${idx} 条规则（${ruleLabel(w.rule)} → ${w.action}）`;
  }
  if (w.archCovered === false) {
    return `${verb}｜架构 ${w.attempt.arch} 未被 architectures 覆盖，回落到默认动作 ${w.action}`;
  }
  return `${verb}｜未命中任何规则，回落到默认动作 ${w.action}`;
}

export function necessityLabel(w) {
  if (w.necessity === 'controlled') return `只把 ${w.rootDial} 改回默认值后，该调用不再命中同一机制（受控）`;
  return `归因方式：${w.necessity}`;
}

export function renderFinding(f, verbose = false) {
  const L = [];
  L.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);
  L.push(`      ${f.message}`);
  if (f.witness) {
    L.push(`      请求：${requestLabel(f.witness)}`);
    L.push(`      观测：${observationLabel(f.witness)}`);
    L.push(`      归因：${necessityLabel(f.witness)}`);
    if (verbose) {
      const idx = typeof f.witness.ruleIndex === 'number' ? f.witness.ruleIndex + 1 : '?';
      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，逐条求值 ${f.witness.rulesEvaluated} 条规则，命中第 ${idx} 条，共渲染 ${f.witness.renderedRules} 条规则 / ${f.witness.renderedArches} 个架构）`);
    }
  }
  return L.join('\n');
}

export function renderText(result, { verbose = false } = {}) {
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const findings = result.findings;
  const deciding = findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
  const advisory = findings.filter((f) => f.severity === 'warning');
  const unproven = findings.filter((f) => f.severity === 'unproven');
  const L = [];
  L.push(`策略：${result.policy}`);
  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${findings.length} 条）`);
  if (deciding.length > 0) {
    L.push('');
    L.push(`── 会改变结论的发现（${deciding.length}）──────────────────────────────`);
    for (const f of deciding) L.push(renderFinding(f, verbose));
  }
  if (advisory.length > 0) {
    L.push('');
    L.push(`── 提示（${advisory.length}）· 不改变结论，仅供排查 ──`);
    for (const f of advisory) L.push(renderFinding(f, verbose));
  }
  if (unproven.length > 0) {
    L.push('');
    L.push(`── 模型外行为与弃权（${unproven.length}）────────────────────────────`);
    for (const f of unproven) L.push(renderFinding(f, verbose));
  }
  if (findings.length === 0) {
    L.push('');
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被 seccomp 规则放行、却越过策略声称把守的系统调用边界」的调用请求。');
  }
  if (result.opaqueDials.length > 0) {
    L.push('');
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
  }
  if (verbose) {
    L.push('');
    L.push(`── 结构证明义务（${result.proof.obligations.length}）──`);
    for (const o of result.proof.obligations) {
      L.push(`  [${PROOF_MARK[o.status] ?? o.status}] ${o.id}：${o.claim}`);
      L.push(`      ${o.detail}`);
    }
  }
  if (findings.length > 0) L.push('');
  L.push(`退出码：${exitCodeForVerdict(result.verdict)}`);
  return L.join('\n');
}

export function renderJson(result) {
  return {
    schema: 'seccompproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings,
  };
}

export function renderMarkdown(result) {
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const L = [];
  L.push(`# seccomp 策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${mark} ${result.verdict}**（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 状态 | 判据 |');
  L.push('|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.status} | ${o.claim} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
  } else {
    L.push('| 规则码 | 严重度 | 标题 | 主题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.title} | ${f.subject} | ${f.message} |`);
    }
  }
  L.push('');
  L.push('## 可复现系统调用见证');
  L.push('');
  if (result.witnesses.length === 0) {
    L.push('未构造出任何见证。');
  } else {
    for (const w of result.witnesses) {
      L.push(`- **${w.code}** \`${w.witness.kind}\`（根因 \`${w.witness.rootDial}\`，${w.witness.necessity}）：${requestLabel(w.witness)} → ${observationLabel(w.witness)}`);
    }
  }
  return L.join('\n');
}

export function render(result, format = 'text', options = {}) {
  if (format === 'json') return JSON.stringify(renderJson(result), null, 2);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}
