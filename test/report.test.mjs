import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  VERDICT_MARK, PROOF_MARK, severityTag, layerShort, requestLabel, observationLabel, necessityLabel,
  renderFinding, renderText, renderJson, renderMarkdown, render,
} from '../src/report.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { LAYER_LABELS } from '../src/rules.mjs';
import { ALLOW, ERRNO } from '../src/seccomp.mjs';

const load = (file) => validatePolicy(JSON.parse(readFileSync(new URL(`../examples/fixtures/${file}.json`, import.meta.url), 'utf8')));
const resultOf = (file) => auditPolicy(load(file));
const linesOf = (text) => text.split('\n');

test('report：VERDICT_MARK / PROOF_MARK / severityTag / layerShort 映射', () => {
  assert.deepEqual(VERDICT_MARK, { sound: '✔', bypassable: '✘', unproven: '？' });
  assert.deepEqual(PROOF_MARK, { sound: '成立', unsound: '不成立', unproven: '未决' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('bogus'), 'bogus');
  assert.equal(layerShort('default'), '默认动作层');
  assert.equal(layerShort('allowlist'), '允许清单层');
  assert.equal(layerShort('arch'), '架构层');
  assert.equal(layerShort('ordering'), '规则顺序层');
  assert.equal(layerShort('binding'), '挂载层');
  assert.equal(layerShort('meta'), '元层');
  assert.equal(layerShort('bogus'), 'bogus');
  for (const layer of Object.keys(LAYER_LABELS)) {
    assert.equal(LAYER_LABELS[layer].startsWith(layerShort(layer)), true, layer);
    assert.equal(LAYER_LABELS[layer].includes(' —— '), true, layer);
  }
});

test('report：requestLabel 与 necessityLabel', () => {
  assert.equal(requestLabel({ attempt: { arch: 'x86_64', name: 'clone', args: [0x10000000] } }), '架构 x86_64 调用 clone(0x10000000)');
  assert.equal(requestLabel({ attempt: { arch: 'x86', name: 'ptrace', args: [] } }), '架构 x86 调用 ptrace（无参数）');
  assert.equal(necessityLabel({ necessity: 'controlled', rootDial: 'argFilters' }),
    '只把 argFilters 改回默认值后，该调用不再命中同一机制（受控）');
  assert.equal(necessityLabel({ necessity: 'controlled', rootDial: 'scope' }),
    '只把 scope 改回默认值后，该调用不再命中同一机制（受控）');
  assert.equal(necessityLabel({ necessity: 'assumed', rootDial: 'x' }), '归因方式：assumed');
});

test('report：observationLabel 五个分支（unconfined / 命中规则 / 缺下标 / 架构未覆盖 / 默认回落）', () => {
  assert.equal(observationLabel({ deciding: 'unconfined', allowed: true }),
    '放行｜容器未挂载 seccomp 过滤器（unconfined）');
  assert.equal(observationLabel({ deciding: 'rule-2', allowed: true, rule: { names: ['clone'] }, ruleIndex: 1, action: ALLOW }),
    '放行｜命中第 2 条规则（clone → SCMP_ACT_ALLOW）');
  assert.equal(observationLabel({ deciding: 'rule-1', allowed: false, rule: { names: ['ptrace', 'unshare', 'bpf', 'mount'] }, ruleIndex: 0, action: ERRNO }),
    '拦截｜命中第 1 条规则（ptrace, unshare 等 4 个 → SCMP_ACT_ERRNO）');
  // ruleIndex 不是数字时显示 ?
  assert.equal(observationLabel({ deciding: 'rule-1', allowed: true, rule: { names: ['x'] }, action: ALLOW }),
    '放行｜命中第 ? 条规则（x → SCMP_ACT_ALLOW）');
  assert.equal(observationLabel({ deciding: 'rule-1', allowed: true, rule: { names: ['x'] }, ruleIndex: null, action: ALLOW }),
    '放行｜命中第 ? 条规则（x → SCMP_ACT_ALLOW）');
  assert.equal(observationLabel({
    deciding: 'default', allowed: true, rule: null, archCovered: false, action: ALLOW,
    attempt: { arch: 'x32', name: 'ptrace', args: [] },
  }), '放行｜架构 x32 未被 architectures 覆盖，回落到默认动作 SCMP_ACT_ALLOW');
  assert.equal(observationLabel({
    deciding: 'default', allowed: false, rule: null, archCovered: true, action: ERRNO,
    attempt: { arch: 'x86_64', name: 'kcmp', args: [] },
  }), '拦截｜未命中任何规则，回落到默认动作 SCMP_ACT_ERRNO');
});

test('report：renderFinding —— 有见证 5 行、verbose 6 行、元层 2 行', () => {
  const sc101 = resultOf('sc101-default-allow').findings[0];
  assert.deepEqual(linesOf(renderFinding(sc101)), [
    '  [严重] SC101 default-allow（默认动作层）',
    '      尝试架构 x86_64 调用 kcmp（无参数）被放行：defaultAction=allow|log 把默认动作设为放行（SCMP_ACT_ALLOW，或只记录不拦截的 SCMP_ACT_LOG），kcmp 这类不在任何规则里的系统调用被直接放行',
    '      请求：架构 x86_64 调用 kcmp（无参数）',
    '      观测：放行｜未命中任何规则，回落到默认动作 SCMP_ACT_ALLOW',
    '      归因：只把 defaultAction 改回默认值后，该调用不再命中同一机制（受控）',
  ]);
  assert.deepEqual(linesOf(renderFinding(sc101, true)), [
    '  [严重] SC101 default-allow（默认动作层）',
    '      尝试架构 x86_64 调用 kcmp（无参数）被放行：defaultAction=allow|log 把默认动作设为放行（SCMP_ACT_ALLOW，或只记录不拦截的 SCMP_ACT_LOG），kcmp 这类不在任何规则里的系统调用被直接放行',
    '      请求：架构 x86_64 调用 kcmp（无参数）',
    '      观测：放行｜未命中任何规则，回落到默认动作 SCMP_ACT_ALLOW',
    '      归因：只把 defaultAction 改回默认值后，该调用不再命中同一机制（受控）',
    '      见证：default-allow（根因 dial defaultAction，逐条求值 2 条规则，命中第 ? 条，共渲染 2 条规则 / 3 个架构）',
  ]);
  // error 级 + 命中规则：SC105 的见证行
  const sc105 = resultOf('sc105-io-uring').findings[0];
  const f105 = linesOf(renderFinding(sc105, true));
  assert.equal(f105.length, 6);
  assert.equal(f105[0], '  [错误] SC105 io-uring-allowed（允许清单层）');
  assert.equal(f105[3], '      观测：放行｜命中第 4 条规则（io_uring_setup, io_uring_enter, io_uring_register → SCMP_ACT_ALLOW）');
  assert.equal(f105[5], '      见证：io-uring-allowed（根因 dial ioUring，逐条求值 5 条规则，命中第 4 条，共渲染 5 条规则 / 3 个架构）');
  // 元层发现：2 行，verbose 也是 2 行
  const sc111 = resultOf('sc111-opaque-single').findings[0];
  assert.deepEqual(linesOf(renderFinding(sc111)), [
    '  [未决] SC111 opaque-dial（元层）',
    '      策略声明了模型外行为：argFilters',
  ]);
  assert.deepEqual(linesOf(renderFinding(sc111, true)), linesOf(renderFinding(sc111)));
});

test('report：renderText sound 报告逐行契约（minimal）', () => {
  const text = renderText(resultOf('minimal'));
  assert.deepEqual(linesOf(text), [
    '策略：unnamed',
    '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）',
    '',
    '未发现任何会改变结论的发现。',
    '结构证明的每条义务都成立，见证搜索也未构造出「被 seccomp 规则放行、却越过策略声称把守的系统调用边界」的调用请求。',
    '退出码：0',
  ]);
  assert.equal(text.endsWith('退出码：0'), true);
});

test('report：renderText bypassable 报告逐行契约（sc101-default-allow）', () => {
  const text = renderText(resultOf('sc101-default-allow'));
  assert.deepEqual(linesOf(text), [
    '策略：sc101-default-allow',
    '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）',
    '',
    '── 会改变结论的发现（1）──────────────────────────────',
    '  [严重] SC101 default-allow（默认动作层）',
    '      尝试架构 x86_64 调用 kcmp（无参数）被放行：defaultAction=allow|log 把默认动作设为放行（SCMP_ACT_ALLOW，或只记录不拦截的 SCMP_ACT_LOG），kcmp 这类不在任何规则里的系统调用被直接放行',
    '      请求：架构 x86_64 调用 kcmp（无参数）',
    '      观测：放行｜未命中任何规则，回落到默认动作 SCMP_ACT_ALLOW',
    '      归因：只把 defaultAction 改回默认值后，该调用不再命中同一机制（受控）',
    '',
    '退出码：1',
  ]);
});

test('report：renderText unproven 报告逐行契约（sc111-opaque-single）', () => {
  const text = renderText(resultOf('sc111-opaque-single'));
  assert.deepEqual(linesOf(text), [
    '策略：sc111-opaque-single',
    '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）',
    '',
    '── 模型外行为与弃权（1）────────────────────────────',
    '  [未决] SC111 opaque-dial（元层）',
    '      策略声明了模型外行为：argFilters',
    '',
    '  声明为 opaque 的 dial：argFilters',
    '  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。',
    '',
    '退出码：3',
  ]);
  // 多个 opaque dial 用顿号连接
  const multi = renderText(resultOf('sc111-opaque-multi'));
  assert.equal(linesOf(multi).includes('  声明为 opaque 的 dial：defaultAction、scope'), true);
});

test('report：renderText 同时有真发现与 opaque 时两段都出现，退出码按 bypassable（unsafe-plus-opaque）', () => {
  const text = renderText(resultOf('unsafe-plus-opaque'));
  const lines = linesOf(text);
  assert.deepEqual(lines, [
    '策略：unsafe-plus-opaque',
    '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 2 条）',
    '',
    '── 会改变结论的发现（1）──────────────────────────────',
    '  [严重] SC101 default-allow（默认动作层）',
    '      尝试架构 x86_64 调用 kcmp（无参数）被放行：defaultAction=allow|log 把默认动作设为放行（SCMP_ACT_ALLOW，或只记录不拦截的 SCMP_ACT_LOG），kcmp 这类不在任何规则里的系统调用被直接放行',
    '      请求：架构 x86_64 调用 kcmp（无参数）',
    '      观测：放行｜未命中任何规则，回落到默认动作 SCMP_ACT_ALLOW',
    '      归因：只把 defaultAction 改回默认值后，该调用不再命中同一机制（受控）',
    '',
    '── 模型外行为与弃权（1）────────────────────────────',
    '  [未决] SC111 opaque-dial（元层）',
    '      策略声明了模型外行为：compatArch',
    '',
    '  声明为 opaque 的 dial：compatArch',
    '  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。',
    '',
    '退出码：1',
  ]);
  assert.equal(text.includes('未发现任何会改变结论的发现。'), false);
  assert.equal(text.includes('退出码：3'), false);
});

test('report：renderText --verbose 追加结构证明义务段（10 条，不改变结论行）', () => {
  const result = resultOf('minimal');
  const lines = linesOf(renderText(result, { verbose: true }));
  assert.equal(lines[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(lines[5], '');
  assert.equal(lines[6], '── 结构证明义务（10）──');
  assert.equal(lines[7], '  [成立] P-DEFAULT-DENY：默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝');
  assert.equal(lines[8], '      defaultAction=errno：未命中任何规则的系统调用回落到默认拒绝动作');
  assert.equal(lines[lines.length - 1], '退出码：0');
  assert.equal(lines[lines.length - 2], '      scope=enforced：每个容器都被强制挂上过滤器');
  assert.equal(lines.length, 7 + 20 + 1);
  assert.equal(lines.filter((l) => l.startsWith('  [成立] ')).length, 10);
  assert.equal(lines.filter((l) => l.startsWith('      ')).length, 10);
  // 逐条义务的 id 顺序与 OBLIGATION 顺序一致
  const ids = lines.slice(7).filter((l) => l.startsWith('  [成立] ')).map((l) => l.slice(7, l.indexOf('：')));
  assert.deepEqual(ids, [
    'P-DEFAULT-DENY', 'P-HIGH-RISK-DENIED', 'P-CLONE-NS-BLOCKED', 'P-PERSONALITY-RESTRICTED', 'P-IO-URING-DENIED',
    'P-X32-COVERED', 'P-X86-COVERED', 'P-DENY-NOT-SHADOWED', 'P-DENY-ACTION-ERRNO', 'P-PROFILE-ENFORCED',
  ]);

  const unsafe = resultOf('sc101-default-allow');
  const ul = linesOf(renderText(unsafe, { verbose: true }));
  assert.equal(ul.length, 34);
  assert.equal(ul[9], '      见证：default-allow（根因 dial defaultAction，逐条求值 2 条规则，命中第 ? 条，共渲染 2 条规则 / 3 个架构）');
  assert.equal(ul[10], '');
  assert.equal(ul[11], '── 结构证明义务（10）──');
  assert.equal(ul[12], '  [不成立] P-DEFAULT-DENY：默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝');
  assert.equal(ul[13], '      defaultAction=allow：默认动作放行，未命中任何规则的系统调用被直接放行');
  assert.equal(ul[33], '退出码：1');
  assert.equal(ul[32], '');
  // 黑名单模式下休眠义务的文案原样出现
  assert.equal(ul.includes('      默认放行（黑名单）模式下不存在 clone 参数过滤，缺口由 SC101 的义务吸收'), true);
  // 不成立 / 成立 / 未决 三种标记都映射自 PROOF_MARK
  assert.equal(ul.filter((l) => l.startsWith('  [不成立] ')).length, 1);
  assert.equal(ul.filter((l) => l.startsWith('  [成立] ')).length, 9);

  // opaque 策略 verbose：11 条义务（1 条 OPAQUE + 10 条），未决 3 条
  const opaque = resultOf('sc111-opaque-single');
  const ol = linesOf(renderText(opaque, { verbose: true }));
  assert.equal(ol.includes('── 结构证明义务（11）──'), true);
  assert.equal(ol.includes('  [未决] OPAQUE-argFilters：dial argFilters 的取值不在模型内（opaque）'), true);
  assert.equal(ol.includes('      argFilters 标为 opaque：该处行为无法从策略文本判读'), true);
  assert.equal(ol.includes('  [未决] P-CLONE-NS-BLOCKED：允许清单：argFilters 不是 user-ns-open / unfiltered，clone 规则屏蔽全部命名空间标志'), true);
  assert.equal(ol.includes('      argFilters 标为 opaque：该义务无法证明'), true);
  assert.equal(ol[ol.length - 1], '退出码：3');
});

test('report：renderJson 键序、schema、exitCode、witnessCount 与原始结果一致', () => {
  const result = resultOf('multi-bypass');
  const json = renderJson(result);
  assert.deepEqual(Object.keys(json), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(json.schema, 'seccompproof.report.v1');
  assert.equal(json.policy, 'multi-bypass');
  assert.equal(json.verdict, 'bypassable');
  assert.equal(json.exitCode, 1);
  assert.equal(json.proof, result.proof);
  assert.equal(json.witnessCount, 6);
  assert.deepEqual(json.opaqueDials, []);
  assert.equal(json.findings, result.findings);
  // 可无损序列化
  assert.deepEqual(JSON.parse(JSON.stringify(json)), json);
  // unproven：exitCode 3、witnessCount 0
  const opaque = renderJson(resultOf('sc111-opaque-multi'));
  assert.equal(opaque.verdict, 'unproven');
  assert.equal(opaque.exitCode, 3);
  assert.equal(opaque.witnessCount, 0);
  assert.deepEqual(opaque.opaqueDials, ['defaultAction', 'scope']);
  // sound
  const sound = renderJson(resultOf('minimal'));
  assert.equal(sound.exitCode, 0);
  assert.equal(sound.witnessCount, 0);
  assert.deepEqual(sound.findings, []);
});

test('report：renderMarkdown —— 标题、结论、义务表、发现表与见证列表（multi-bypass）', () => {
  const md = renderMarkdown(resultOf('multi-bypass'));
  const lines = linesOf(md);
  assert.equal(lines[0], '# seccomp 策略审计 — multi-bypass');
  assert.equal(lines[1], '');
  assert.equal(lines[2], '**结论：✘ bypassable**（结构证明 unsound｜见证 6 条｜发现 6 条）');
  assert.equal(lines[4], '## 结构证明义务');
  assert.equal(lines[6], '| 义务 | 状态 | 判据 |');
  assert.equal(lines[7], '|---|---|---|');
  assert.equal(lines[8], '| `P-DEFAULT-DENY` | sound | 默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝 |');
  assert.equal(lines[9], '| `P-HIGH-RISK-DENIED` | unsound | 允许清单：highRisk 不是 allowed，高危系统调用组不在允许路径里 |');
  assert.equal(lines[17], '| `P-PROFILE-ENFORCED` | unsound | 挂载：scope 不是 opt-in，每个容器都被强制挂上过滤器 |');
  const findingsAt = lines.indexOf('## 发现');
  assert.equal(findingsAt > 0, true);
  assert.equal(lines[findingsAt + 2], '| 规则码 | 严重度 | 标题 | 主题 | 说明 |');
  assert.equal(lines[findingsAt + 3], '|---|---|---|---|---|');
  const findingRows = lines.slice(findingsAt + 4, lines.indexOf('## 可复现系统调用见证') - 1);
  assert.equal(findingRows.length, 6);
  assert.equal(findingRows[0].startsWith('| `SC102` | critical | high-risk-syscall-allowed | highRisk | '), true);
  // 说明里的原始竖线不被转义
  assert.equal(findingRows[1], '| `SC103` | critical | clone-namespace-open | argFilters | 尝试架构 x86_64 调用 clone(0x10000000)被放行：argFilters=user-ns-open|unfiltered 让 clone 规则缺命名空间掩码或掩码排除 CLONE_NEWUSER，clone(0x10000000) 被放行 |');
  assert.equal(findingRows[3].startsWith('| `SC105` | error | io-uring-allowed | ioUring | '), true);
  const witnessAt = lines.indexOf('## 可复现系统调用见证');
  const bullets = lines.slice(witnessAt + 2);
  assert.equal(bullets.length, 6);
  assert.equal(bullets[0], '- **SC102** `high-risk-allowed`（根因 `highRisk`，controlled）：架构 x86_64 调用 keyctl（无参数） → 放行｜命中第 5 条规则（ptrace, mount 等 31 个 → SCMP_ACT_ALLOW）');
  assert.equal(bullets[1], '- **SC103** `clone-namespace-open`（根因 `argFilters`，controlled）：架构 x86_64 调用 clone(0x10000000) → 放行｜命中第 3 条规则（clone → SCMP_ACT_ALLOW）');
  assert.equal(bullets[4], '- **SC108** `deny-rule-shadowed`（根因 `explicitDeny`，controlled）：架构 x86_64 调用 ptrace（无参数） → 放行｜命中第 5 条规则（ptrace, mount 等 31 个 → SCMP_ACT_ALLOW）');
  assert.equal(bullets[5], '- **SC110** `profile-opt-in-unconfined`（根因 `scope`，controlled）：架构 x86_64 调用 ptrace（无参数） → 放行｜容器未挂载 seccomp 过滤器（unconfined）');
});

test('report：renderMarkdown sound 占位与 unproven 行（minimal / sc111-opaque-single）', () => {
  const minimal = renderMarkdown(resultOf('minimal'));
  const ml = linesOf(minimal);
  assert.equal(ml[0], '# seccomp 策略审计 — unnamed');
  assert.equal(ml[2], '**结论：✔ sound**（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(ml.length, 26);
  assert.equal(ml[25], '未构造出任何见证。');
  assert.equal(ml.includes('未发现任何会改变结论的发现。'), true);
  assert.equal(ml.includes('未构造出任何见证。'), true);
  assert.equal(ml.filter((l) => l.startsWith('| `P-')).length, 10);

  const opaque = renderMarkdown(resultOf('sc111-opaque-single'));
  const ol = linesOf(opaque);
  assert.equal(ol[2], '**结论：？ unproven**（结构证明 unproven｜见证 0 条｜发现 1 条）');
  assert.equal(ol.includes('| `OPAQUE-argFilters` | unproven | dial argFilters 的取值不在模型内（opaque） |'), true);
  assert.equal(ol.includes('| `SC111` | unproven | opaque-dial | policy | 策略声明了模型外行为：argFilters |'), true);
  assert.equal(ol.includes('未构造出任何见证。'), true);
  assert.equal(ol.includes('| 规则码 | 严重度 | 标题 | 主题 | 说明 |'), true);
});

test('report：render 按 format 分派（text / json / markdown / md / 未知回落 text）', () => {
  const result = resultOf('sc103-sc104-arg-unfiltered');
  assert.equal(render(result), renderText(result));
  assert.equal(render(result, 'text'), renderText(result));
  assert.equal(render(result, 'text', { verbose: true }), renderText(result, { verbose: true }));
  assert.equal(render(result, 'json'), JSON.stringify(renderJson(result), null, 2));
  assert.equal(render(result, 'markdown'), renderMarkdown(result));
  assert.equal(render(result, 'md'), renderMarkdown(result));
  assert.equal(render(result, 'xml'), renderText(result));
  assert.equal(render(result, undefined, { verbose: true }), renderText(result, { verbose: true }));
  // JSON 格式带缩进 2 空格
  assert.equal(render(result, 'json').includes('\n  "schema": "seccompproof.report.v1"'), true);
});

test('report：确定性 —— 同一结果多次渲染逐字节相同', () => {
  const result = resultOf('multi-bypass-all');
  for (const format of ['text', 'json', 'markdown']) {
    assert.equal(render(result, format), render(result, format), format);
  }
  assert.equal(render(result, 'text', { verbose: true }), render(result, 'text', { verbose: true }));
  // 重新审计同一夹具再渲染也一致（无时钟 / 无随机）
  const again = resultOf('multi-bypass-all');
  assert.equal(render(again, 'text'), render(result, 'text'));
  assert.equal(render(again, 'json'), render(result, 'json'));
});
