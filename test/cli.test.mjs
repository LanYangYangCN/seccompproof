import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain,
} from '../src/cli.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import { RULES, RULES_BY_CODE, LAYER_LABELS } from '../src/rules.mjs';
import { VERSION } from '../src/version.mjs';
import * as api from '../src/index.mjs';

const FIX = (name) => fileURLToPath(new URL(`../examples/fixtures/${name}`, import.meta.url));
const BIN = fileURLToPath(new URL('../bin/seccompproof.mjs', import.meta.url));
const linesOf = (text) => text.split('\n');
const isUsage = (msg) => (e) => e instanceof UsageError && e.message === msg;

test('cli：parseArgs 默认值与选项解析', () => {
  assert.deepEqual(parseArgs([]), {
    command: null, target: null, format: 'text', verbose: false, quiet: false, help: false, version: false,
  });
  assert.deepEqual(parseArgs(['audit', 'p.json', '--format', 'json', '--verbose', '--quiet']), {
    command: 'audit', target: 'p.json', format: 'json', verbose: true, quiet: true, help: false, version: false,
  });
  assert.deepEqual(parseArgs(['audit', 'p.json', '--format=md', '-q']), {
    command: 'audit', target: 'p.json', format: 'md', verbose: false, quiet: true, help: false, version: false,
  });
  assert.deepEqual(parseArgs(['rules']), {
    command: 'rules', target: null, format: 'text', verbose: false, quiet: false, help: false, version: false,
  });
  assert.deepEqual(parseArgs(['-h']), {
    command: null, target: null, format: 'text', verbose: false, quiet: false, help: true, version: false,
  });
  assert.deepEqual(parseArgs(['--help', '--version']), {
    command: null, target: null, format: 'text', verbose: false, quiet: false, help: true, version: true,
  });
  // 单独的 - 视为位置参数（策略文件路径），不是选项
  assert.equal(parseArgs(['audit', '-']).target, '-');
  assert.equal(parseArgs(['explain', 'SC101', '--format', 'markdown']).format, 'markdown');
  assert.equal(parseArgs(['audit', '--verbose', 'p.json']).target, 'p.json');
  assert.equal(parseArgs(['audit', '--format', 'text', 'p.json', '--format=json']).format, 'json');
});

test('cli：parseArgs 非法参数文案', () => {
  const cases = [
    [['rules', '--format'], '--format 需要一个值（text / json / markdown）'],
    [['rules', '--format', '--verbose'], '--format 需要一个值（text / json / markdown）'],
    [['rules', '--format', 'xml'], '--format 不支持 "xml"'],
    [['rules', '--format=xml'], '--format 不支持 "xml"'],
    [['rules', '--format='], '--format 不支持 ""'],
    [['rules', '--bogus'], '不认识的选项：--bogus'],
    [['-x'], '不认识的选项：-x'],
    [['audit', 'a.json', 'b'], '多余的参数：b'],
    [['audit', 'a.json', 'b', 'c'], '多余的参数：b c'],
  ];
  for (const [argv, msg] of cases) {
    assert.throws(() => parseArgs(argv), isUsage(msg), JSON.stringify(argv));
  }
});

test('cli：loadPolicy 读取并校验策略文件（补默认值、name 缺省 unnamed）', () => {
  const minimal = loadPolicy(FIX('minimal.json'));
  assert.equal(minimal.schema, 'seccompproof.policy.v1');
  assert.equal(minimal.name, 'unnamed');
  assert.deepEqual(minimal.default, { defaultAction: 'errno' });
  assert.deepEqual(minimal.allowlist, { highRisk: 'denied', argFilters: 'masked', ioUring: 'denied' });
  assert.deepEqual(minimal.arch, { compatArch: 'complete' });
  assert.deepEqual(minimal.ordering, { explicitDeny: 'after-allow' });
  assert.deepEqual(minimal.binding, { scope: 'enforced' });
  const sc103 = loadPolicy(FIX('sc103-clone-user-ns.json'));
  assert.equal(sc103.name, 'sc103-clone-user-ns');
  assert.equal(sc103.allowlist.argFilters, 'user-ns-open');
  const opaque = loadPolicy(FIX('sc111-opaque-multi.json'));
  assert.equal(opaque.default.defaultAction, 'opaque');
  assert.equal(opaque.binding.scope, 'opaque');
});

test('cli：loadPolicy 错误文案（缺路径 / 读不到 / 非法 JSON / 策略不合法）', () => {
  assert.throws(() => loadPolicy(), isUsage('缺少策略文件路径：seccompproof audit <policy.json>'));
  assert.throws(() => loadPolicy(''), isUsage('缺少策略文件路径：seccompproof audit <policy.json>'));
  assert.throws(() => loadPolicy('/nonexistent/seccompproof-nope.json'), (e) => {
    return e instanceof UsageError && e.message.startsWith('读不到策略文件 /nonexistent/seccompproof-nope.json：');
  });
  assert.throws(() => loadPolicy(FIX('invalid-bad-json.json')), (e) => {
    return e instanceof PolicyError && e.message.startsWith('策略文件不是合法 JSON：');
  });
  assert.throws(() => loadPolicy(FIX('invalid-schema-version.json')), (e) => {
    return e instanceof PolicyError && e.message === 'schema 必须是 "seccompproof.policy.v1"（收到 "seccompproof.policy.v2"）';
  });
  assert.throws(() => loadPolicy(FIX('invalid-unknown-section.json')), (e) => {
    return e instanceof PolicyError && e.message === '策略里不认识的字段：filesystem';
  });
  assert.throws(() => loadPolicy(FIX('invalid-opaque-typo.json')), (e) => {
    return e instanceof PolicyError && e.message === 'highRisk 必须是 denied / allowed 或 "opaque"（收到 "opaqe"）';
  });
});

test('cli：run --version / --help / -h / 空命令', () => {
  assert.deepEqual(run(['--version']), { stdout: `seccompproof ${VERSION}`, exitCode: 0 });
  assert.equal(run(['--version']).stdout, 'seccompproof 0.1.0');
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  // version / help 优先于子命令分派
  assert.equal(run(['frobnicate', '--version']).stdout, 'seccompproof 0.1.0');
  assert.equal(run(['frobnicate', '--help']).exitCode, 0);
  // 用法文本覆盖三个子命令与四个退出码
  for (const frag of ['audit <policy.json>', 'rules [--format text|json|markdown]', 'explain <规则码>', '退出码：0 sound · 1 bypassable · 2 用法 / 策略不合法 · 3 unproven']) {
    assert.equal(USAGE.includes(frag), true, frag);
  }
  assert.equal(USAGE.split('\n').length, 14);
});

test('cli：run audit 三值结论的退出码与首末行', () => {
  const sound = run(['audit', FIX('minimal.json')]);
  assert.equal(sound.exitCode, 0);
  const sl = linesOf(sound.stdout);
  assert.equal(sl[0], '策略：unnamed');
  assert.equal(sl[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(sl[sl.length - 1], '退出码：0');

  const bypass = run(['audit', FIX('sc103-clone-user-ns.json')]);
  assert.equal(bypass.exitCode, 1);
  const bl = linesOf(bypass.stdout);
  assert.equal(bl[0], '策略：sc103-clone-user-ns');
  assert.equal(bl[1], '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）');
  assert.equal(bl[bl.length - 1], '退出码：1');

  const unproven = run(['audit', FIX('sc111-opaque-single.json')]);
  assert.equal(unproven.exitCode, 3);
  const ul = linesOf(unproven.stdout);
  assert.equal(ul[0], '策略：sc111-opaque-single');
  assert.equal(ul[1], '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）');
  assert.equal(ul[ul.length - 1], '退出码：3');

  // 描述型子命令不继承推断型退出码
  assert.equal(run(['rules']).exitCode, 0);
  assert.equal(run(['explain', 'SC111']).exitCode, 0);
});

test('cli：run audit --quiet / -q 只留结论与退出码两行', () => {
  assert.deepEqual(run(['audit', FIX('sc101-default-allow.json'), '--quiet']),
    { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
  assert.deepEqual(run(['audit', FIX('sc111-opaque-single.json'), '-q']),
    { stdout: '结论：unproven\n退出码：3', exitCode: 3 });
  assert.deepEqual(run(['audit', FIX('minimal.json'), '-q']),
    { stdout: '结论：sound\n退出码：0', exitCode: 0 });
  // --quiet 与 --format json / --verbose 同时给出时仍只输出两行
  assert.deepEqual(run(['audit', FIX('multi-bypass.json'), '--quiet', '--format', 'json', '--verbose']),
    { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
});

test('cli：run audit --format json 输出可解析 JSON 且与 renderJson 一致', () => {
  const r = run(['audit', FIX('multi-bypass.json'), '--format', 'json']);
  assert.equal(r.exitCode, 1);
  const parsed = JSON.parse(r.stdout);
  assert.equal(parsed.schema, 'seccompproof.report.v1');
  assert.equal(parsed.policy, 'multi-bypass');
  assert.equal(parsed.verdict, 'bypassable');
  assert.equal(parsed.exitCode, 1);
  assert.equal(parsed.witnessCount, 6);
  assert.equal(parsed.findings.length, 6);
  assert.equal(parsed.findings[0].code, 'SC102');
  assert.deepEqual(parsed.opaqueDials, []);
  // 与 --format=json 写法逐字节相同
  assert.equal(run(['audit', FIX('multi-bypass.json'), '--format=json']).stdout, r.stdout);
  // unproven JSON
  const u = run(['audit', FIX('sc111-opaque-multi.json'), '--format', 'json']);
  assert.equal(u.exitCode, 3);
  const up = JSON.parse(u.stdout);
  assert.equal(up.verdict, 'unproven');
  assert.equal(up.exitCode, 3);
  assert.deepEqual(up.opaqueDials, ['defaultAction', 'scope']);
  assert.equal(up.findings[0].code, 'SC111');
});

test('cli：run audit --format markdown / md 输出 Markdown 报告', () => {
  const md = run(['audit', FIX('multi-bypass.json'), '--format', 'markdown']);
  assert.equal(md.exitCode, 1);
  const lines = linesOf(md.stdout);
  assert.equal(lines[0], '# seccomp 策略审计 — multi-bypass');
  assert.equal(lines[2], '**结论：✘ bypassable**（结构证明 unsound｜见证 6 条｜发现 6 条）');
  assert.equal(lines.includes('## 可复现系统调用见证'), true);
  assert.equal(lines.filter((l) => l.startsWith('- **SC')).length, 6);
  assert.equal(run(['audit', FIX('multi-bypass.json'), '--format', 'md']).stdout, md.stdout);
  assert.equal(run(['audit', FIX('multi-bypass.json'), '--format=markdown']).stdout, md.stdout);
  const sound = run(['audit', FIX('minimal.json'), '--format', 'markdown']);
  assert.equal(sound.exitCode, 0);
  assert.equal(linesOf(sound.stdout).includes('未构造出任何见证。'), true);
});

test('cli：run audit --verbose 追加结构证明义务段与见证行', () => {
  const minimal = run(['audit', FIX('minimal.json'), '--verbose']);
  assert.equal(minimal.exitCode, 0);
  const ml = linesOf(minimal.stdout);
  assert.equal(ml.includes('── 结构证明义务（10）──'), true);
  assert.equal(ml.includes('  [成立] P-DEFAULT-DENY：默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝'), true);
  assert.equal(ml[ml.length - 1], '退出码：0');
  const sc101 = run(['audit', FIX('sc101-default-allow.json'), '--verbose']);
  assert.equal(sc101.exitCode, 1);
  const sl = linesOf(sc101.stdout);
  assert.equal(sl.includes('      见证：default-allow（根因 dial defaultAction，逐条求值 2 条规则，命中第 ? 条，共渲染 2 条规则 / 3 个架构）'), true);
  assert.equal(sl.includes('  [不成立] P-DEFAULT-DENY：默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝'), true);
  assert.equal(sl.includes('      defaultAction=allow：默认动作放行，未命中任何规则的系统调用被直接放行'), true);
  assert.equal(sl[sl.length - 1], '退出码：1');
  // 不加 --verbose 时没有结构证明义务段
  assert.equal(run(['audit', FIX('minimal.json')]).stdout.includes('── 结构证明义务'), false);
});

test('cli：run rules 三种格式（text 分层分组 / json 12 项键序 / markdown 14 行表）', () => {
  const text = run(['rules']);
  assert.equal(text.exitCode, 0);
  const tl = linesOf(text.stdout);
  assert.equal(tl[0], '规则码总表（按层级）');
  assert.equal(tl[tl.length - 1], '共 12 条规则码。');
  const layerHeaders = tl.filter((l) => l.startsWith('── ') && l.endsWith(' ──'));
  assert.deepEqual(layerHeaders, ['── default ──', '── allowlist ──', '── arch ──', '── ordering ──', '── binding ──', '── meta ──']);
  assert.equal(tl.filter((l) => /^  SC\d{3} \[/.test(l)).length, 12);
  assert.equal(tl.includes('  SC101 [critical] default-allow'), true);
  assert.equal(tl.includes('  SC105 [error] io-uring-allowed'), true);
  assert.equal(tl.includes('  SC112 [unproven] proof-witness-contradiction'), true);
  assert.equal(tl.includes(`      ${RULES_BY_CODE.get('SC104').summary}`), true);

  const json = run(['rules', '--format', 'json']);
  assert.equal(json.exitCode, 0);
  const arr = JSON.parse(json.stdout);
  assert.equal(arr.length, 12);
  assert.deepEqual(arr.map((r) => r.code), RULES.map((r) => r.code));
  for (const item of arr) {
    assert.deepEqual(Object.keys(item), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind']);
  }
  assert.deepEqual(arr[11], {
    code: 'SC112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',
    summary: RULES_BY_CODE.get('SC112').summary, breach: false, witnessKind: null,
  });
  assert.equal(arr[10].witnessKind, null);
  assert.equal(arr[10].breach, false);
  assert.equal(arr[0].breach, true);
  assert.equal(arr[0].witnessKind, 'default-allow');

  const md = run(['rules', '--format', 'markdown']);
  assert.equal(md.exitCode, 0);
  const ml = linesOf(md.stdout);
  assert.equal(ml.length, 14);
  assert.equal(ml[0], '| 规则码 | 层级 | 严重度 | 标题 | 摘要 |');
  assert.equal(ml[1], '|---|---|---|---|---|');
  assert.equal(ml[2].startsWith('| `SC101` | default | critical | default-allow | '), true);
  assert.equal(ml[13].startsWith('| `SC112` | meta | unproven | proof-witness-contradiction | '), true);
  assert.equal(run(['rules', '--format=md']).stdout, md.stdout);
  assert.equal(run(['rules', '--format=markdown']).stdout, md.stdout);
});

test('cli：run explain 输出判据（breach 规则与元层规则），规则码大小写不敏感', () => {
  const r = run(['explain', 'SC101']);
  assert.equal(r.exitCode, 0);
  assert.deepEqual(linesOf(r.stdout), [
    '规则码：SC101',
    '标题：default-allow',
    `层级：default（${LAYER_LABELS.default}）`,
    '严重度：critical',
    '摘要：default.defaultAction=allow|log：默认动作放行（SCMP_ACT_LOG 只记录不拦截），未命中任何规则的系统调用 kcmp 被直接放行',
    '会改变结论：是',
    '见证形态：default-allow',
    '判据：必须构造出 default-allow 形态的见证（一次具体系统调用请求真跑参考渲染器 + 确定性求值器，观测到「调用被放行且命中该规则码声称的系统调用边界缺口」），且「只把根因 dial 改回默认值」后该调用不再命中同一机制（受控归因）。',
  ]);
  assert.equal(run(['explain', 'sc101']).stdout, r.stdout);
  assert.equal(run(['explain', 'Sc106']).stdout.split('\n')[1], '标题：x32-abi-uncovered');
  assert.equal(run(['explain', 'sc106']).stdout.split('\n')[6], '见证形态：x32-abi-uncovered');

  for (const code of ['SC111', 'SC112']) {
    const meta = linesOf(run(['explain', code]).stdout);
    assert.equal(meta.length, 8, code);
    assert.equal(meta[0], `规则码：${code}`);
    assert.equal(meta[2], `层级：meta（${LAYER_LABELS.meta}）`);
    assert.equal(meta[3], '严重度：unproven');
    assert.equal(meta[5], '会改变结论：否');
    assert.equal(meta[6], '见证形态：无（元层规则）');
    assert.equal(meta[7], '判据：由策略的 opaque 声明（SC111）或结构证明与见证搜索的矛盾（SC112）触发，结论为 unproven，不改变为 bypassable。');
  }
  assert.equal(linesOf(run(['explain', 'SC112']).stdout)[1], '标题：proof-witness-contradiction');
  assert.equal(linesOf(run(['explain', 'SC105']).stdout)[3], '严重度：error');
});

test('cli：run explain / audit 的错误路径（缺参、未登记规则码、未知子命令）', () => {
  assert.throws(() => run(['explain']), isUsage('缺少规则码：seccompproof explain SC101'));
  assert.throws(() => run(['explain', 'SC999']), isUsage('未登记的规则码：SC999（可用 seccompproof rules 查看全部）'));
  assert.throws(() => run(['explain', 'SC10']), isUsage('未登记的规则码：SC10（可用 seccompproof rules 查看全部）'));
  assert.throws(() => run(['frobnicate']), isUsage('不认识的子命令：frobnicate'));
  assert.throws(() => run(['audit']), isUsage('缺少策略文件路径：seccompproof audit <policy.json>'));
  assert.throws(() => run(['audit', FIX('minimal.json'), '--format', 'xml']), isUsage('--format 不支持 "xml"'));
  assert.throws(() => run(['audit', FIX('invalid-bad-json.json')]), PolicyError);
});

test('cli：renderRules 对子集与空集的输出', () => {
  const one = linesOf(renderRules([RULES_BY_CODE.get('SC104')]));
  assert.deepEqual(one, [
    '规则码总表（按层级）',
    '── allowlist ──',
    '  SC104 [critical] personality-open',
    `      ${RULES_BY_CODE.get('SC104').summary}`,
    '共 1 条规则码。',
  ]);
  assert.equal(renderRules([], 'text'), '规则码总表（按层级）\n共 0 条规则码。');
  assert.equal(renderRules([], 'json'), '[]');
  assert.equal(renderRules([], 'markdown'), '| 规则码 | 层级 | 严重度 | 标题 | 摘要 |\n|---|---|---|---|---|');
  assert.equal(renderRules([], 'md'), renderRules([], 'markdown'));
  // renderExplain 对任意规则对象可用
  const explained = linesOf(renderExplain(RULES_BY_CODE.get('SC110')));
  assert.equal(explained[0], '规则码：SC110');
  assert.equal(explained[6], '见证形态：profile-opt-in-unconfined');
});

test('cli：bin 子进程 —— 正常路径与错误路径的 stdout / stderr / 退出码（不依赖 cwd）', () => {
  const runBin = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', cwd: tmpdir() });
  const version = runBin(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout, 'seccompproof 0.1.0\n');
  assert.equal(version.stderr, '');

  const help = runBin(['--help']);
  assert.equal(help.status, 0);
  assert.equal(help.stdout, `${USAGE}\n`);

  const sound = runBin(['audit', FIX('sound-strict.json')]);
  assert.equal(sound.status, 0);
  assert.equal(sound.stderr, '');
  assert.equal(sound.stdout.endsWith('退出码：0\n'), true);
  assert.equal(sound.stdout.split('\n')[0], '策略：sound-strict');

  const bypass = runBin(['audit', FIX('sc108-deny-shadowed.json')]);
  assert.equal(bypass.status, 1);
  assert.equal(bypass.stderr, '');
  assert.equal(bypass.stdout.endsWith('退出码：1\n'), true);
  assert.equal(bypass.stdout.includes('结论：✘ bypassable（结构证明 unsound｜见证 2 条｜发现 2 条）'), true);

  const unproven = runBin(['audit', FIX('sc111-opaque-arch.json')]);
  assert.equal(unproven.status, 3);
  assert.equal(unproven.stdout.endsWith('退出码：3\n'), true);

  const quiet = runBin(['audit', FIX('sc101-default-allow.json'), '--quiet']);
  assert.equal(quiet.status, 1);
  assert.equal(quiet.stdout, '结论：bypassable\n退出码：1\n');

  const missing = runBin(['audit']);
  assert.equal(missing.status, 2);
  assert.equal(missing.stdout, '');
  assert.equal(missing.stderr, '错误：缺少策略文件路径：seccompproof audit <policy.json>\n退出码：2\n');

  const badSchema = runBin(['audit', FIX('invalid-schema-version.json')]);
  assert.equal(badSchema.status, 2);
  assert.equal(badSchema.stdout, '');
  assert.equal(badSchema.stderr, '错误：schema 必须是 "seccompproof.policy.v1"（收到 "seccompproof.policy.v2"）\n退出码：2\n');

  const badJson = runBin(['audit', FIX('invalid-bad-json.json')]);
  assert.equal(badJson.status, 2);
  assert.equal(badJson.stdout, '');
  assert.equal(badJson.stderr.startsWith('错误：策略文件不是合法 JSON：'), true);
  assert.equal(badJson.stderr.endsWith('\n退出码：2\n'), true);

  const unknownRule = runBin(['explain', 'SC999']);
  assert.equal(unknownRule.status, 2);
  assert.equal(unknownRule.stderr, '错误：未登记的规则码：SC999（可用 seccompproof rules 查看全部）\n退出码：2\n');

  const unknownCmd = runBin(['frobnicate']);
  assert.equal(unknownCmd.status, 2);
  assert.equal(unknownCmd.stderr, '错误：不认识的子命令：frobnicate\n退出码：2\n');

  const badFlag = runBin(['rules', '--format', 'xml']);
  assert.equal(badFlag.status, 2);
  assert.equal(badFlag.stderr, '错误：--format 不支持 "xml"\n退出码：2\n');

  const rules = runBin(['rules', '--format', 'json']);
  assert.equal(rules.status, 0);
  assert.equal(JSON.parse(rules.stdout).length, 12);
});

test('cli：index.mjs 公共导出 119 个、无 default、关键名字齐全且无 undefined', () => {
  const keys = Object.keys(api);
  assert.equal(keys.length, 119);
  assert.equal('default' in api, false);
  for (const key of keys) assert.notEqual(api[key], undefined, key);
  assert.equal(api.VERSION, '0.1.0');
  assert.equal(api.RULES.length, 12);
  assert.equal(api.DIAL_NAMES.length, 7);
  assert.equal(api.OBLIGATION_SPECS.length, 10);
  assert.equal(api.SCHEMA, 'seccompproof.policy.v1');
  const required = [
    'VERSION', 'ERR_USAGE', 'ERR_POLICY', 'ERR_MANIFEST', 'ERR_SCENARIO', 'UsageError', 'PolicyError', 'ManifestError', 'ScenarioError',
    'VERDICTS', 'EXIT_CODES', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
    'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES',
    'WITNESS_KINDS', 'finding',
    'ARCHES', 'ARCH_TO_OCI', 'OCI_ARCHES', 'ALLOW', 'ERRNO', 'KILL', 'LOG', 'ACTIONS', 'ALLOWING_ACTIONS', 'DEFAULT_ERRNO_RET', 'OPS',
    'MAX_ARGS', 'MAX_UINT32', 'NS_MASK', 'CLONE_NEWUSER', 'NS_MASK_WITHOUT_USER', 'PERSONALITY_ARG', 'SAFE_ALLOWLIST', 'HIGH_RISK',
    'EXPLICIT_DENY', 'IO_URING', 'PROBE_DEFAULT', 'PROBE_HIGH_RISK', 'PROBE_IO_URING', 'isPlainObject', 'isNonEmptyString', 'isUint32',
    'isArch', 'isOciArch', 'isAction', 'isOp', 'isAllowingAction', 'argAt', 'argMatches', 'ruleLabel', 'describeSyscall',
    'SCHEMA', 'SECTIONS', 'OPAQUE', 'DIAL_SPECS', 'DEFAULTS', 'DIAL_NAMES', 'ENUM_DIAL_NAMES', 'validatePolicy',
    'opaqueDials', 'getDial', 'clonePolicy', 'setDial',
    'renderProfile', 'renderedRuleCount', 'renderedArchCount',
    'REQUEST_KEYS', 'PROGRAM_KEYS', 'RULE_KEYS', 'ARG_KEYS', 'SCOPES', 'normalizeRequest', 'validateProgram', 'ruleMatches', 'invoke',
    'decisionLabel',
    'OBLIGATION_SPECS', 'provePolicy',
    'KIND_OF_CODE', 'ALL_DIALS', 'PROBE_ATTEMPTS', 'isDeviant', 'resetDial', 'effectiveConfig', 'evaluateProbe', 'allowedFor',
    'collectWitnesses',
    'OBLIGATION_CODES', 'CODE_TO_OBLIGATION', 'crossCheck', 'auditPolicy',
    'VERDICT_MARK', 'PROOF_MARK', 'severityTag', 'layerShort', 'requestLabel', 'observationLabel', 'necessityLabel',
    'renderFinding', 'renderText', 'renderJson', 'renderMarkdown', 'render',
    'USAGE', 'parseArgs', 'loadPolicy', 'run', 'renderRules', 'renderExplain',
  ];
  assert.equal(required.length, 119);
  assert.equal(new Set(required).size, 119);
  for (const name of required) assert.equal(name in api, true, name);
  assert.deepEqual([...keys].sort(), [...required].sort());
  // 公共 API 能真跑一遍最小闭环
  const policy = api.validatePolicy(JSON.parse(readFileSync(FIX('sc103-clone-user-ns.json'), 'utf8')));
  const result = api.auditPolicy(policy);
  assert.equal(result.verdict, 'bypassable');
  assert.equal(api.exitCodeForVerdict(result.verdict), 1);
  assert.equal(api.invoke(api.renderProfile(policy), api.PROBE_ATTEMPTS.SC103).allowed, true);
});
