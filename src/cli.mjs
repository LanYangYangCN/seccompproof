// CLI：参数解析、策略文件读取、子命令分派。run(argv) 返回 { stdout, exitCode }，不直接写进程输出。
import { readFileSync } from 'node:fs';
import { VERSION } from './version.mjs';
import { UsageError, PolicyError } from './errors.mjs';
import { EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';
import { RULES, RULES_BY_CODE, LAYERS, LAYER_LABELS } from './rules.mjs';
import { validatePolicy } from './policy.mjs';
import { auditPolicy } from './audit.mjs';
import { render } from './report.mjs';

export const USAGE = `seccompproof — 容器 seccomp 策略审计（结构证明 × 系统调用见证）

用法：
  seccompproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
  seccompproof rules [--format text|json|markdown]
  seccompproof explain <规则码>
  seccompproof --version | --help

子命令：
  audit    审一份 seccompproof.policy.v1 策略，输出三值结论 sound / bypassable / unproven
  rules    列出 12 条规则码（按层级分组）
  explain  解释一条规则码的判据与见证形态

退出码：0 sound · 1 bypassable · 2 用法 / 策略不合法 · 3 unproven`;

const FORMATS = ['text', 'json', 'markdown', 'md'];

export function parseArgs(argv) {
  const out = {
    command: null,
    target: null,
    format: 'text',
    verbose: false,
    quiet: false,
    help: false,
    version: false,
  };
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { out.help = true; continue; }
    if (a === '--version') { out.version = true; continue; }
    if (a === '--verbose') { out.verbose = true; continue; }
    if (a === '--quiet' || a === '-q') { out.quiet = true; continue; }
    if (a === '--format') {
      const v = argv[i + 1];
      if (v === undefined || v.startsWith('-')) throw new UsageError('--format 需要一个值（text / json / markdown）');
      i += 1;
      if (!FORMATS.includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);
      out.format = v;
      continue;
    }
    if (a.startsWith('--format=')) {
      const v = a.slice('--format='.length);
      if (!FORMATS.includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);
      out.format = v;
      continue;
    }
    if (a.startsWith('-') && a !== '-') throw new UsageError(`不认识的选项：${a}`);
    positional.push(a);
  }
  out.command = positional[0] ?? null;
  out.target = positional[1] ?? null;
  if (positional.length > 2) throw new UsageError(`多余的参数：${positional.slice(2).join(' ')}`);
  return out;
}

export function loadPolicy(path) {
  if (!path) throw new UsageError('缺少策略文件路径：seccompproof audit <policy.json>');
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);
  }
  return validatePolicy(raw);
}

export function renderRules(rules, format = 'text') {
  if (format === 'json') {
    return JSON.stringify(rules.map((r) => ({
      code: r.code, layer: r.layer, severity: r.severity, title: r.title,
      summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,
    })), null, 2);
  }
  if (format === 'markdown' || format === 'md') {
    const L = ['| 规则码 | 层级 | 严重度 | 标题 | 摘要 |', '|---|---|---|---|---|'];
    for (const r of rules) L.push(`| \`${r.code}\` | ${r.layer} | ${r.severity} | ${r.title} | ${r.summary} |`);
    return L.join('\n');
  }
  const L = ['规则码总表（按层级）'];
  for (const layer of LAYERS) {
    const inLayer = rules.filter((r) => r.layer === layer);
    if (inLayer.length === 0) continue;
    L.push(`── ${layer} ──`);
    for (const r of inLayer) {
      L.push(`  ${r.code} [${r.severity}] ${r.title}`);
      L.push(`      ${r.summary}`);
    }
  }
  L.push(`共 ${rules.length} 条规则码。`);
  return L.join('\n');
}

export function renderExplain(rule) {
  const L = [];
  L.push(`规则码：${rule.code}`);
  L.push(`标题：${rule.title}`);
  L.push(`层级：${rule.layer}（${LAYER_LABELS[rule.layer]}）`);
  L.push(`严重度：${rule.severity}`);
  L.push(`摘要：${rule.summary}`);
  L.push(`会改变结论：${rule.breach ? '是' : '否'}`);
  if (rule.witnessKind) {
    L.push(`见证形态：${rule.witnessKind}`);
    L.push(`判据：必须构造出 ${rule.witnessKind} 形态的见证（一次具体系统调用请求真跑参考渲染器 + 确定性求值器，观测到「调用被放行且命中该规则码声称的系统调用边界缺口」），且「只把根因 dial 改回默认值」后该调用不再命中同一机制（受控归因）。`);
  } else {
    L.push('见证形态：无（元层规则）');
    L.push('判据：由策略的 opaque 声明（SC111）或结构证明与见证搜索的矛盾（SC112）触发，结论为 unproven，不改变为 bypassable。');
  }
  return L.join('\n');
}

export function run(argv) {
  const args = parseArgs(argv);
  if (args.version) return { stdout: `seccompproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };
  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };
  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };
  if (args.command === 'audit') {
    const policy = loadPolicy(args.target);
    const result = auditPolicy(policy);
    const code = exitCodeForVerdict(result.verdict);
    if (args.quiet) return { stdout: `结论：${result.verdict}\n退出码：${code}`, exitCode: code };
    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: code };
  }
  if (args.command === 'rules') {
    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };
  }
  if (args.command === 'explain') {
    if (!args.target) throw new UsageError('缺少规则码：seccompproof explain SC101');
    const rule = RULES_BY_CODE.get(args.target.toUpperCase());
    if (!rule) throw new UsageError(`未登记的规则码：${args.target}（可用 seccompproof rules 查看全部）`);
    return { stdout: renderExplain(rule), exitCode: EXIT_CODES.SOUND };
  }
  throw new UsageError(`不认识的子命令：${args.command}`);
}
