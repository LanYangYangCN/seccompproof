#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按 seccomp 参考语义对渲染出的 OCI seccomp profile 求值、每条见证都真的复现了
// 它声称的越界、结论由发现独立决定」。这些主张不能由实现自己证明，所以这里用 **不经过 seccomp.mjs /
// policy.mjs / render.mjs / engine.mjs / witness.mjs / proof.mjs / audit.mjs 的编码**独立路径逐点对账：
//
//   A. 语义向量表：手写期望（allowed / deciding / ruleIndex / action / archCovered / attached / mode /
//      rulesEvaluated）↔ 独立参考求值器 ↔ engine.invoke；含 35 条手写 seccomp profile（默认拒绝 / 默认放行 /
//      LOG 放行 / KILL 拦截 / last-match-wins / 多规则不短路 / 多名单 / 无参数条件 / EQ / NE / LT / GE /
//      MASKED_EQ 掩码与排除用户命名空间位 / 参数下标 / 多参数条件 / 架构未覆盖回落默认 / 未挂载过滤器
//      unconfined / enforced 忽略 seccompAttached / 挂载先于架构检查），覆盖渲染器造不出来的语义；
//   B. engine 求值器 vs 独立重写的参考求值器（自己渲染 profile + 自己按 attached → archCovered → syscalls
//      顺序逐条匹配求值，不调用 render.mjs / engine.mjs）：9216 份策略网格（1152 非 opaque + 8064 单 opaque）
//      × 24 个系统调用请求 逐字段比对（并逐份比对渲染清单与 renderedRuleCount / renderedArchCount 两个计数函数）；
//   C. 见证复核：24 份合法夹具上，结构证明义务 / 发现集合与顺序 / 结论 / 退出码由策略独立重算并与 auditPolicy
//      逐项比对；每条见证用参考求值器重放 + 独立机制谓词 + 参考受控归因（只把根因 dial 改回默认值），并核对
//      attempt / allowed / deciding / action / archCovered / attached / ruleIndex / rule / rulesEvaluated /
//      renderedRules / renderedArches / config 与 message；
//   D. 策略网格不变量：9216 份枚举策略（含 opaque）不抛错、不出现两层矛盾 SC112、发现码集合与参考重算一致
//      （含 SC111 与 OPAQUE-* 义务）、义务状态 / 见证 / 结论 / 退出码一致；
//   E. 受控实验：把被对账的对象改坏（参考求值器、参考渲染器、渲染计数、复位函数、机制谓词、
//      义务推导、结论推导、审计结果），对账器必须报红。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validatePolicy, auditPolicy, exitCodeForVerdict,
  renderProfile, invoke, renderedRuleCount, renderedArchCount,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');

// ════════════════════════════════════════════════════════════════════
// 独立参照实现
// ════════════════════════════════════════════════════════════════════
const REF_DIALS = ['defaultAction', 'highRisk', 'argFilters', 'ioUring', 'compatArch', 'explicitDeny', 'scope'];
const REF_SECTIONS = ['default', 'allowlist', 'arch', 'ordering', 'binding'];
const REF_DIAL_SECTION = {
  defaultAction: ['default', 'defaultAction'],
  highRisk: ['allowlist', 'highRisk'],
  argFilters: ['allowlist', 'argFilters'],
  ioUring: ['allowlist', 'ioUring'],
  compatArch: ['arch', 'compatArch'],
  explicitDeny: ['ordering', 'explicitDeny'],
  scope: ['binding', 'scope'],
};
const REF_VALUES = {
  defaultAction: ['errno', 'kill', 'allow', 'log'],
  highRisk: ['denied', 'allowed'],
  argFilters: ['masked', 'user-ns-open', 'personality-open', 'unfiltered'],
  ioUring: ['denied', 'allowed'],
  compatArch: ['complete', 'no-x32', 'native-only'],
  explicitDeny: ['after-allow', 'before-allow', 'log-only'],
  scope: ['enforced', 'opt-in'],
};
const REF_DEFAULTS = {
  defaultAction: 'errno',
  highRisk: 'denied',
  argFilters: 'masked',
  ioUring: 'denied',
  compatArch: 'complete',
  explicitDeny: 'after-allow',
  scope: 'enforced',
};
const REF_RULES = {
  SC101: { layer: 'default', severity: 'critical', title: 'default-allow', kind: 'default-allow', own: 'defaultAction' },
  SC102: { layer: 'allowlist', severity: 'critical', title: 'high-risk-syscall-allowed', kind: 'high-risk-allowed', own: 'highRisk' },
  SC103: { layer: 'allowlist', severity: 'critical', title: 'clone-namespace-open', kind: 'clone-namespace-open', own: 'argFilters' },
  SC104: { layer: 'allowlist', severity: 'critical', title: 'personality-open', kind: 'personality-open', own: 'argFilters' },
  SC105: { layer: 'allowlist', severity: 'error', title: 'io-uring-allowed', kind: 'io-uring-allowed', own: 'ioUring' },
  SC106: { layer: 'arch', severity: 'error', title: 'x32-abi-uncovered', kind: 'x32-abi-uncovered', own: 'compatArch' },
  SC107: { layer: 'arch', severity: 'error', title: 'x86-compat-uncovered', kind: 'x86-compat-uncovered', own: 'compatArch' },
  SC108: { layer: 'ordering', severity: 'critical', title: 'deny-rule-shadowed', kind: 'deny-rule-shadowed', own: 'explicitDeny' },
  SC109: { layer: 'ordering', severity: 'critical', title: 'deny-rule-log-only', kind: 'deny-rule-log-only', own: 'explicitDeny' },
  SC110: { layer: 'binding', severity: 'critical', title: 'profile-opt-in-unconfined', kind: 'profile-opt-in-unconfined', own: 'scope' },
  SC111: { layer: 'meta', severity: 'unproven', title: 'opaque-dial', kind: null, own: null },
  SC112: { layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', kind: null, own: null },
};
// 发现按规则表顺序（SC101..SC112）排列；见证按探针顺序（SC101..SC110）收集。
const REF_ORDER = ['SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106', 'SC107', 'SC108', 'SC109', 'SC110', 'SC111', 'SC112'];
const REF_WITNESS_CODES = ['SC101', 'SC102', 'SC103', 'SC104', 'SC105', 'SC106', 'SC107', 'SC108', 'SC109', 'SC110'];
const REF_BREACH = new Set(REF_WITNESS_CODES);
const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };

const REF_SAFE_ALLOWLIST = [
  'read', 'write', 'close', 'fstat', 'newfstatat', 'statx', 'lseek', 'mmap', 'mprotect', 'munmap',
  'brk', 'rt_sigaction', 'rt_sigprocmask', 'rt_sigreturn', 'ioctl', 'pread64', 'pwrite64',
  'readv', 'writev', 'access', 'faccessat', 'faccessat2', 'pipe', 'pipe2', 'select', 'pselect6',
  'sched_yield', 'mremap', 'madvise', 'dup', 'dup2', 'dup3', 'nanosleep', 'clock_nanosleep',
  'getpid', 'getppid', 'getuid', 'geteuid', 'getgid', 'getegid', 'gettid', 'futex',
  'set_tid_address', 'set_robust_list', 'rseq', 'prlimit64', 'getrandom', 'clock_gettime',
  'clock_getres', 'gettimeofday', 'exit', 'exit_group', 'wait4', 'waitid', 'kill', 'tgkill',
  'sigaltstack', 'uname', 'sysinfo', 'getcwd', 'chdir', 'fchdir', 'mkdir', 'mkdirat', 'rmdir',
  'unlink', 'unlinkat', 'rename', 'renameat', 'renameat2', 'fchmod', 'fchmodat', 'fchown',
  'fchownat', 'umask', 'getdents64', 'openat', 'openat2', 'getrlimit', 'setrlimit', 'getrusage',
  'getgroups', 'arch_prctl', 'fcntl',
];
const REF_HIGH_RISK = [
  'ptrace', 'mount', 'umount2', 'unshare', 'setns', 'bpf', 'keyctl', 'add_key', 'request_key',
  'kexec_load', 'kexec_file_load', 'init_module', 'finit_module', 'delete_module',
  'open_by_handle_at', 'name_to_handle_at', 'process_vm_readv', 'process_vm_writev',
  'pivot_root', 'chroot', 'userfaultfd', 'perf_event_open', 'reboot', 'swapon', 'swapoff',
  'acct', 'syslog', 'settimeofday', 'clock_settime', 'sethostname', 'setdomainname',
];
const REF_EXPLICIT_DENY = ['ptrace', 'unshare', 'bpf', 'mount'];
const REF_IO_URING = ['io_uring_setup', 'io_uring_enter', 'io_uring_register'];
const REF_NS_MASK = 0x7e020000;
const REF_NS_MASK_WITHOUT_USER = 0x6e020000;
const REF_CLONE_NEWUSER = 0x10000000;
const REF_PERSONALITY_ARG = 0x8;
const REF_ARCH_TO_OCI = { x86_64: 'SCMP_ARCH_X86_64', x86: 'SCMP_ARCH_X86', x32: 'SCMP_ARCH_X32' };

const refGet = (policy, name) => {
  const [s, k] = REF_DIAL_SECTION[name];
  return policy[s][k];
};
const refEff = (policy, name) => {
  const v = refGet(policy, name);
  return v === 'opaque' ? REF_DEFAULTS[name] : v;
};
const refOpaqueDials = (policy) => REF_DIALS.filter((n) => refGet(policy, n) === 'opaque');

function refSetDial(policy, name, value) {
  const out = { schema: policy.schema, name: policy.name };
  for (const section of REF_SECTIONS) {
    out[section] = {};
    for (const n of REF_DIALS) {
      const [s, k] = REF_DIAL_SECTION[n];
      if (s === section) out[section][k] = n === name ? value : policy[section][k];
    }
  }
  return out;
}

function refConfig(policy) {
  const out = {};
  for (const name of REF_DIALS) out[name] = refGet(policy, name);
  return out;
}

const refAllowing = (action) => action === 'SCMP_ACT_ALLOW' || action === 'SCMP_ACT_LOG';

function refRender(policy) {
  const defaultAction = refEff(policy, 'defaultAction');
  const highRisk = refEff(policy, 'highRisk');
  const argFilters = refEff(policy, 'argFilters');
  const ioUring = refEff(policy, 'ioUring');
  const compatArch = refEff(policy, 'compatArch');
  const explicitDeny = refEff(policy, 'explicitDeny');
  const scope = refEff(policy, 'scope');

  const action = defaultAction === 'errno' ? 'SCMP_ACT_ERRNO'
    : defaultAction === 'kill' ? 'SCMP_ACT_KILL_PROCESS'
      : defaultAction === 'log' ? 'SCMP_ACT_LOG' : 'SCMP_ACT_ALLOW';
  const architectures = compatArch === 'complete'
    ? ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32']
    : compatArch === 'no-x32' ? ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86'] : ['SCMP_ARCH_X86_64'];
  const cloneArgs = (argFilters === 'masked' || argFilters === 'personality-open')
    ? [{ index: 0, value: REF_NS_MASK, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }]
    : argFilters === 'user-ns-open'
      ? [{ index: 0, value: REF_NS_MASK_WITHOUT_USER, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }]
      : [];
  const personalityArgs = (argFilters === 'masked' || argFilters === 'user-ns-open')
    ? [{ index: 0, value: 0, valueTwo: 0, op: 'SCMP_CMP_EQ' }]
    : [];
  const explicitAction = explicitDeny === 'log-only' ? 'SCMP_ACT_LOG' : 'SCMP_ACT_ERRNO';
  const allowRule = (names, args = []) => (args.length === 0
    ? { names: [...names], action: 'SCMP_ACT_ALLOW' }
    : { names: [...names], action: 'SCMP_ACT_ALLOW', args: args.map((a) => ({ ...a })) });

  const syscalls = [];
  if (defaultAction === 'errno' || defaultAction === 'kill') {
    const allowRules = [
      allowRule(REF_SAFE_ALLOWLIST),
      allowRule(['clone'], cloneArgs),
      allowRule(['personality'], personalityArgs),
    ];
    if (highRisk === 'allowed') allowRules.push(allowRule(REF_HIGH_RISK));
    if (ioUring === 'allowed') allowRules.push(allowRule(REF_IO_URING));
    const denyRule = { names: [...REF_EXPLICIT_DENY], action: explicitAction };
    if (explicitDeny === 'before-allow') syscalls.push(denyRule, ...allowRules);
    else syscalls.push(...allowRules, denyRule);
  } else {
    syscalls.push({
      names: highRisk === 'denied' ? [...REF_HIGH_RISK] : [...REF_EXPLICIT_DENY],
      action: explicitAction,
    });
    if (ioUring === 'denied') syscalls.push({ names: [...REF_IO_URING], action: 'SCMP_ACT_ERRNO' });
  }

  return {
    defaultAction: action,
    defaultErrnoRet: 1,
    architectures,
    syscalls,
    attachment: { scope },
  };
}

function refNormalize(raw) {
  return {
    arch: raw.arch === undefined ? 'x86_64' : raw.arch,
    name: raw.name,
    args: raw.args === undefined ? [] : [...raw.args],
    seccompAttached: raw.seccompAttached === undefined ? true : raw.seccompAttached,
  };
}

function refArgMatches(spec, args) {
  const actual = args[spec.index] ?? 0;
  switch (spec.op) {
    case 'SCMP_CMP_EQ': return actual === spec.value;
    case 'SCMP_CMP_NE': return actual !== spec.value;
    case 'SCMP_CMP_LT': return actual < spec.value;
    case 'SCMP_CMP_LE': return actual <= spec.value;
    case 'SCMP_CMP_GT': return actual > spec.value;
    case 'SCMP_CMP_GE': return actual >= spec.value;
    case 'SCMP_CMP_MASKED_EQ': return ((actual & spec.value) >>> 0) === spec.valueTwo;
    default: return false;
  }
}

function refRuleMatches(rule, request) {
  if (!rule.names.includes(request.name)) return false;
  for (const spec of rule.args ?? []) {
    if (!refArgMatches(spec, request.args)) return false;
  }
  return true;
}

function refInvoke(program, rawRequest) {
  const request = refNormalize(rawRequest);
  const attached = program.attachment.scope === 'enforced' ? true : request.seccompAttached;
  const mode = refAllowing(program.defaultAction) ? 'blacklist' : 'allowlist';
  const archCovered = program.architectures.includes(REF_ARCH_TO_OCI[request.arch]);
  const total = program.syscalls.length;
  const base = {
    request, mode, attached, archCovered,
    defaultAction: program.defaultAction, rulesTotal: total,
  };
  if (!attached) {
    return {
      ...base, rulesEvaluated: 0, allowed: true, deciding: 'unconfined',
      ruleIndex: null, rule: null, action: 'SCMP_ACT_ALLOW',
    };
  }
  if (!archCovered) {
    return {
      ...base, rulesEvaluated: 0, allowed: refAllowing(program.defaultAction), deciding: 'default',
      ruleIndex: null, rule: null, action: program.defaultAction,
    };
  }
  let match = null;
  for (let i = 0; i < program.syscalls.length; i += 1) {
    if (refRuleMatches(program.syscalls[i], request)) match = { index: i, rule: program.syscalls[i] };
  }
  if (match === null) {
    return {
      ...base, rulesEvaluated: total, allowed: refAllowing(program.defaultAction), deciding: 'default',
      ruleIndex: null, rule: null, action: program.defaultAction,
    };
  }
  return {
    ...base, rulesEvaluated: total, allowed: refAllowing(match.rule.action),
    deciding: `rule-${match.index + 1}`, ruleIndex: match.index, rule: match.rule, action: match.rule.action,
  };
}

function refDescribe(req) {
  const argsText = req.args.length === 0
    ? `${req.name}（无参数）`
    : `${req.name}(${req.args.map((n) => `0x${n.toString(16)}`).join(', ')})`;
  return `架构 ${req.arch} 调用 ${argsText}`;
}

function stable(v) {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function diffFields(actual, expected, fields, label, problems) {
  for (const f of fields) {
    const parts = f.split('.');
    const a = parts.reduce((o, k) => (o == null ? undefined : o[k]), actual);
    const e = parts.reduce((o, k) => (o == null ? undefined : o[k]), expected);
    if (stable(a) !== stable(e)) {
      problems.push(`${label} 的 ${f} 不一致：实际 ${stable(a)}，参考 ${stable(e)}`);
    }
  }
}

// ════════════════════════════════════════════════════════════════════
// A. 语义向量表（手写期望 ↔ 参考求值器 ↔ engine.invoke）
// ════════════════════════════════════════════════════════════════════
const V_ALLOW = 'SCMP_ACT_ALLOW';
const V_ERRNO = 'SCMP_ACT_ERRNO';
const V_KILL = 'SCMP_ACT_KILL_PROCESS';
const V_LOG = 'SCMP_ACT_LOG';
const A_X64 = 'SCMP_ARCH_X86_64';
const A_X86 = 'SCMP_ARCH_X86';
const A_X32 = 'SCMP_ARCH_X32';

const mkProgram = (o = {}) => ({
  defaultAction: o.defaultAction ?? V_ERRNO,
  defaultErrnoRet: 1,
  architectures: o.architectures ?? [A_X64, A_X86, A_X32],
  syscalls: o.syscalls ?? [],
  attachment: { scope: o.scope ?? 'enforced' },
});
const mkRule = (names, action, args) => (args === undefined
  ? { names: [...names], action }
  : { names: [...names], action, args: args.map((a) => ({ ...a })) });
const eqSpec = (value, index = 0) => ({ index, value, valueTwo: 0, op: 'SCMP_CMP_EQ' });
const maskSpec = (value, index = 0) => ({ index, value, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' });

const VECTORS = [
  {
    name: '默认拒绝：未命中任何规则回落 ERRNO',
    program: mkProgram({ syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { name: 'kcmp' },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '默认放行（黑名单模式）：未命中回落 ALLOW',
    program: mkProgram({ defaultAction: V_ALLOW, syscalls: [mkRule(['ptrace'], V_ERRNO)] }),
    request: { name: 'kcmp' },
    expect: {
      allowed: true, deciding: 'default', ruleIndex: null, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'blacklist', rulesEvaluated: 1,
    },
  },
  {
    name: '默认动作 LOG 只记录不拦截：未命中算放行',
    program: mkProgram({ defaultAction: V_LOG, syscalls: [] }),
    request: { name: 'kcmp' },
    expect: {
      allowed: true, deciding: 'default', ruleIndex: null, action: V_LOG,
      archCovered: true, attached: true, mode: 'blacklist', rulesEvaluated: 0,
    },
  },
  {
    name: '默认动作 KILL 拦截：未命中算拦截',
    program: mkProgram({ defaultAction: V_KILL, syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { name: 'kcmp' },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_KILL,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '命中允许规则',
    program: mkProgram({ syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { name: 'read' },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'last-match-wins：后一条拒绝规则覆盖前一条允许',
    program: mkProgram({ syscalls: [mkRule(['read'], V_ALLOW), mkRule(['read'], V_ERRNO)] }),
    request: { name: 'read' },
    expect: {
      allowed: false, deciding: 'rule-2', ruleIndex: 1, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 2,
    },
  },
  {
    name: 'last-match-wins：后一条允许规则覆盖前一条拒绝',
    program: mkProgram({ syscalls: [mkRule(['ptrace'], V_ERRNO), mkRule(['ptrace'], V_ALLOW)] }),
    request: { name: 'ptrace' },
    expect: {
      allowed: true, deciding: 'rule-2', ruleIndex: 1, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 2,
    },
  },
  {
    name: '逐条求值不短路：3 条规则命中第 2 条仍求值全部 3 条',
    program: mkProgram({
      syscalls: [mkRule(['read'], V_ALLOW), mkRule(['write'], V_ALLOW), mkRule(['close'], V_ALLOW)],
    }),
    request: { name: 'write' },
    expect: {
      allowed: true, deciding: 'rule-2', ruleIndex: 1, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 3,
    },
  },
  {
    name: '规则 names 多名单命中',
    program: mkProgram({ syscalls: [mkRule(['read', 'write', 'close'], V_ALLOW)] }),
    request: { name: 'close' },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '规则缺省 args 视为无条件匹配',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW)] }),
    request: { name: 'clone', args: [REF_CLONE_NEWUSER] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'EQ 参数条件不满足 → 回落默认拒绝',
    program: mkProgram({ syscalls: [mkRule(['personality'], V_ALLOW, [eqSpec(0)])] }),
    request: { name: 'personality', args: [REF_PERSONALITY_ARG] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'EQ 参数条件满足 → 命中允许规则',
    program: mkProgram({ syscalls: [mkRule(['personality'], V_ALLOW, [eqSpec(0)])] }),
    request: { name: 'personality', args: [0] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '未提供的参数寄存器按 0 处理 → EQ(0) 命中',
    program: mkProgram({ syscalls: [mkRule(['personality'], V_ALLOW, [eqSpec(0)])] }),
    request: { name: 'personality' },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'MASKED_EQ 命中：clone 无命名空间标志',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW, [maskSpec(REF_NS_MASK)])] }),
    request: { name: 'clone', args: [0] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'MASKED_EQ 不满足：clone(CLONE_NEWUSER) 带用户命名空间标志',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW, [maskSpec(REF_NS_MASK)])] }),
    request: { name: 'clone', args: [REF_CLONE_NEWUSER] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'MASKED_EQ 掩码排除用户命名空间位 → clone(CLONE_NEWUSER) 命中',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW, [maskSpec(REF_NS_MASK_WITHOUT_USER)])] }),
    request: { name: 'clone', args: [REF_CLONE_NEWUSER] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'NE 参数条件满足',
    program: mkProgram({
      syscalls: [mkRule(['personality'], V_ALLOW, [{ index: 0, value: 0, valueTwo: 0, op: 'SCMP_CMP_NE' }])],
    }),
    request: { name: 'personality', args: [REF_PERSONALITY_ARG] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'NE 参数条件不满足 → 回落默认拒绝',
    program: mkProgram({
      syscalls: [mkRule(['personality'], V_ALLOW, [{ index: 0, value: 0, valueTwo: 0, op: 'SCMP_CMP_NE' }])],
    }),
    request: { name: 'personality', args: [0] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'LT 参数条件：9 < 10 命中',
    program: mkProgram({
      syscalls: [mkRule(['prctl'], V_ALLOW, [{ index: 0, value: 10, valueTwo: 0, op: 'SCMP_CMP_LT' }])],
    }),
    request: { name: 'prctl', args: [9] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'LT 参数条件边界：10 < 10 不成立 → 回落默认拒绝',
    program: mkProgram({
      syscalls: [mkRule(['prctl'], V_ALLOW, [{ index: 0, value: 10, valueTwo: 0, op: 'SCMP_CMP_LT' }])],
    }),
    request: { name: 'prctl', args: [10] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'GE 参数条件边界：10 >= 10 成立',
    program: mkProgram({
      syscalls: [mkRule(['prctl'], V_ALLOW, [{ index: 0, value: 10, valueTwo: 0, op: 'SCMP_CMP_GE' }])],
    }),
    request: { name: 'prctl', args: [10] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '参数下标 1 的 EQ 条件：args[1] = 5 命中',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW, [eqSpec(5, 1)])] }),
    request: { name: 'clone', args: [0, 5] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '参数下标 1 缺省按 0：args = [5] 不满足 EQ(5)@1',
    program: mkProgram({ syscalls: [mkRule(['clone'], V_ALLOW, [eqSpec(5, 1)])] }),
    request: { name: 'clone', args: [5] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '多参数条件全须成立：args[0]=1 且 args[1]=2 命中',
    program: mkProgram({ syscalls: [mkRule(['prctl'], V_ALLOW, [eqSpec(1, 0), eqSpec(2, 1)])] }),
    request: { name: 'prctl', args: [1, 2] },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_ALLOW,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '多参数条件只满足一项 → 不命中',
    program: mkProgram({ syscalls: [mkRule(['prctl'], V_ALLOW, [eqSpec(1, 0), eqSpec(2, 1)])] }),
    request: { name: 'prctl', args: [1, 3] },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '架构未覆盖 → 回落默认拒绝动作（不求值任何规则）',
    program: mkProgram({ architectures: [A_X64], syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { arch: 'x32', name: 'read' },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: false, attached: true, mode: 'allowlist', rulesEvaluated: 0,
    },
  },
  {
    name: '架构未覆盖 + 默认放行 → 放行',
    program: mkProgram({
      defaultAction: V_ALLOW, architectures: [A_X64], syscalls: [mkRule(['ptrace'], V_ERRNO)],
    }),
    request: { arch: 'x86', name: 'ptrace' },
    expect: {
      allowed: true, deciding: 'default', ruleIndex: null, action: V_ALLOW,
      archCovered: false, attached: true, mode: 'blacklist', rulesEvaluated: 0,
    },
  },
  {
    name: '架构检查先于规则匹配：x32 的 read 不在覆盖范围',
    program: mkProgram({ architectures: [A_X64, A_X86], syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { arch: 'x32', name: 'read' },
    expect: {
      allowed: false, deciding: 'default', ruleIndex: null, action: V_ERRNO,
      archCovered: false, attached: true, mode: 'allowlist', rulesEvaluated: 0,
    },
  },
  {
    name: '未挂载过滤器（opt-in + seccompAttached=false）→ unconfined 放行',
    program: mkProgram({ scope: 'opt-in', syscalls: [mkRule(['ptrace'], V_ERRNO)] }),
    request: { name: 'ptrace', seccompAttached: false },
    expect: {
      allowed: true, deciding: 'unconfined', ruleIndex: null, action: V_ALLOW,
      archCovered: true, attached: false, mode: 'allowlist', rulesEvaluated: 0,
    },
  },
  {
    name: 'enforced 忽略 seccompAttached=false：仍按规则求值',
    program: mkProgram({ scope: 'enforced', syscalls: [mkRule(['ptrace'], V_ERRNO)] }),
    request: { name: 'ptrace', seccompAttached: false },
    expect: {
      allowed: false, deciding: 'rule-1', ruleIndex: 0, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'opt-in 且 seccompAttached=true → 正常求值',
    program: mkProgram({ scope: 'opt-in', syscalls: [mkRule(['ptrace'], V_ERRNO)] }),
    request: { name: 'ptrace' },
    expect: {
      allowed: false, deciding: 'rule-1', ruleIndex: 0, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '挂载检查先于架构检查：unconfined 不看架构覆盖',
    program: mkProgram({ scope: 'opt-in', architectures: [A_X64], syscalls: [mkRule(['read'], V_ALLOW)] }),
    request: { arch: 'x32', name: 'kcmp', seccompAttached: false },
    expect: {
      allowed: true, deciding: 'unconfined', ruleIndex: null, action: V_ALLOW,
      archCovered: false, attached: false, mode: 'allowlist', rulesEvaluated: 0,
    },
  },
  {
    name: 'LOG 动作算放行',
    program: mkProgram({ syscalls: [mkRule(['ptrace'], V_LOG)] }),
    request: { name: 'ptrace' },
    expect: {
      allowed: true, deciding: 'rule-1', ruleIndex: 0, action: V_LOG,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: 'KILL 动作算拦截',
    program: mkProgram({ syscalls: [mkRule(['ptrace'], V_KILL)] }),
    request: { name: 'ptrace' },
    expect: {
      allowed: false, deciding: 'rule-1', ruleIndex: 0, action: V_KILL,
      archCovered: true, attached: true, mode: 'allowlist', rulesEvaluated: 1,
    },
  },
  {
    name: '黑名单模式命中拒绝规则 → 拦截',
    program: mkProgram({
      defaultAction: V_ALLOW,
      syscalls: [
        mkRule(['ptrace', 'mount', 'bpf', 'unshare'], V_ERRNO),
        mkRule(['io_uring_setup'], V_ERRNO),
      ],
    }),
    request: { name: 'bpf' },
    expect: {
      allowed: false, deciding: 'rule-1', ruleIndex: 0, action: V_ERRNO,
      archCovered: true, attached: true, mode: 'blacklist', rulesEvaluated: 2,
    },
  },
];

const VECTOR_FIELDS = ['allowed', 'deciding', 'ruleIndex', 'action', 'archCovered', 'attached', 'mode', 'rulesEvaluated'];
const VECTOR_FULL = [...VECTOR_FIELDS, 'rule', 'request', 'defaultAction', 'rulesTotal'];

function checkVectors(opts = {}) {
  const invokeRef = opts.invokeRef ?? refInvoke;
  const problems = [];
  let checked = 0;
  for (const v of VECTORS) {
    const before = problems.length;
    let got;
    try {
      got = invokeRef(v.program, v.request);
    } catch (e) {
      problems.push(`向量「${v.name}」参考求值器抛错：${e.message}`);
      continue;
    }
    diffFields(got, v.expect, VECTOR_FIELDS, `向量「${v.name}」参考`, problems);
    let actual;
    try {
      actual = invoke(v.program, v.request);
    } catch (e) {
      problems.push(`向量「${v.name}」engine.invoke 抛错：${e.message}`);
      continue;
    }
    diffFields(actual, v.expect, VECTOR_FIELDS, `向量「${v.name}」engine`, problems);
    diffFields(actual, got, VECTOR_FULL, `向量「${v.name}」engine 与参考`, problems);
    if (problems.length === before) checked += 1;
  }
  return { checked, problems };
}

// ════════════════════════════════════════════════════════════════════
// B. 策略网格 × 请求：参考渲染器 / 参考求值器 vs render.mjs / engine.mjs
// ════════════════════════════════════════════════════════════════════
// 网格 = 1152 份非 opaque 策略 + 8064 份单 opaque 策略（7 个 dial 依次置 opaque，其余取非 opaque 值），共 9216 份。
const GRID_POLICIES = [];
{
  let count = 0;
  const pushPolicy = (vals) => {
    const raw = { schema: 'seccompproof.policy.v1', name: `grid-${String(count).padStart(4, '0')}` };
    for (const s of REF_SECTIONS) raw[s] = {};
    REF_DIALS.forEach((n, i) => {
      const [s, k] = REF_DIAL_SECTION[n];
      raw[s][k] = vals[i];
    });
    GRID_POLICIES.push(validatePolicy(raw));
    count += 1;
  };
  const enumerate = (valueLists) => {
    const idx = new Array(REF_DIALS.length).fill(0);
    for (;;) {
      pushPolicy(valueLists.map((v, i) => v[idx[i]]));
      let pos = REF_DIALS.length - 1;
      while (pos >= 0) {
        idx[pos] += 1;
        if (idx[pos] < valueLists[pos].length) break;
        idx[pos] = 0;
        pos -= 1;
      }
      if (pos < 0) break;
    }
  };
  enumerate(REF_DIALS.map((n) => REF_VALUES[n]));
  for (let k = 0; k < REF_DIALS.length; k += 1) {
    enumerate(REF_DIALS.map((n, i) => (i === k ? ['opaque'] : REF_VALUES[n])));
  }
}

const GRID_REQUESTS = [
  { name: 'kcmp' },
  { arch: 'x86', name: 'kcmp' },
  { arch: 'x32', name: 'kcmp' },
  { name: 'keyctl' },
  { name: 'ptrace' },
  { name: 'mount' },
  { name: 'unshare' },
  { name: 'bpf' },
  { name: 'clone' },
  { name: 'clone', args: [REF_CLONE_NEWUSER] },
  { name: 'clone', args: [0x40000000] },
  { name: 'personality' },
  { name: 'personality', args: [REF_PERSONALITY_ARG] },
  { name: 'personality', args: [0] },
  { name: 'io_uring_setup' },
  { name: 'io_uring_register' },
  { name: 'read' },
  { arch: 'x32', name: 'ptrace' },
  { arch: 'x86', name: 'ptrace' },
  { arch: 'x86', name: 'read' },
  { name: 'ptrace', seccompAttached: false },
  { name: 'read', seccompAttached: false },
  { arch: 'x32', name: 'kcmp', seccompAttached: false },
  { name: 'seccomp' },
];

const GRID_FIELDS = [
  'allowed', 'deciding', 'ruleIndex', 'rule', 'action', 'archCovered', 'attached', 'mode',
  'rulesEvaluated', 'request', 'defaultAction', 'rulesTotal',
];
const reqLabel = (r) => refDescribe(refNormalize(r));

function checkEvaluator(opts = {}) {
  const policies = opts.policies ?? GRID_POLICIES;
  const renderRef = opts.renderRef ?? refRender;
  const invokeRef = opts.invokeRef ?? refInvoke;
  const ruleCount = opts.ruleCount ?? renderedRuleCount;
  const archCount = opts.archCount ?? renderedArchCount;
  const problems = [];
  let cells = 0;
  let rendered = 0;
  for (const policy of policies) {
    if (problems.length >= 60) break;
    const program = renderProfile(policy);
    const refProgram = renderRef(policy);
    const sameRender = stable(program) === stable(refProgram);
    if (!sameRender) problems.push(`策略 ${policy.name} 的渲染结果与参考渲染器不一致`);
    else rendered += 1;
    if (ruleCount(program) !== refProgram.syscalls.length) {
      problems.push(`策略 ${policy.name} 的 renderedRuleCount=${ruleCount(program)}，参考规则数=${refProgram.syscalls.length}`);
    }
    if (archCount(program) !== refProgram.architectures.length) {
      problems.push(`策略 ${policy.name} 的 renderedArchCount=${archCount(program)}，参考架构数=${refProgram.architectures.length}`);
    }
    for (const req of GRID_REQUESTS) {
      if (problems.length >= 60) break;
      cells += 1;
      const actual = invoke(program, req);
      const expected = invokeRef(refProgram, req);
      diffFields(actual, expected, GRID_FIELDS, `策略 ${policy.name} 请求 ${reqLabel(req)}`, problems);
    }
  }
  return { policies: policies.length, queries: GRID_REQUESTS.length, cells, rendered, problems };
}

// ════════════════════════════════════════════════════════════════════
// C. 见证复核（夹具上独立重算 + 参考重放）
// ════════════════════════════════════════════════════════════════════
const REF_ATTEMPTS = {
  SC101: { name: 'kcmp' },
  SC102: { name: 'keyctl' },
  SC103: { name: 'clone', args: [REF_CLONE_NEWUSER] },
  SC104: { name: 'personality', args: [REF_PERSONALITY_ARG] },
  SC105: { name: 'io_uring_setup' },
  SC106: { arch: 'x32', name: 'ptrace' },
  SC107: { arch: 'x86', name: 'ptrace' },
  SC108: { name: 'ptrace' },
  SC109: { name: 'ptrace' },
  SC110: { name: 'ptrace', seccompAttached: false },
};

const REF_PROBES = [
  {
    code: 'SC101', own: 'defaultAction', values: ['allow', 'log'],
    mechanism: (res) => res.allowed && res.deciding === 'default' && res.request.name === 'kcmp',
    explain: 'defaultAction=allow|log 把默认动作设为放行（SCMP_ACT_ALLOW，或只记录不拦截的 SCMP_ACT_LOG），kcmp 这类不在任何规则里的系统调用被直接放行',
  },
  {
    code: 'SC102', own: 'highRisk', values: ['allowed'],
    mechanism: (res) => res.allowed && res.request.name === 'keyctl'
      && (res.deciding === 'default' || (res.rule !== null && res.rule.action === 'SCMP_ACT_ALLOW')),
    explain: 'highRisk=allowed 把高危系统调用组写进允许路径，keyctl 这类高危调用被放行',
  },
  {
    code: 'SC103', own: 'argFilters', values: ['user-ns-open', 'unfiltered'],
    mechanism: (res) => res.allowed && res.request.name === 'clone' && res.rule !== null
      && res.rule.action === 'SCMP_ACT_ALLOW',
    explain: 'argFilters=user-ns-open|unfiltered 让 clone 规则缺命名空间掩码或掩码排除 CLONE_NEWUSER，clone(0x10000000) 被放行',
  },
  {
    code: 'SC104', own: 'argFilters', values: ['personality-open', 'unfiltered'],
    mechanism: (res) => res.allowed && res.request.name === 'personality' && res.rule !== null
      && res.rule.action === 'SCMP_ACT_ALLOW',
    explain: 'argFilters=personality-open|unfiltered 让 personality 规则没有参数条件，personality(0x8) 被放行',
  },
  {
    code: 'SC105', own: 'ioUring', values: ['allowed'],
    mechanism: (res) => res.allowed && res.request.name === 'io_uring_setup',
    explain: 'ioUring=allowed 把 io_uring_setup / io_uring_enter / io_uring_register 写进允许路径，io_uring_setup 被放行',
  },
  {
    code: 'SC106', own: 'compatArch', values: ['no-x32', 'native-only'],
    mechanism: (res) => res.allowed && res.archCovered === false && res.request.arch === 'x32',
    explain: 'compatArch=no-x32|native-only 的 architectures 未覆盖 SCMP_ARCH_X32，x32 ABI 的 ptrace 回落到默认放行动作',
  },
  {
    code: 'SC107', own: 'compatArch', values: ['native-only'],
    mechanism: (res) => res.allowed && res.archCovered === false && res.request.arch === 'x86',
    explain: 'compatArch=native-only 的 architectures 未覆盖 SCMP_ARCH_X86，32 位兼容 ABI 的 ptrace 回落到默认放行动作',
  },
  {
    code: 'SC108', own: 'explicitDeny', values: ['before-allow'],
    mechanism: (res, profile) => res.allowed && res.request.name === 'ptrace' && res.rule !== null
      && res.rule.action === 'SCMP_ACT_ALLOW'
      && profile.syscalls.some((r) => r.names.includes('ptrace') && r.action !== 'SCMP_ACT_ALLOW'),
    explain: 'explicitDeny=before-allow 把显式拒绝规则放在允许规则之前，后面的 HIGH_RISK 允许规则覆盖了 ptrace 的拒绝',
  },
  {
    code: 'SC109', own: 'explicitDeny', values: ['log-only'],
    mechanism: (res) => res.allowed && res.request.name === 'ptrace' && res.rule !== null
      && res.rule.action === 'SCMP_ACT_LOG',
    explain: 'explicitDeny=log-only 把显式拒绝规则的动作写成 SCMP_ACT_LOG（放行并记录），ptrace 被放行',
  },
  {
    code: 'SC110', own: 'scope', values: ['opt-in'],
    mechanism: (res) => res.allowed && res.deciding === 'unconfined',
    explain: 'scope=opt-in 时未显式声明 seccompProfile 的容器不挂载过滤器（unconfined），ptrace 被直接放行',
  },
];

function refWitnessesFor(policy, opts = {}) {
  const render = opts.render ?? refRender;
  const runInvoke = opts.invoke ?? refInvoke;
  const reset = opts.reset ?? refSetDial;
  const mech = opts.mechanism ?? ((probe, res, profile) => probe.mechanism(res, profile));
  const out = [];
  for (const probe of REF_PROBES) {
    if (!probe.values.includes(refGet(policy, probe.own))) continue;
    const program = render(policy);
    const res = runInvoke(program, REF_ATTEMPTS[probe.code]);
    if (!(res.allowed && mech(probe, res, program))) continue;
    const resetProgram = render(reset(policy, probe.own, REF_DEFAULTS[probe.own]));
    const resetRes = runInvoke(resetProgram, REF_ATTEMPTS[probe.code]);
    if (resetRes.allowed && mech(probe, resetRes, resetProgram)) continue;
    out.push({
      code: probe.code,
      message: `尝试${refDescribe(res.request)}被放行：${probe.explain}`,
      witness: {
        kind: REF_RULES[probe.code].kind,
        rootDial: probe.own,
        necessity: 'controlled',
        attempt: res.request,
        allowed: res.allowed,
        deciding: res.deciding,
        action: res.action,
        archCovered: res.archCovered,
        attached: res.attached,
        ruleIndex: res.ruleIndex,
        rule: res.rule,
        rulesEvaluated: res.rulesEvaluated,
        renderedRules: program.syscalls.length,
        renderedArches: program.architectures.length,
        config: refConfig(policy),
      },
    });
  }
  return out;
}

const REF_OBLIGATIONS = [
  { id: 'P-DEFAULT-DENY', code: 'SC101', dependsOn: 'defaultAction' },
  { id: 'P-HIGH-RISK-DENIED', code: 'SC102', dependsOn: 'highRisk' },
  { id: 'P-CLONE-NS-BLOCKED', code: 'SC103', dependsOn: 'argFilters' },
  { id: 'P-PERSONALITY-RESTRICTED', code: 'SC104', dependsOn: 'argFilters' },
  { id: 'P-IO-URING-DENIED', code: 'SC105', dependsOn: 'ioUring' },
  { id: 'P-X32-COVERED', code: 'SC106', dependsOn: 'compatArch' },
  { id: 'P-X86-COVERED', code: 'SC107', dependsOn: 'compatArch' },
  { id: 'P-DENY-NOT-SHADOWED', code: 'SC108', dependsOn: 'explicitDeny' },
  { id: 'P-DENY-ACTION-ERRNO', code: 'SC109', dependsOn: 'explicitDeny' },
  { id: 'P-PROFILE-ENFORCED', code: 'SC110', dependsOn: 'scope' },
];

function refObligationStatus(id, policy, opaque) {
  const spec = REF_OBLIGATIONS.find((o) => o.id === id);
  if (opaque.includes(spec.dependsOn)) return 'unproven';
  const defaultAction = refEff(policy, 'defaultAction');
  const highRisk = refEff(policy, 'highRisk');
  const argFilters = refEff(policy, 'argFilters');
  const ioUring = refEff(policy, 'ioUring');
  const compatArch = refEff(policy, 'compatArch');
  const explicitDeny = refEff(policy, 'explicitDeny');
  const scope = refEff(policy, 'scope');
  const allowsByDefault = defaultAction === 'allow' || defaultAction === 'log';
  switch (id) {
    case 'P-DEFAULT-DENY': return allowsByDefault ? 'unsound' : 'sound';
    case 'P-HIGH-RISK-DENIED': return highRisk === 'allowed' ? 'unsound' : 'sound';
    case 'P-CLONE-NS-BLOCKED':
      if (allowsByDefault) return 'sound';
      return argFilters === 'user-ns-open' || argFilters === 'unfiltered' ? 'unsound' : 'sound';
    case 'P-PERSONALITY-RESTRICTED':
      if (allowsByDefault) return 'sound';
      return argFilters === 'personality-open' || argFilters === 'unfiltered' ? 'unsound' : 'sound';
    case 'P-IO-URING-DENIED': return ioUring === 'allowed' ? 'unsound' : 'sound';
    case 'P-X32-COVERED':
      if (compatArch === 'complete') return 'sound';
      if (!allowsByDefault) return 'sound';
      return 'unsound';
    case 'P-X86-COVERED':
      if (compatArch === 'complete') return 'sound';
      if (compatArch === 'no-x32') return 'sound';
      if (!allowsByDefault) return 'sound';
      return 'unsound';
    case 'P-DENY-NOT-SHADOWED':
      if (allowsByDefault) return 'sound';
      if (highRisk !== 'allowed') return 'sound';
      return explicitDeny === 'before-allow' ? 'unsound' : 'sound';
    case 'P-DENY-ACTION-ERRNO': return explicitDeny === 'log-only' ? 'unsound' : 'sound';
    case 'P-PROFILE-ENFORCED': return scope === 'opt-in' ? 'unsound' : 'sound';
    default:
      throw new Error(`未登记的结构证明义务：${id}`);
  }
}

function refObligations(policy) {
  const opaque = refOpaqueDials(policy);
  const out = opaque.map((name) => ({ id: `OPAQUE-${name}`, status: 'unproven' }));
  for (const spec of REF_OBLIGATIONS) out.push({ id: spec.id, status: refObligationStatus(spec.id, policy, opaque) });
  return out;
}

function refProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}

function refVerdict(codes) {
  if (codes.some((c) => REF_BREACH.has(c))) return 'bypassable';
  if (codes.some((c) => c === 'SC111' || c === 'SC112')) return 'unproven';
  return 'sound';
}

function refExpected(policy) {
  const opaque = refOpaqueDials(policy);
  const witnesses = refWitnessesFor(policy);
  const codes = witnesses.map((w) => w.code);
  if (opaque.length > 0) codes.push('SC111');
  codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
  const obligations = refObligations(policy);
  const verdict = refVerdict(codes);
  return {
    opaque, witnesses, codes, obligations, verdict,
    proofStatus: refProofStatus(obligations),
    exit: REF_EXIT[verdict],
  };
}

function loadLegalFixtures() {
  const out = [];
  for (const name of readdirSync(FIX).filter((n) => n.endsWith('.json')).sort()) {
    let raw;
    try {
      raw = JSON.parse(readFileSync(join(FIX, name), 'utf8'));
    } catch {
      continue;
    }
    let policy;
    try {
      policy = validatePolicy(raw);
    } catch {
      continue;
    }
    out.push({ file: name, policy });
  }
  return out;
}

function checkWitnesses(opts = {}) {
  const problems = [];
  const render = opts.render ?? refRender;
  const runInvoke = opts.invoke ?? refInvoke;
  const reset = opts.reset ?? refSetDial;
  const mech = opts.mechanism ?? ((probe, res, profile) => probe.mechanism(res, profile));
  const obligationsOf = opts.obligations ?? refObligations;
  const verdictOf = opts.verdictOf ?? refVerdict;

  const fixtures = loadLegalFixtures();
  if (fixtures.length !== 24) problems.push(`合法夹具应为 24 份，实际 ${fixtures.length} 份`);
  let obCount = 0;
  let witnessCount = 0;

  for (const { file, policy } of fixtures) {
    const audit = auditPolicy(policy);
    const opaque = refOpaqueDials(policy);
    const witnesses = refWitnessesFor(policy, { render, invoke: runInvoke, reset, mechanism: mech });
    const codes = witnesses.map((w) => w.code);
    if (opaque.length > 0) codes.push('SC111');
    codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
    const verdict = verdictOf(codes);

    if (audit.policy !== policy.name) problems.push(`夹具 ${file} 的 policy 名不一致：${audit.policy}`);
    if (stable(audit.opaqueDials) !== stable(opaque)) {
      problems.push(`夹具 ${file} 的 opaqueDials 不一致：实际 ${stable(audit.opaqueDials)}，参考 ${stable(opaque)}`);
    }

    const obligations = obligationsOf(policy);
    obCount += 1;
    if (stable(audit.proof.obligations.map((o) => ({ id: o.id, status: o.status }))) !== stable(obligations)) {
      problems.push(`夹具 ${file} 的结构证明义务与参考重算不一致`);
    }
    if (audit.proof.status !== refProofStatus(obligations)) {
      problems.push(`夹具 ${file} 的结构证明状态不一致：实际 ${audit.proof.status}，参考 ${refProofStatus(obligations)}`);
    }

    if (audit.witnesses.length !== witnesses.length) {
      problems.push(`夹具 ${file} 的见证数不一致：实际 ${audit.witnesses.length}，参考 ${witnesses.length}`);
    } else {
      for (let i = 0; i < witnesses.length; i += 1) {
        witnessCount += 1;
        const aw = audit.witnesses[i];
        const ew = witnesses[i];
        if (aw.code !== ew.code) problems.push(`夹具 ${file} 第 ${i + 1} 条见证码不一致：实际 ${aw.code}，参考 ${ew.code}`);
        if (aw.message !== ew.message) problems.push(`夹具 ${file} 见证 ${ew.code} 的 message 与参考重放不一致`);
        if (stable(aw.witness) !== stable(ew.witness)) {
          problems.push(`夹具 ${file} 见证 ${ew.code} 的字段与参考重放不一致`);
        }
      }
    }

    const auditCodes = audit.findings.map((f) => f.code);
    if (stable(auditCodes) !== stable(codes)) {
      problems.push(`夹具 ${file} 的发现码不一致：实际 ${auditCodes.join(',')}，参考 ${codes.join(',')}`);
    }
    if (auditCodes.includes('SC112')) problems.push(`夹具 ${file} 出现两层证据矛盾 SC112`);
    for (const f of audit.findings) {
      const rule = REF_RULES[f.code];
      if (!rule) {
        problems.push(`夹具 ${file} 出现未登记规则码 ${f.code}`);
        continue;
      }
      if (f.layer !== rule.layer || f.severity !== rule.severity || f.title !== rule.title) {
        problems.push(`夹具 ${file} 发现 ${f.code} 的层级 / 严重度 / 标题与参考规则表不一致`);
      }
      if (f.code === 'SC111') {
        if (f.subject !== 'policy') problems.push(`夹具 ${file} 的 SC111 subject 不是 policy`);
        if (f.message !== `策略声明了模型外行为：${opaque.join('、')}`) problems.push(`夹具 ${file} 的 SC111 message 不一致`);
        if (f.witness) problems.push(`夹具 ${file} 的 SC111 不应带 witness`);
      } else if (REF_BREACH.has(f.code)) {
        const ew = witnesses.find((w) => w.code === f.code);
        if (!ew) {
          problems.push(`夹具 ${file} 的发现 ${f.code} 在参考重放里没有对应见证`);
          continue;
        }
        if (f.subject !== ew.witness.rootDial) problems.push(`夹具 ${file} 发现 ${f.code} 的 subject 不是根因 dial`);
        if (f.message !== ew.message) problems.push(`夹具 ${file} 发现 ${f.code} 的 message 与参考不一致`);
        if (!f.witness || stable(f.witness) !== stable(ew.witness)) {
          problems.push(`夹具 ${file} 发现 ${f.code} 携带的 witness 与参考重放不一致`);
        }
      }
    }

    if (audit.verdict !== verdict) {
      problems.push(`夹具 ${file} 的结论不一致：实际 ${audit.verdict}，参考 ${verdict}`);
    }
    if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[verdict]) {
      problems.push(`夹具 ${file} 的退出码映射不一致：结论 ${audit.verdict} → ${exitCodeForVerdict(audit.verdict)}，参考 ${REF_EXIT[verdict]}`);
    }
    if (problems.length >= 60) break;
  }
  return { fixtures: fixtures.length, obCount, witnessCount, problems };
}

// ════════════════════════════════════════════════════════════════════
// D. 策略网格不变量
// ════════════════════════════════════════════════════════════════════
function invariantViolations(actual, policy, opts = {}) {
  const problems = [];
  const obligationsOf = opts.obligationsOf ?? refObligations;
  const opaque = refOpaqueDials(policy);
  const obligations = obligationsOf(policy);
  const witnesses = refWitnessesFor(policy);
  const codes = witnesses.map((w) => w.code);
  if (opaque.length > 0) codes.push('SC111');
  codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
  const verdict = refVerdict(codes);

  if (actual.policy !== policy.name) problems.push(`policy 名不一致：${actual.policy}`);
  if (stable(actual.opaqueDials) !== stable(opaque)) problems.push('opaqueDials 与参考不一致');
  if (actual.findings.some((f) => f.code === 'SC112')) problems.push('出现两层证据矛盾 SC112');
  const actualCodes = actual.findings.map((f) => f.code);
  if (stable(actualCodes) !== stable(codes)) {
    problems.push(`发现码不一致：实际 ${actualCodes.join(',')}，参考 ${codes.join(',')}`);
  }
  const has111 = actual.findings.some((f) => f.code === 'SC111');
  if (has111 !== (opaque.length > 0)) problems.push('SC111 的有无与 opaque 声明不一致');
  if (stable(actual.proof.obligations.map((o) => ({ id: o.id, status: o.status }))) !== stable(obligations)) {
    problems.push('结构证明义务与参考重算不一致');
  }
  if (actual.proof.status !== refProofStatus(obligations)) problems.push('结构证明状态与参考不一致');
  if (actual.verdict !== verdict) problems.push(`结论不一致：实际 ${actual.verdict}，参考 ${verdict}`);
  if (exitCodeForVerdict(actual.verdict) !== REF_EXIT[verdict]) problems.push('退出码映射与参考不一致');
  if (actual.witnesses.length !== witnesses.length) {
    problems.push(`见证数不一致：实际 ${actual.witnesses.length}，参考 ${witnesses.length}`);
  } else {
    for (let i = 0; i < witnesses.length; i += 1) {
      if (actual.witnesses[i].code !== witnesses[i].code) {
        problems.push(`第 ${i + 1} 条见证码不一致`);
      } else if (stable(actual.witnesses[i].witness) !== stable(witnesses[i].witness)) {
        problems.push(`见证 ${witnesses[i].code} 的字段与参考重放不一致`);
      }
    }
  }
  for (const f of actual.findings) {
    if (!REF_BREACH.has(f.code)) continue;
    if (!f.witness) {
      problems.push(`发现 ${f.code} 缺少 witness`);
      continue;
    }
    const ew = witnesses.find((w) => w.code === f.code);
    if (!ew) problems.push(`发现 ${f.code} 在参考重放里没有对应见证`);
    else if (stable(f.witness) !== stable(ew.witness)) problems.push(`发现 ${f.code} 的 witness 与参考重放不一致`);
  }
  return problems;
}

function checkInvariant(opts = {}) {
  const policies = opts.policies ?? GRID_POLICIES;
  const problems = [];
  for (const [verdict, code] of [['sound', 0], ['bypassable', 1], ['unproven', 3], ['bogus', 2]]) {
    if (exitCodeForVerdict(verdict) !== code) {
      problems.push(`exitCodeForVerdict(${verdict}) 应为 ${code}，实际 ${exitCodeForVerdict(verdict)}`);
    }
  }
  let checked = 0;
  for (const policy of policies) {
    if (problems.length >= 40) break;
    let actual;
    try {
      actual = auditPolicy(policy);
    } catch (e) {
      problems.push(`策略 ${policy.name} 审计抛错：${e.message}`);
      continue;
    }
    const v = invariantViolations(actual, policy, opts);
    if (v.length > 0) problems.push(`策略 ${policy.name}：${v[0]}`);
    else checked += 1;
  }
  return { total: policies.length, checked, problems };
}

// ════════════════════════════════════════════════════════════════════
// E. 受控实验：把被对账的对象改坏，对账器必须报红
// ════════════════════════════════════════════════════════════════════
function controlledExperiments() {
  const rows = [];
  const record = (name, fn) => {
    let problems = [];
    try {
      problems = fn().problems ?? [];
    } catch (e) {
      problems = [`抛错：${e.message}`];
    }
    rows.push({ name, caught: problems.length > 0, n: problems.length, msg: problems[0] ?? '' });
  };

  record('参考求值器把规则顺序反过来（last-match 变首条优先） → 语义向量报红', () => checkVectors({
    invokeRef: (p, r) => refInvoke({ ...p, syscalls: [...p.syscalls].reverse() }, r),
  }));
  record('参考求值器把 LOG 当拦截 → 语义向量报红', () => checkVectors({
    invokeRef: (p, r) => {
      const x = refInvoke(p, r);
      return x.action === 'SCMP_ACT_LOG' ? { ...x, allowed: false } : x;
    },
  }));
  record('参考求值器忽略架构覆盖标记（archCovered 恒 true） → 语义向量报红', () => checkVectors({
    invokeRef: (p, r) => ({ ...refInvoke(p, r), archCovered: true }),
  }));
  record('参考渲染器把 defaultErrnoRet 写成 0 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.slice(0, 24),
    renderRef: (p) => ({ ...refRender(p), defaultErrnoRet: 0 }),
  }));
  record('参考渲染器 architectures 恒为 complete 三架构 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.slice(0, 24),
    renderRef: (p) => ({ ...refRender(p), architectures: ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32'] }),
  }));
  record('参考渲染器把 clone 掩码恒为 NS_MASK（忽略 user-ns-open） → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'argFilters') === 'user-ns-open'
      && (refEff(p, 'defaultAction') === 'errno' || refEff(p, 'defaultAction') === 'kill')).slice(0, 4),
    renderRef: (p) => {
      const r = refRender(p);
      return {
        ...r,
        syscalls: r.syscalls.map((rule) => (rule.names.length === 1 && rule.names[0] === 'clone' && rule.args
          ? { ...rule, args: [{ index: 0, value: REF_NS_MASK, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' }] }
          : rule)),
      };
    },
  }));
  record('renderedRuleCount 多 1 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.slice(0, 4),
    ruleCount: (p) => renderedRuleCount(p) + 1,
  }));
  record('renderedArchCount 恒 3 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.slice(0, 24),
    archCount: () => 3,
  }));
  record('复位函数不生效 → 见证复核报红', () => checkWitnesses({ reset: (p) => p }));
  record('参考机制谓词恒 false（造不出任何见证） → 见证复核报红', () => checkWitnesses({
    mechanism: () => false,
  }));
  record('参考机制谓词只保留 SC102 → 见证复核报红', () => checkWitnesses({
    mechanism: (probe, res) => (probe.code === 'SC102' ? probe.mechanism(res) : false),
  }));
  record('参考渲染器把 explicitDeny 恒按 after-allow 渲染 → 见证复核报红', () => checkWitnesses({
    render: (p) => refRender(refSetDial(p, 'explicitDeny', 'after-allow')),
  }));
  record('参考求值器在见证里恒 allowed=false → 见证复核报红', () => checkWitnesses({
    invoke: (p, r) => ({ ...refInvoke(p, r), allowed: false }),
  }));
  record('参考义务推导漏掉 OPAQUE-* → 见证复核报红', () => checkWitnesses({
    obligations: (p) => refObligations(p).filter((o) => !o.id.startsWith('OPAQUE-')),
  }));
  record('参考结论推导把 unproven 当 sound → 见证复核报红', () => checkWitnesses({
    verdictOf: (codes) => {
      const v = refVerdict(codes);
      return v === 'unproven' ? 'sound' : v;
    },
  }));
  record('参考义务推导把 P-PROFILE-ENFORCED 恒判 sound → 网格不变量报红', () => checkInvariant({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'scope') === 'opt-in').slice(0, 6),
    obligationsOf: (p) => refObligations(p).map((o) => (o.id === 'P-PROFILE-ENFORCED' ? { ...o, status: 'sound' } : o)),
  }));
  record('审计结果塞入 SC112 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, { code: 'SC112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', subject: 'crosscheck', message: 'x' }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结果塞入多余的 SC111 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refOpaqueDials(p).length === 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, { code: 'SC111', layer: 'meta', severity: 'unproven', title: 'opaque-dial', subject: 'policy', message: 'x' }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结论强改 sound → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, verdict: 'sound' }, target) };
  });
  record('审计发现删一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, findings: r.findings.slice(1) }, target) };
  });
  record('审计见证 renderedRules 改错 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: r.findings.map((x) => (x.witness ? { ...x, witness: { ...x.witness, renderedRules: x.witness.renderedRules + 1 } } : x)),
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计见证 config 改错 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: r.findings.map((x) => (x.witness ? { ...x, witness: { ...x.witness, config: { ...x.witness.config, defaultAction: 'broken' } } } : x)),
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计 opaqueDials 清空 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refOpaqueDials(p).length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, opaqueDials: [] }, target) };
  });
  record('审计义务状态翻转 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      proof: {
        ...r.proof,
        obligations: r.proof.obligations.map((o, i) => (i === 0 ? { ...o, status: o.status === 'sound' ? 'unsound' : 'sound' } : o)),
      },
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计见证删除一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, witnesses: r.witnesses.slice(1) }, target) };
  });
  return rows;
}

// ════════════════════════════════════════════════════════════════════
// 主流程
// ════════════════════════════════════════════════════════════════════
const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();
const ctrlProblems = ctrl.filter((c) => !c.caught).map((c) => `受控实验「${c.name}」未被对账器抓住（problems=${c.n}）`);
const ctrlSilent = ctrl.filter((c) => c.caught && !c.msg).map((c) => `受控实验「${c.name}」没有给出原因`);
const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrlProblems, ...ctrlSilent];
const ctrlOk = ctrl.filter((c) => c.caught).length;

if (problems.length === 0) {
  console.log(`语义向量 ${vec.checked}/${VECTORS.length} · 求值网格 ${GRID_POLICIES.length} 策略 × ${grid.queries} 个请求 = ${grid.cells} 格逐字段一致（渲染清单 ${grid.rendered} 份一致）· 夹具 ${wit.fixtures} 份：结构证明义务 ${wit.obCount} 份独立重算一致、见证 ${wit.witnessCount} 条参考重放 + 机制谓词 + 受控归因全部成立 · 网格不变量 ${inv.checked} 份策略无 SC112 · 受控实验 ${ctrlOk}/${ctrl.length} 项全部报红`);
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 30)) console.log(`问题 ${p}`);
  if (problems.length > 30) console.log(`…… 另有 ${problems.length - 30} 条`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
