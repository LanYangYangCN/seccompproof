// 见证搜索：为每条 breach 规则码构造一条具体系统调用请求，用参考渲染器把策略落地成 OCI seccomp profile，
// 真跑确定性求值器；只在「调用被放行 && 求值观测命中该规则码声称的机制」且「只把根因 dial 改回默认值后
// 该调用不再命中同一机制（受控归因）」时出见证。
import { DIAL_NAMES, DEFAULTS, DIAL_SPECS, getDial, setDial } from './policy.mjs';
import { renderProfile } from './render.mjs';
import { invoke, normalizeRequest } from './engine.mjs';
import { CLONE_NEWUSER, PERSONALITY_ARG, describeSyscall } from './seccomp.mjs';
import { ScenarioError } from './errors.mjs';

export const KIND_OF_CODE = {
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
};

export const ALL_DIALS = DIAL_NAMES;

const RAW_ATTEMPTS = {
  SC101: { name: 'kcmp' },
  SC102: { name: 'keyctl' },
  SC103: { name: 'clone', args: [CLONE_NEWUSER] },
  SC104: { name: 'personality', args: [PERSONALITY_ARG] },
  SC105: { name: 'io_uring_setup' },
  SC106: { arch: 'x32', name: 'ptrace' },
  SC107: { arch: 'x86', name: 'ptrace' },
  SC108: { name: 'ptrace' },
  SC109: { name: 'ptrace' },
  SC110: { name: 'ptrace', seccompAttached: false },
};

const PROBES = [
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

export const PROBE_ATTEMPTS = Object.fromEntries(
  Object.entries(RAW_ATTEMPTS).map(([code, raw]) => [code, normalizeRequest(raw)]),
);

export function isDeviant(policy, name) {
  const spec = DIAL_SPECS.find((s) => s.name === name);
  if (!spec) return false;
  const v = getDial(policy, name);
  return v !== 'opaque' && v !== spec.default;
}

export function resetDial(policy, name) {
  return setDial(policy, name, DEFAULTS[name]);
}

export function effectiveConfig(policy) {
  const out = {};
  for (const name of DIAL_NAMES) out[name] = getDial(policy, name);
  return out;
}

export function evaluateProbe(probe, policy) {
  try {
    const program = renderProfile(policy);
    const res = invoke(program, PROBE_ATTEMPTS[probe.code]);
    return { res, program };
  } catch (e) {
    if (e instanceof ScenarioError) return null;
    throw e;
  }
}

export function allowedFor(probe, policy) {
  const ev = evaluateProbe(probe, policy);
  return ev !== null && ev.res.allowed && probe.mechanism(ev.res, ev.program);
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of PROBES) {
    if (!probe.values.includes(getDial(policy, probe.own))) continue;
    const ev = evaluateProbe(probe, policy);
    if (ev === null || !ev.res.allowed || !probe.mechanism(ev.res, ev.program)) continue;
    const resetEv = evaluateProbe(probe, resetDial(policy, probe.own));
    if (resetEv !== null && resetEv.res.allowed && probe.mechanism(resetEv.res, resetEv.program)) continue;
    const { res, program } = ev;
    out.push({
      code: probe.code,
      message: `尝试${describeSyscall(res.request)}被放行：${probe.explain}`,
      witness: {
        kind: KIND_OF_CODE[probe.code],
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
        config: effectiveConfig(policy),
      },
    });
  }
  return out;
}
