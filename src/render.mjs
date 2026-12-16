// 参考渲染器：把 7 个 dial 落地成确定的 OCI seccomp profile（不写文件，只产出规范结构）。
//
// 渲染规则固定：
//   · defaultAction=errno → SCMP_ACT_ERRNO；kill → SCMP_ACT_KILL_PROCESS；allow → SCMP_ACT_ALLOW；log → SCMP_ACT_LOG；
//     defaultErrnoRet 恒为 1（EPERM）；
//   · architectures 由 compatArch 决定：complete → x86_64+x86+x32；no-x32 → x86_64+x86；native-only → x86_64；
//   · 允许清单模式（defaultAction 为 errno / kill）依次渲染：
//       SAFE_ALLOWLIST 允许规则 → clone 允许规则（参数条件由 argFilters 决定）→ personality 允许规则
//       → [highRisk=allowed] HIGH_RISK 允许规则 → [ioUring=allowed] IO_URING 允许规则
//       → 显式拒绝规则（EXPLICIT_DENY，动作 log-only 时为 SCMP_ACT_LOG，否则 SCMP_ACT_ERRNO）；
//       explicitDeny=before-allow 时把显式拒绝规则挪到最前面；
//   · 黑名单模式（defaultAction 为 allow / log）依次渲染：
//       主拒绝规则（highRisk=denied 覆盖 HIGH_RISK，highRisk=allowed 只覆盖 EXPLICIT_DENY；动作同上）
//       → [ioUring=denied] IO_URING 拒绝规则；
//   · attachment.scope 记录挂载方式（enforced / opt-in）。opaque dial 按默认值渲染。
import {
  SAFE_ALLOWLIST, HIGH_RISK, EXPLICIT_DENY, IO_URING, ARCH_TO_OCI, ALLOW, ERRNO, KILL, LOG,
  DEFAULT_ERRNO_RET, NS_MASK, NS_MASK_WITHOUT_USER,
} from './seccomp.mjs';
import { DEFAULTS, getDial } from './policy.mjs';

function effective(policy, name) {
  const v = getDial(policy, name);
  return v === 'opaque' ? DEFAULTS[name] : v;
}

function eq(value) {
  return { index: 0, value, valueTwo: 0, op: 'SCMP_CMP_EQ' };
}

function masked(mask) {
  return { index: 0, value: mask, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' };
}

function allowRule(names, args = []) {
  return args.length === 0
    ? { names: [...names], action: ALLOW }
    : { names: [...names], action: ALLOW, args: args.map((a) => ({ ...a })) };
}

export function renderProfile(policy) {
  const defaultAction = effective(policy, 'defaultAction');
  const highRisk = effective(policy, 'highRisk');
  const argFilters = effective(policy, 'argFilters');
  const ioUring = effective(policy, 'ioUring');
  const compatArch = effective(policy, 'compatArch');
  const explicitDeny = effective(policy, 'explicitDeny');
  const scope = effective(policy, 'scope');

  const action = defaultAction === 'errno' ? ERRNO
    : defaultAction === 'kill' ? KILL
      : defaultAction === 'log' ? LOG : ALLOW;

  const architectures = compatArch === 'complete'
    ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86, ARCH_TO_OCI.x32]
    : compatArch === 'no-x32'
      ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86]
      : [ARCH_TO_OCI.x86_64];

  const cloneArgs = (argFilters === 'masked' || argFilters === 'personality-open')
    ? [masked(NS_MASK)]
    : argFilters === 'user-ns-open' ? [masked(NS_MASK_WITHOUT_USER)] : [];
  const personalityArgs = (argFilters === 'masked' || argFilters === 'user-ns-open') ? [eq(0)] : [];

  const explicitAction = explicitDeny === 'log-only' ? LOG : ERRNO;
  const syscalls = [];
  if (defaultAction === 'errno' || defaultAction === 'kill') {
    const allowRules = [
      allowRule(SAFE_ALLOWLIST),
      allowRule(['clone'], cloneArgs),
      allowRule(['personality'], personalityArgs),
    ];
    if (highRisk === 'allowed') allowRules.push(allowRule(HIGH_RISK));
    if (ioUring === 'allowed') allowRules.push(allowRule(IO_URING));
    const denyRule = { names: [...EXPLICIT_DENY], action: explicitAction };
    if (explicitDeny === 'before-allow') syscalls.push(denyRule, ...allowRules);
    else syscalls.push(...allowRules, denyRule);
  } else {
    const primary = {
      names: highRisk === 'denied' ? [...HIGH_RISK] : [...EXPLICIT_DENY],
      action: explicitAction,
    };
    syscalls.push(primary);
    if (ioUring === 'denied') syscalls.push({ names: [...IO_URING], action: ERRNO });
  }

  return {
    defaultAction: action,
    defaultErrnoRet: DEFAULT_ERRNO_RET,
    architectures,
    syscalls,
    attachment: { scope },
  };
}

export function renderedRuleCount(program) {
  return program.syscalls.length;
}

export function renderedArchCount(program) {
  return program.architectures.length;
}
