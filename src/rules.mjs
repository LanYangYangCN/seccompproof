// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// 12 条规则码分 6 层：default(1) · allowlist(4) · arch(2) · ordering(2) · binding(1) · meta(2)。
//   · SC101..SC110 是 breach 规则（critical / error），每条都必须由一个具体系统调用见证复现；
//   · SC111（opaque）与 SC112（两层证据矛盾）是 unproven 级元层规则，不改变为 bypassable。
export const LAYERS = ['default', 'allowlist', 'arch', 'ordering', 'binding', 'meta'];

export const LAYER_LABELS = {
  default: '默认动作层 —— defaultAction 决定未命中任何规则时的动作（errno / kill 拒绝，allow / log 放行）',
  allowlist: '允许清单层 —— highRisk 决定高危系统调用组，argFilters 决定 clone / personality 的参数条件，ioUring 决定 io_uring 三件套',
  arch: '架构层 —— compatArch 决定 architectures 是否覆盖 x86 与 x32 兼容 ABI',
  ordering: '规则顺序层 —— explicitDeny 决定显式拒绝规则的位置与动作（after-allow / before-allow / log-only）',
  binding: '挂载层 —— scope 决定 profile 是强制挂到每个容器，还是只给显式声明的容器（opt-in）',
  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error'];

export const RULES = [
  {
    code: 'SC101', layer: 'default', severity: 'critical', title: 'default-allow',
    summary: 'default.defaultAction=allow|log：默认动作放行（SCMP_ACT_LOG 只记录不拦截），未命中任何规则的系统调用 kcmp 被直接放行',
    witness: 'fixture', breach: true, witnessKind: 'default-allow',
  },
  {
    code: 'SC102', layer: 'allowlist', severity: 'critical', title: 'high-risk-syscall-allowed',
    summary: 'allowlist.highRisk=allowed：高危系统调用组被放进允许路径，keyctl 这类高危调用被放行',
    witness: 'fixture', breach: true, witnessKind: 'high-risk-allowed',
  },
  {
    code: 'SC103', layer: 'allowlist', severity: 'critical', title: 'clone-namespace-open',
    summary: 'allowlist.argFilters=user-ns-open|unfiltered：clone 规则缺命名空间掩码或掩码排除了 CLONE_NEWUSER，clone(0x10000000) 被放行',
    witness: 'fixture', breach: true, witnessKind: 'clone-namespace-open',
  },
  {
    code: 'SC104', layer: 'allowlist', severity: 'critical', title: 'personality-open',
    summary: 'allowlist.argFilters=personality-open|unfiltered：personality 规则没有参数条件，personality(0x8) 被放行',
    witness: 'fixture', breach: true, witnessKind: 'personality-open',
  },
  {
    code: 'SC105', layer: 'allowlist', severity: 'error', title: 'io-uring-allowed',
    summary: 'allowlist.ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径，io_uring_setup 被放行',
    witness: 'fixture', breach: true, witnessKind: 'io-uring-allowed',
  },
  {
    code: 'SC106', layer: 'arch', severity: 'error', title: 'x32-abi-uncovered',
    summary: 'arch.compatArch=no-x32|native-only：architectures 未覆盖 SCMP_ARCH_X32，默认放行时 x32 ABI 的 ptrace 回落到默认动作被放行',
    witness: 'fixture', breach: true, witnessKind: 'x32-abi-uncovered',
  },
  {
    code: 'SC107', layer: 'arch', severity: 'error', title: 'x86-compat-uncovered',
    summary: 'arch.compatArch=native-only：architectures 未覆盖 SCMP_ARCH_X86，默认放行时 32 位兼容 ABI 的 ptrace 回落到默认动作被放行',
    witness: 'fixture', breach: true, witnessKind: 'x86-compat-uncovered',
  },
  {
    code: 'SC108', layer: 'ordering', severity: 'critical', title: 'deny-rule-shadowed',
    summary: 'ordering.explicitDeny=before-allow：显式拒绝规则放在允许规则之前，后面的高危系统调用允许规则覆盖了 ptrace 的拒绝',
    witness: 'fixture', breach: true, witnessKind: 'deny-rule-shadowed',
  },
  {
    code: 'SC109', layer: 'ordering', severity: 'critical', title: 'deny-rule-log-only',
    summary: 'ordering.explicitDeny=log-only：显式拒绝规则的动作被写成 SCMP_ACT_LOG（放行并记录），ptrace 被放行',
    witness: 'fixture', breach: true, witnessKind: 'deny-rule-log-only',
  },
  {
    code: 'SC110', layer: 'binding', severity: 'critical', title: 'profile-opt-in-unconfined',
    summary: 'binding.scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined），ptrace 被直接放行',
    witness: 'fixture', breach: true, witnessKind: 'profile-opt-in-unconfined',
  },
  {
    code: 'SC111', layer: 'meta', severity: 'unproven', title: 'opaque-dial',
    summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权',
    witness: 'fixture', breach: false, witnessKind: null,
  },
  {
    code: 'SC112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',
    summary: '结构证明与见证搜索互相矛盾（证明判 unsound 但造不出见证 / 有见证但证明判 sound / 见证缺少对应形态 / 见证对应义务不是 unsound）',
    witness: 'mutation', breach: false, witnessKind: null,
  },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

export const BREACH_CODES = RULES
  .filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error'))
  .map((r) => r.code);

export const WITNESS_KINDS = [
  'default-allow', 'high-risk-allowed', 'clone-namespace-open', 'personality-open',
  'io-uring-allowed', 'x32-abi-uncovered', 'x86-compat-uncovered', 'deny-rule-shadowed',
  'deny-rule-log-only', 'profile-opt-in-unconfined',
];

// 发现对象：键序固定 code, layer, severity, title, subject, message[, witness]。
export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code: rule.code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
