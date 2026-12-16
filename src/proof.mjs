// 结构证明：只读 7 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 OPAQUE-*。
// 不构造系统调用请求、不 import 渲染器 / 求值器 / 见证搜索 —— 与见证搜索是两条独立证据路径。
//
// 休眠（dormant）判 sound：某个 dial 的缺口已被另一条规则的义务吸收时，该义务不再单独判 unsound，
// 避免两层证据误报矛盾：
//   · defaultAction=allow|log（黑名单模式）时没有允许规则与参数过滤，SC103 / SC104 的义务休眠（由 SC101 吸收）；
//   · defaultAction=errno|kill（默认拒绝）时未覆盖的兼容架构回落到拒绝动作，SC106 / SC107 的义务休眠；
//   · 黑名单模式没有允许规则可覆盖拒绝规则，SC108 的义务休眠；
//   · highRisk=denied 时没有允许高危系统调用的规则，SC108（拒绝规则被顺序覆盖）的义务休眠。
// opaque：相关 dial 标为 opaque 时义务判 unproven（不是休眠），OPAQUE-* 条目按 DIAL_SPECS 登记顺序排在最前。
import { DEFAULTS, opaqueDials, getDial } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';

export const OBLIGATION_SPECS = [
  {
    id: 'P-DEFAULT-DENY', code: 'SC101',
    claim: '默认动作：defaultAction 不是 allow / log，未命中规则时默认拒绝',
    dependsOn: ['defaultAction'],
  },
  {
    id: 'P-HIGH-RISK-DENIED', code: 'SC102',
    claim: '允许清单：highRisk 不是 allowed，高危系统调用组不在允许路径里',
    dependsOn: ['highRisk'],
  },
  {
    id: 'P-CLONE-NS-BLOCKED', code: 'SC103',
    claim: '允许清单：argFilters 不是 user-ns-open / unfiltered，clone 规则屏蔽全部命名空间标志',
    dependsOn: ['argFilters'],
  },
  {
    id: 'P-PERSONALITY-RESTRICTED', code: 'SC104',
    claim: '允许清单：argFilters 不是 personality-open / unfiltered，personality 规则限定参数为 0',
    dependsOn: ['argFilters'],
  },
  {
    id: 'P-IO-URING-DENIED', code: 'SC105',
    claim: '允许清单：ioUring 不是 allowed，io_uring 三件套不在允许路径里',
    dependsOn: ['ioUring'],
  },
  {
    id: 'P-X32-COVERED', code: 'SC106',
    claim: '架构：compatArch 不是 no-x32 / native-only，architectures 覆盖 SCMP_ARCH_X32',
    dependsOn: ['compatArch'],
  },
  {
    id: 'P-X86-COVERED', code: 'SC107',
    claim: '架构：compatArch 不是 native-only，architectures 覆盖 SCMP_ARCH_X86',
    dependsOn: ['compatArch'],
  },
  {
    id: 'P-DENY-NOT-SHADOWED', code: 'SC108',
    claim: '规则顺序：explicitDeny 不是 before-allow，显式拒绝规则不被后面的允许规则覆盖',
    dependsOn: ['explicitDeny'],
  },
  {
    id: 'P-DENY-ACTION-ERRNO', code: 'SC109',
    claim: '规则顺序：explicitDeny 不是 log-only，显式拒绝规则的动作是 ERRNO 而不是 LOG',
    dependsOn: ['explicitDeny'],
  },
  {
    id: 'P-PROFILE-ENFORCED', code: 'SC110',
    claim: '挂载：scope 不是 opt-in，每个容器都被强制挂上过滤器',
    dependsOn: ['scope'],
  },
];

function eff(policy, name) {
  const v = getDial(policy, name);
  return v === 'opaque' ? DEFAULTS[name] : v;
}

function sound(detail) {
  return { status: 'sound', detail };
}

function unsound(detail) {
  return { status: 'unsound', detail };
}

function evaluateObligation(spec, policy) {
  const defaultAction = eff(policy, 'defaultAction');
  const highRisk = eff(policy, 'highRisk');
  const argFilters = eff(policy, 'argFilters');
  const ioUring = eff(policy, 'ioUring');
  const compatArch = eff(policy, 'compatArch');
  const explicitDeny = eff(policy, 'explicitDeny');
  const scope = eff(policy, 'scope');
  const allowsByDefault = defaultAction === 'allow' || defaultAction === 'log';

  switch (spec.id) {
    case 'P-DEFAULT-DENY':
      if (allowsByDefault) return unsound(`defaultAction=${defaultAction}：默认动作放行，未命中任何规则的系统调用被直接放行`);
      return sound(`defaultAction=${defaultAction}：未命中任何规则的系统调用回落到默认拒绝动作`);
    case 'P-HIGH-RISK-DENIED':
      if (highRisk === 'allowed') return unsound('highRisk=allowed：高危系统调用组被放进允许路径');
      return sound('highRisk=denied：高危系统调用组不在允许路径里');
    case 'P-CLONE-NS-BLOCKED':
      if (allowsByDefault) return sound('默认放行（黑名单）模式下不存在 clone 参数过滤，缺口由 SC101 的义务吸收');
      if (argFilters === 'user-ns-open') return unsound('argFilters=user-ns-open：clone 掩码排除了 CLONE_NEWUSER，可创建用户命名空间');
      if (argFilters === 'unfiltered') return unsound('argFilters=unfiltered：clone 规则没有参数条件，可带任意命名空间标志');
      return sound(`argFilters=${argFilters}：clone 掩码覆盖 CLONE_NEWUSER 在内的全部命名空间标志`);
    case 'P-PERSONALITY-RESTRICTED':
      if (allowsByDefault) return sound('默认放行（黑名单）模式下不存在 personality 参数过滤，缺口由 SC101 的义务吸收');
      if (argFilters === 'personality-open') return unsound('argFilters=personality-open：personality 规则没有参数条件');
      if (argFilters === 'unfiltered') return unsound('argFilters=unfiltered：personality 规则没有参数条件');
      return sound(`argFilters=${argFilters}：personality 规则限定 arg0 为 0`);
    case 'P-IO-URING-DENIED':
      if (ioUring === 'allowed') return unsound('ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径');
      return sound('ioUring=denied：io_uring 三件套不在允许路径里');
    case 'P-X32-COVERED':
      if (compatArch === 'complete') return sound('compatArch=complete：architectures 覆盖 x86_64、x86 与 x32');
      if (!allowsByDefault) return sound('默认动作拒绝：x32 请求回落到拒绝动作，未覆盖不构成放行');
      return unsound(`compatArch=${compatArch}：architectures 未覆盖 SCMP_ARCH_X32，x32 ABI 请求回落到默认放行动作`);
    case 'P-X86-COVERED':
      if (compatArch === 'complete') return sound('compatArch=complete：architectures 覆盖 x86_64、x86 与 x32');
      if (compatArch === 'no-x32') return sound('compatArch=no-x32：x86 仍被 architectures 覆盖');
      if (!allowsByDefault) return sound('默认动作拒绝：x86 请求回落到拒绝动作，未覆盖不构成放行');
      return unsound('compatArch=native-only：architectures 未覆盖 SCMP_ARCH_X86，32 位兼容 ABI 请求回落到默认放行动作');
    case 'P-DENY-NOT-SHADOWED':
      if (allowsByDefault) return sound('默认放行（黑名单）模式下没有允许规则，显式拒绝规则的位置不可被覆盖');
      if (highRisk !== 'allowed') return sound('highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');
      if (explicitDeny === 'before-allow') return unsound('explicitDeny=before-allow：显式拒绝规则在前，后面的 HIGH_RISK 允许规则覆盖了拒绝');
      return sound(`explicitDeny=${explicitDeny}：显式拒绝规则位于允许规则之后`);
    case 'P-DENY-ACTION-ERRNO':
      if (explicitDeny === 'log-only') return unsound('explicitDeny=log-only：显式拒绝规则的动作是 SCMP_ACT_LOG（放行并记录）而不是 ERRNO');
      return sound(`explicitDeny=${explicitDeny}：显式拒绝规则的动作是 SCMP_ACT_ERRNO`);
    case 'P-PROFILE-ENFORCED':
      if (scope === 'opt-in') return unsound('scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined）');
      return sound('scope=enforced：每个容器都被强制挂上过滤器');
    default:
      throw new Error(`未登记的结构证明义务：${spec.id}`);
  }
}

export function provePolicy(policy) {
  const opaque = opaqueDials(policy);
  const obligations = [];
  for (const name of opaque) {
    obligations.push({
      id: `OPAQUE-${name}`,
      claim: `dial ${name} 的取值不在模型内（opaque）`,
      status: 'unproven',
      detail: `${name} 标为 opaque：该处行为无法从策略文本判读`,
    });
  }
  for (const spec of OBLIGATION_SPECS) {
    const own = spec.dependsOn[0];
    if (opaque.includes(own)) {
      obligations.push({
        id: spec.id,
        claim: spec.claim,
        status: 'unproven',
        detail: `${own} 标为 opaque：该义务无法证明`,
      });
      continue;
    }
    const r = evaluateObligation(spec, policy);
    obligations.push({ id: spec.id, claim: spec.claim, status: r.status, detail: r.detail });
  }
  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
