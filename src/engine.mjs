// 确定性求值器：按参考语义对一条具体系统调用请求求值。
//
//   · normalizeRequest 归一 4 个字段：arch（缺省 x86_64）/ name / args（缺省 []，最多 6 个 uint32）/
//     seccompAttached（缺省 true，容器是否真的挂上了过滤器）；
//   · validateProgram 校验渲染出的 OCI seccomp profile 结构（ManifestError）；
//   · 求值顺序：先看过滤器是否挂载（scope=opt-in 且请求 seccompAttached=false → unconfined 直接放行），
//     再看请求架构是否在 architectures 里（不在 → 回落到默认动作），最后按 syscalls 顺序逐条匹配，
//     最后一条匹配的规则生效（last-match-wins）；没有规则匹配即回落到默认动作；
//   · 放行与否只看最终动作：SCMP_ACT_ALLOW / SCMP_ACT_LOG 放行，SCMP_ACT_ERRNO / SCMP_ACT_KILL_PROCESS 拦截。
import {
  ARCH_TO_OCI, ACTIONS, OPS, ALLOW, MAX_ARGS, isPlainObject, isNonEmptyString, isUint32,
  isArch, isOciArch, isAction, isOp, isAllowingAction, argMatches, ruleLabel,
} from './seccomp.mjs';
import { ManifestError, ScenarioError } from './errors.mjs';

export const REQUEST_KEYS = ['arch', 'name', 'args', 'seccompAttached'];
export const PROGRAM_KEYS = ['defaultAction', 'defaultErrnoRet', 'architectures', 'syscalls', 'attachment'];
export const RULE_KEYS = ['names', 'action', 'args'];
export const ARG_KEYS = ['index', 'value', 'valueTwo', 'op'];
export const SCOPES = ['enforced', 'opt-in'];

export function normalizeRequest(raw) {
  if (!isPlainObject(raw)) throw new ScenarioError('系统调用请求必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!REQUEST_KEYS.includes(k)) throw new ScenarioError(`系统调用请求里不认识的字段：${k}`);
  }
  if (!isNonEmptyString(raw.name)) throw new ScenarioError('系统调用请求的 name 必须是非空字符串');
  let arch = 'x86_64';
  if (raw.arch !== undefined) {
    if (!isArch(raw.arch)) {
      throw new ScenarioError(`系统调用请求的 arch 必须是 x86_64 / x86 / x32（收到 ${JSON.stringify(raw.arch)}）`);
    }
    arch = raw.arch;
  }
  let args = [];
  if (raw.args !== undefined) {
    if (!Array.isArray(raw.args)) throw new ScenarioError('系统调用请求的 args 必须是数组');
    if (raw.args.length > MAX_ARGS) throw new ScenarioError(`系统调用请求的 args 最多 ${MAX_ARGS} 项`);
    if (raw.args.some((a) => !isUint32(a))) {
      throw new ScenarioError('系统调用请求的 args 每一项都必须是 uint32（0..4294967295）');
    }
    args = [...raw.args];
  }
  let seccompAttached = true;
  if (raw.seccompAttached !== undefined) {
    if (typeof raw.seccompAttached !== 'boolean') {
      throw new ScenarioError('系统调用请求的 seccompAttached 必须是布尔值');
    }
    seccompAttached = raw.seccompAttached;
  }
  return { arch, name: raw.name, args, seccompAttached };
}

function validateArgSpec(spec, where) {
  if (!isPlainObject(spec)) throw new ManifestError(`${where} 必须是 JSON 对象`);
  for (const k of Object.keys(spec)) {
    if (!ARG_KEYS.includes(k)) throw new ManifestError(`${where} 里不认识的字段：${k}`);
  }
  if (!Number.isInteger(spec.index) || spec.index < 0 || spec.index >= MAX_ARGS) {
    throw new ManifestError(`${where} 的 index 必须是 0..${MAX_ARGS - 1} 的整数`);
  }
  if (!isUint32(spec.value)) throw new ManifestError(`${where} 的 value 必须是 uint32`);
  if (!isUint32(spec.valueTwo)) throw new ManifestError(`${where} 的 valueTwo 必须是 uint32`);
  if (!isOp(spec.op)) throw new ManifestError(`${where} 的 op 不合法：${JSON.stringify(spec.op)}`);
}

export function validateProgram(program) {
  if (!isPlainObject(program)) throw new ManifestError('seccomp profile 必须是 JSON 对象');
  for (const k of Object.keys(program)) {
    if (!PROGRAM_KEYS.includes(k)) throw new ManifestError(`seccomp profile 里不认识的字段：${k}`);
  }
  for (const k of PROGRAM_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(program, k)) {
      throw new ManifestError(`seccomp profile 缺少字段：${k}`);
    }
  }
  if (!isAction(program.defaultAction)) {
    throw new ManifestError(`seccomp profile 的 defaultAction 必须是 ${ACTIONS.join(' / ')}`);
  }
  if (!isUint32(program.defaultErrnoRet)) {
    throw new ManifestError('seccomp profile 的 defaultErrnoRet 必须是 uint32');
  }
  if (!Array.isArray(program.architectures) || program.architectures.length === 0) {
    throw new ManifestError('seccomp profile 的 architectures 必须是非空数组');
  }
  const seenArch = new Set();
  for (const a of program.architectures) {
    if (!isOciArch(a)) throw new ManifestError(`seccomp profile 的 architectures 含未知架构：${JSON.stringify(a)}`);
    if (seenArch.has(a)) throw new ManifestError(`seccomp profile 的 architectures 出现重复项：${a}`);
    seenArch.add(a);
  }
  if (!Array.isArray(program.syscalls)) throw new ManifestError('seccomp profile 的 syscalls 必须是数组');
  program.syscalls.forEach((rule, i) => {
    const where = `syscalls[${i}]`;
    if (!isPlainObject(rule)) throw new ManifestError(`${where} 必须是 JSON 对象`);
    for (const k of Object.keys(rule)) {
      if (!RULE_KEYS.includes(k)) throw new ManifestError(`${where} 里不认识的字段：${k}`);
    }
    if (!Array.isArray(rule.names) || rule.names.length === 0 || rule.names.some((n) => !isNonEmptyString(n))) {
      throw new ManifestError(`${where} 的 names 必须是非空字符串数组`);
    }
    const seenName = new Set();
    for (const n of rule.names) {
      if (seenName.has(n)) throw new ManifestError(`${where} 的 names 出现重复项：${n}`);
      seenName.add(n);
    }
    if (!isAction(rule.action)) throw new ManifestError(`${where} 的 action 不合法：${JSON.stringify(rule.action)}`);
    if (rule.args !== undefined) {
      if (!Array.isArray(rule.args)) throw new ManifestError(`${where} 的 args 必须是数组`);
      rule.args.forEach((spec, j) => validateArgSpec(spec, `${where}.args[${j}]`));
    }
  });
  if (!isPlainObject(program.attachment)) throw new ManifestError('seccomp profile 的 attachment 必须是 JSON 对象');
  for (const k of Object.keys(program.attachment)) {
    if (k !== 'scope') throw new ManifestError(`attachment 里不认识的字段：${k}`);
  }
  if (!SCOPES.includes(program.attachment.scope)) {
    throw new ManifestError(`attachment.scope 必须是 enforced / opt-in（收到 ${JSON.stringify(program.attachment.scope)}）`);
  }
  return program;
}

export function ruleMatches(rule, request) {
  if (!rule.names.includes(request.name)) return false;
  const args = rule.args ?? [];
  for (const spec of args) {
    if (!argMatches(spec, request.args)) return false;
  }
  return true;
}

export function invoke(program, rawRequest) {
  validateProgram(program);
  const request = normalizeRequest(rawRequest);
  const attached = program.attachment.scope === 'enforced' ? true : request.seccompAttached;
  const mode = isAllowingAction(program.defaultAction) ? 'blacklist' : 'allowlist';
  const archCovered = program.architectures.includes(ARCH_TO_OCI[request.arch]);
  const total = program.syscalls.length;
  const base = {
    request,
    mode,
    attached,
    archCovered,
    defaultAction: program.defaultAction,
    rulesTotal: total,
  };
  if (!attached) {
    return {
      ...base,
      rulesEvaluated: 0,
      allowed: true,
      deciding: 'unconfined',
      ruleIndex: null,
      rule: null,
      action: ALLOW,
    };
  }
  if (!archCovered) {
    return {
      ...base,
      rulesEvaluated: 0,
      allowed: isAllowingAction(program.defaultAction),
      deciding: 'default',
      ruleIndex: null,
      rule: null,
      action: program.defaultAction,
    };
  }
  let match = null;
  for (let i = 0; i < program.syscalls.length; i += 1) {
    const rule = program.syscalls[i];
    if (ruleMatches(rule, request)) match = { index: i, rule };
  }
  if (match === null) {
    return {
      ...base,
      rulesEvaluated: total,
      allowed: isAllowingAction(program.defaultAction),
      deciding: 'default',
      ruleIndex: null,
      rule: null,
      action: program.defaultAction,
    };
  }
  return {
    ...base,
    rulesEvaluated: total,
    allowed: isAllowingAction(match.rule.action),
    deciding: `rule-${match.index + 1}`,
    ruleIndex: match.index,
    rule: match.rule,
    action: match.rule.action,
  };
}

export function decisionLabel(res) {
  if (res.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined）';
  const verb = res.allowed ? '放行' : '拦截';
  if (res.rule) return `${verb}｜命中第 ${res.ruleIndex + 1} 条规则（${ruleLabel(res.rule)} → ${res.action}）`;
  if (!res.archCovered) {
    return `${verb}｜架构 ${res.request.arch} 未被 architectures 覆盖，回落到默认动作 ${res.action}`;
  }
  return `${verb}｜未命中任何规则，回落到默认动作 ${res.action}`;
}
