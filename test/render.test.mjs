import test from 'node:test';
import assert from 'node:assert/strict';
import { renderProfile, renderedRuleCount, renderedArchCount } from '../src/render.mjs';
import { validatePolicy, setDial, clonePolicy } from '../src/policy.mjs';
import {
  SAFE_ALLOWLIST, HIGH_RISK, EXPLICIT_DENY, IO_URING, ALLOW, ERRNO, KILL, LOG,
  NS_MASK, NS_MASK_WITHOUT_USER,
} from '../src/seccomp.mjs';

const MIN = { schema: 'seccompproof.policy.v1', name: 'p' };
const withDial = (name, value) => renderProfile(setDial(validatePolicy(MIN), name, value));
const masked = (mask) => ({ index: 0, value: mask, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' });
const eq0 = { index: 0, value: 0, valueTwo: 0, op: 'SCMP_CMP_EQ' };

test('render：默认严格策略渲染 —— 4 条允许规则 + 1 条显式拒绝，默认动作 ERRNO、3 个架构', () => {
  const program = renderProfile(validatePolicy(MIN));
  assert.deepEqual(Object.keys(program), ['defaultAction', 'defaultErrnoRet', 'architectures', 'syscalls', 'attachment']);
  assert.equal(program.defaultAction, 'SCMP_ACT_ERRNO');
  assert.equal(program.defaultErrnoRet, 1);
  assert.deepEqual(program.architectures, ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32']);
  // 默认严格策略：SAFE_ALLOWLIST → clone（掩码）→ personality（arg0=0）→ 显式拒绝，共 4 条
  assert.equal(program.syscalls.length, 4);
  assert.deepEqual(program.syscalls[0], { names: [...SAFE_ALLOWLIST], action: 'SCMP_ACT_ALLOW' });
  assert.deepEqual(program.syscalls[1], { names: ['clone'], action: 'SCMP_ACT_ALLOW', args: [masked(NS_MASK)] });
  assert.deepEqual(program.syscalls[2], { names: ['personality'], action: 'SCMP_ACT_ALLOW', args: [eq0] });
  assert.deepEqual(program.syscalls[3], { names: ['ptrace', 'unshare', 'bpf', 'mount'], action: 'SCMP_ACT_ERRNO' });
  assert.equal('args' in program.syscalls[3], false);
  assert.equal('args' in program.syscalls[0], false);
  assert.deepEqual(program.attachment, { scope: 'enforced' });
  assert.deepEqual(Object.keys(program.syscalls[1]), ['names', 'action', 'args']);
  assert.deepEqual(Object.keys(program.syscalls[1].args[0]), ['index', 'value', 'valueTwo', 'op']);
});

test('render：defaultAction 四值映射到动作常量，defaultErrnoRet 恒为 1', () => {
  assert.equal(withDial('defaultAction', 'errno').defaultAction, ERRNO);
  assert.equal(withDial('defaultAction', 'kill').defaultAction, KILL);
  assert.equal(withDial('defaultAction', 'allow').defaultAction, ALLOW);
  assert.equal(withDial('defaultAction', 'log').defaultAction, LOG);
  for (const v of ['errno', 'kill', 'allow', 'log']) {
    assert.equal(withDial('defaultAction', v).defaultErrnoRet, 1, v);
  }
});

test('render：compatArch 三值映射到 architectures', () => {
  assert.deepEqual(withDial('compatArch', 'complete').architectures, ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32']);
  assert.deepEqual(withDial('compatArch', 'no-x32').architectures, ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86']);
  assert.deepEqual(withDial('compatArch', 'native-only').architectures, ['SCMP_ARCH_X86_64']);
});

test('render：argFilters 四值映射到 clone / personality 参数条件', () => {
  const r = (v) => withDial('argFilters', v).syscalls;
  // masked：clone 掩码含 NEWUSER，personality 限定 0
  assert.deepEqual(r('masked')[1], { names: ['clone'], action: ALLOW, args: [masked(NS_MASK)] });
  assert.deepEqual(r('masked')[2], { names: ['personality'], action: ALLOW, args: [eq0] });
  // user-ns-open：clone 掩码排除 NEWUSER，personality 仍限定 0
  assert.deepEqual(r('user-ns-open')[1], { names: ['clone'], action: ALLOW, args: [masked(NS_MASK_WITHOUT_USER)] });
  assert.deepEqual(r('user-ns-open')[2], { names: ['personality'], action: ALLOW, args: [eq0] });
  // personality-open：clone 掩码含 NEWUSER，personality 无参数条件
  assert.deepEqual(r('personality-open')[1], { names: ['clone'], action: ALLOW, args: [masked(NS_MASK)] });
  assert.deepEqual(r('personality-open')[2], { names: ['personality'], action: ALLOW });
  assert.equal('args' in r('personality-open')[2], false);
  // unfiltered：两条规则都没有参数条件
  assert.deepEqual(r('unfiltered')[1], { names: ['clone'], action: ALLOW });
  assert.deepEqual(r('unfiltered')[2], { names: ['personality'], action: ALLOW });
  assert.equal('args' in r('unfiltered')[1], false);
  // 无论 argFilters 如何，显式拒绝规则都在最后（默认 after-allow）
  for (const v of ['masked', 'user-ns-open', 'personality-open', 'unfiltered']) {
    assert.deepEqual(r(v)[3], { names: EXPLICIT_DENY, action: ERRNO }, v);
  }
});

test('render：highRisk=allowed 追加 HIGH_RISK 允许规则，ioUring=allowed 追加 IO_URING 允许规则', () => {
  const d = withDial('highRisk', 'denied');
  assert.equal(d.syscalls.length, 4);
  const h = withDial('highRisk', 'allowed');
  assert.equal(h.syscalls.length, 5);
  assert.deepEqual(h.syscalls[3], { names: [...HIGH_RISK], action: ALLOW });
  assert.deepEqual(h.syscalls[4], { names: EXPLICIT_DENY, action: ERRNO });
  const i = withDial('ioUring', 'allowed');
  assert.equal(i.syscalls.length, 5);
  assert.deepEqual(i.syscalls[3], { names: [...IO_URING], action: ALLOW });
  assert.deepEqual(i.syscalls[4], { names: EXPLICIT_DENY, action: ERRNO });
  const both = renderProfile(setDial(setDial(validatePolicy(MIN), 'highRisk', 'allowed'), 'ioUring', 'allowed'));
  assert.equal(both.syscalls.length, 6);
  assert.deepEqual(both.syscalls.map((r) => r.names[0]), ['read', 'clone', 'personality', 'ptrace', 'io_uring_setup', 'ptrace']);
});

test('render：explicitDeny 三值映射到拒绝规则位置与动作', () => {
  const after = withDial('explicitDeny', 'after-allow');
  assert.equal(after.syscalls.length, 4);
  assert.deepEqual(after.syscalls[3], { names: EXPLICIT_DENY, action: ERRNO });
  const before = withDial('explicitDeny', 'before-allow');
  assert.equal(before.syscalls.length, 4);
  assert.deepEqual(before.syscalls[0], { names: EXPLICIT_DENY, action: ERRNO });
  assert.equal(before.syscalls[1].names[0], 'read');
  assert.equal(before.syscalls[2].names[0], 'clone');
  assert.equal(before.syscalls[3].names[0], 'personality');
  const logOnly = withDial('explicitDeny', 'log-only');
  assert.deepEqual(logOnly.syscalls[3], { names: EXPLICIT_DENY, action: LOG });
  // before-allow + highRisk=allowed：拒绝规则在最前，HIGH_RISK 允许规则在后面覆盖它
  const both = renderProfile(setDial(setDial(validatePolicy(MIN), 'explicitDeny', 'before-allow'), 'highRisk', 'allowed'));
  assert.equal(both.syscalls.length, 5);
  assert.deepEqual(both.syscalls[0], { names: EXPLICIT_DENY, action: ERRNO });
  assert.equal(both.syscalls[4].names[0], 'ptrace');
  assert.equal(both.syscalls[4].names.length, 31);
  assert.equal(both.syscalls[4].action, ALLOW);
});

test('render：黑名单模式（allow / log）渲染主拒绝规则，highRisk 与 ioUring 决定覆盖范围', () => {
  const allow = withDial('defaultAction', 'allow');
  assert.equal(allow.defaultAction, ALLOW);
  assert.equal(allow.syscalls.length, 2);
  assert.deepEqual(allow.syscalls[0], { names: [...HIGH_RISK], action: ERRNO });
  assert.deepEqual(allow.syscalls[1], { names: [...IO_URING], action: ERRNO });
  // highRisk=allowed 时主拒绝规则只覆盖 EXPLICIT_DENY
  const allowedHigh = renderProfile(setDial(setDial(validatePolicy(MIN), 'defaultAction', 'allow'), 'highRisk', 'allowed'));
  assert.deepEqual(allowedHigh.syscalls[0], { names: EXPLICIT_DENY, action: ERRNO });
  assert.equal(allowedHigh.syscalls.length, 2);
  // ioUring=allowed 时不再追加 io_uring 拒绝规则
  const allowedIo = renderProfile(setDial(setDial(validatePolicy(MIN), 'defaultAction', 'log'), 'ioUring', 'allowed'));
  assert.equal(allowedIo.defaultAction, LOG);
  assert.equal(allowedIo.syscalls.length, 1);
  assert.deepEqual(allowedIo.syscalls[0], { names: [...HIGH_RISK], action: ERRNO });
  // log-only 时主拒绝规则动作是 LOG（放行并记录），而不是 ERRNO
  const logDeny = renderProfile(setDial(setDial(validatePolicy(MIN), 'defaultAction', 'allow'), 'explicitDeny', 'log-only'));
  assert.deepEqual(logDeny.syscalls[0], { names: [...HIGH_RISK], action: LOG });
  assert.deepEqual(logDeny.syscalls[1], { names: [...IO_URING], action: ERRNO });
  // 黑名单模式不渲染 SAFE_ALLOWLIST / clone / personality
  for (const r of allow.syscalls) assert.notEqual(r.names[0], 'read');
  // before-allow 在黑名单模式不改变规则条数（主拒绝规则恒在最前）
  const before = renderProfile(setDial(setDial(validatePolicy(MIN), 'defaultAction', 'allow'), 'explicitDeny', 'before-allow'));
  assert.equal(before.syscalls.length, 2);
  assert.deepEqual(before.syscalls[0], { names: [...HIGH_RISK], action: ERRNO });
});

test('render：scope 映射到 attachment.scope；opaque 按默认值渲染，不修改策略', () => {
  assert.deepEqual(withDial('scope', 'enforced').attachment, { scope: 'enforced' });
  assert.deepEqual(withDial('scope', 'opt-in').attachment, { scope: 'opt-in' });
  const base = renderProfile(validatePolicy(MIN));
  for (const [name, section, key] of [
    ['defaultAction', 'default', 'defaultAction'], ['highRisk', 'allowlist', 'highRisk'],
    ['argFilters', 'allowlist', 'argFilters'], ['ioUring', 'allowlist', 'ioUring'],
    ['compatArch', 'arch', 'compatArch'], ['explicitDeny', 'ordering', 'explicitDeny'],
    ['scope', 'binding', 'scope'],
  ]) {
    const p = validatePolicy({ ...MIN, [section]: { [key]: 'opaque' } });
    const snapshot = JSON.stringify(p);
    assert.deepEqual(renderProfile(p), base, name);
    assert.equal(JSON.stringify(p), snapshot, name);
    assert.equal(p[section][key], 'opaque', name);
  }
  // 未 opaque 的其他 dial 仍生效
  const mixed = validatePolicy({ ...MIN, allowlist: { highRisk: 'opaque', ioUring: 'allowed' } });
  const prog = renderProfile(mixed);
  assert.equal(prog.syscalls.length, 5);
  assert.equal(prog.syscalls.some((r) => r.names.length === 31), false);
  assert.equal(prog.syscalls[3].names[0], 'io_uring_setup');
  assert.equal(prog.syscalls[4].names[0], 'ptrace');
  // 渲染不修改传入的策略
  const p = validatePolicy(MIN);
  const copy = clonePolicy(p);
  renderProfile(p);
  assert.deepEqual(p, copy);
});

test('render：renderedRuleCount / renderedArchCount 计数', () => {
  const d = renderProfile(validatePolicy(MIN));
  assert.equal(renderedRuleCount(d), 4);
  assert.equal(renderedArchCount(d), 3);
  const allow = withDial('defaultAction', 'allow');
  assert.equal(renderedRuleCount(allow), 2);
  const native = withDial('compatArch', 'native-only');
  assert.equal(renderedArchCount(native), 1);
  const both = renderProfile(setDial(setDial(validatePolicy(MIN), 'highRisk', 'allowed'), 'ioUring', 'allowed'));
  assert.equal(renderedRuleCount(both), 6);
  assert.equal(renderedArchCount(both), 3);
});
