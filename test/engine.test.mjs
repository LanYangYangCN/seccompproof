import test from 'node:test';
import assert from 'node:assert/strict';
import {
  REQUEST_KEYS, PROGRAM_KEYS, RULE_KEYS, ARG_KEYS, SCOPES,
  normalizeRequest, validateProgram, ruleMatches, invoke, decisionLabel,
} from '../src/engine.mjs';
import { ManifestError, ScenarioError } from '../src/errors.mjs';
import {
  ALLOW, ERRNO, KILL, LOG, NS_MASK, CLONE_NEWUSER, SAFE_ALLOWLIST, HIGH_RISK, EXPLICIT_DENY,
} from '../src/seccomp.mjs';
import { renderProfile } from '../src/render.mjs';
import { validatePolicy, setDial } from '../src/policy.mjs';

const MIN = { schema: 'seccompproof.policy.v1', name: 'p' };
const strictProgram = () => renderProfile(validatePolicy(MIN));
const optInProgram = () => renderProfile(setDial(validatePolicy(MIN), 'scope', 'opt-in'));
const base = () => ({
  defaultAction: ERRNO, defaultErrnoRet: 1, architectures: ['SCMP_ARCH_X86_64'], syscalls: [],
  attachment: { scope: 'enforced' },
});
const withRules = (rules, patch = {}) => ({ ...base(), ...patch, syscalls: rules });
const masked = (mask) => ({ index: 0, value: mask, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' });
const cmp = (op, value, valueTwo = 0, index = 0) => ({ index, value, valueTwo, op });

test('engine：normalizeRequest 校验字段并拒绝不合法请求', () => {
  const bad = [
    [null, '系统调用请求必须是 JSON 对象'],
    [[], '系统调用请求必须是 JSON 对象'],
    ['kcmp', '系统调用请求必须是 JSON 对象'],
    [{ name: 'kcmp', extra: 1 }, '系统调用请求里不认识的字段：extra'],
    [{}, '系统调用请求的 name 必须是非空字符串'],
    [{ name: '' }, '系统调用请求的 name 必须是非空字符串'],
    [{ name: 1 }, '系统调用请求的 name 必须是非空字符串'],
    [{ name: 'kcmp', arch: 'arm64' }, '系统调用请求的 arch 必须是 x86_64 / x86 / x32（收到 "arm64"）'],
    [{ name: 'kcmp', arch: 1 }, '系统调用请求的 arch 必须是 x86_64 / x86 / x32（收到 1）'],
    [{ name: 'kcmp', arch: null }, '系统调用请求的 arch 必须是 x86_64 / x86 / x32（收到 null）'],
    [{ name: 'kcmp', args: 'x' }, '系统调用请求的 args 必须是数组'],
    [{ name: 'kcmp', args: [1, 2, 3, 4, 5, 6, 7] }, '系统调用请求的 args 最多 6 项'],
    [{ name: 'kcmp', args: [-1] }, '系统调用请求的 args 每一项都必须是 uint32（0..4294967295）'],
    [{ name: 'kcmp', args: [1.5] }, '系统调用请求的 args 每一项都必须是 uint32（0..4294967295）'],
    [{ name: 'kcmp', args: ['1'] }, '系统调用请求的 args 每一项都必须是 uint32（0..4294967295）'],
    [{ name: 'kcmp', args: [4294967296] }, '系统调用请求的 args 每一项都必须是 uint32（0..4294967295）'],
    [{ name: 'kcmp', seccompAttached: 'yes' }, '系统调用请求的 seccompAttached 必须是布尔值'],
    [{ name: 'kcmp', seccompAttached: 0 }, '系统调用请求的 seccompAttached 必须是布尔值'],
    [{ name: 'kcmp', seccompAttached: null }, '系统调用请求的 seccompAttached 必须是布尔值'],
  ];
  for (const [raw, message] of bad) {
    assert.throws(() => normalizeRequest(raw),
      (e) => e instanceof ScenarioError && e.message === message, JSON.stringify(raw));
  }
});

test('engine：normalizeRequest 归一默认值（arch=x86_64、args=[]、seccompAttached=true）', () => {
  assert.deepEqual(REQUEST_KEYS, ['arch', 'name', 'args', 'seccompAttached']);
  const r = normalizeRequest({ name: 'kcmp' });
  assert.deepEqual(r, { arch: 'x86_64', name: 'kcmp', args: [], seccompAttached: true });
  assert.deepEqual(Object.keys(r), ['arch', 'name', 'args', 'seccompAttached']);
  // 全部显式给出时原样保留（args 复制一份）
  const raw = { arch: 'x32', name: 'ptrace', args: [0, 0xffffffff], seccompAttached: false };
  const full = normalizeRequest(raw);
  assert.deepEqual(full, { arch: 'x32', name: 'ptrace', args: [0, 4294967295], seccompAttached: false });
  assert.notEqual(full.args, raw.args);
  full.args.push(1);
  assert.equal(raw.args.length, 2);
  // 6 个参数允许
  assert.equal(normalizeRequest({ name: 'x', args: [0, 1, 2, 3, 4, 5] }).args.length, 6);
  // arch 显式 x86 / seccompAttached 显式 true
  assert.equal(normalizeRequest({ name: 'x', arch: 'x86' }).arch, 'x86');
  assert.equal(normalizeRequest({ name: 'x', seccompAttached: true }).seccompAttached, true);
  assert.equal(normalizeRequest({ name: 'x', args: [] }).args.length, 0);
});

test('engine：validateProgram 接受合法程序并拒绝非法结构', () => {
  assert.deepEqual(PROGRAM_KEYS, ['defaultAction', 'defaultErrnoRet', 'architectures', 'syscalls', 'attachment']);
  assert.deepEqual(RULE_KEYS, ['names', 'action', 'args']);
  assert.deepEqual(ARG_KEYS, ['index', 'value', 'valueTwo', 'op']);
  assert.deepEqual(SCOPES, ['enforced', 'opt-in']);
  // 合法：渲染器产出的程序、空 syscalls、带 args 的规则
  const prog = strictProgram();
  assert.equal(validateProgram(prog), prog);
  assert.deepEqual(validateProgram(base()), base());
  const okRule = { names: ['clone'], action: ALLOW, args: [masked(NS_MASK)] };
  assert.equal(validateProgram(withRules([okRule])).syscalls.length, 1);
  const valid = () => ({
    defaultAction: ERRNO, defaultErrnoRet: 1, architectures: ['SCMP_ARCH_X86_64'], syscalls: [],
    attachment: { scope: 'enforced' },
  });
  const cases = [
    [null, 'seccomp profile 必须是 JSON 对象'],
    [[], 'seccomp profile 必须是 JSON 对象'],
    [{ ...valid(), extra: 1 }, 'seccomp profile 里不认识的字段：extra'],
    [(() => { const p = valid(); delete p.defaultErrnoRet; return p; })(), 'seccomp profile 缺少字段：defaultErrnoRet'],
    [(() => { const p = valid(); delete p.attachment; return p; })(), 'seccomp profile 缺少字段：attachment'],
    [{ ...valid(), defaultAction: 'SCMP_ACT_TRAP' }, 'seccomp profile 的 defaultAction 必须是 SCMP_ACT_ALLOW / SCMP_ACT_ERRNO / SCMP_ACT_KILL_PROCESS / SCMP_ACT_LOG'],
    [{ ...valid(), defaultErrnoRet: 'x' }, 'seccomp profile 的 defaultErrnoRet 必须是 uint32'],
    [{ ...valid(), defaultErrnoRet: -1 }, 'seccomp profile 的 defaultErrnoRet 必须是 uint32'],
    [{ ...valid(), architectures: [] }, 'seccomp profile 的 architectures 必须是非空数组'],
    [{ ...valid(), architectures: 'SCMP_ARCH_X86_64' }, 'seccomp profile 的 architectures 必须是非空数组'],
    [{ ...valid(), architectures: ['x86_64'] }, 'seccomp profile 的 architectures 含未知架构："x86_64"'],
    [{ ...valid(), architectures: ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86_64'] }, 'seccomp profile 的 architectures 出现重复项：SCMP_ARCH_X86_64'],
    [{ ...valid(), syscalls: 'x' }, 'seccomp profile 的 syscalls 必须是数组'],
    [withRules([null]), 'syscalls[0] 必须是 JSON 对象'],
    [withRules([{ names: ['read'], action: ALLOW, extra: 1 }]), 'syscalls[0] 里不认识的字段：extra'],
    [withRules([{ names: [], action: ALLOW }]), 'syscalls[0] 的 names 必须是非空字符串数组'],
    [withRules([{ names: ['read', ''], action: ALLOW }]), 'syscalls[0] 的 names 必须是非空字符串数组'],
    [withRules([{ names: ['read', 'read'], action: ALLOW }]), 'syscalls[0] 的 names 出现重复项：read'],
    [withRules([{ names: ['read'], action: 'SCMP_ACT_NOPE' }]), 'syscalls[0] 的 action 不合法："SCMP_ACT_NOPE"'],
    [withRules([{ names: ['read'], action: ALLOW, args: 'x' }]), 'syscalls[0] 的 args 必须是数组'],
    [withRules([{ names: ['read'], action: ALLOW, args: [null] }]), 'syscalls[0].args[0] 必须是 JSON 对象'],
    [withRules([{ names: ['read'], action: ALLOW, args: [{ ...masked(1), extra: 1 }] }]), 'syscalls[0].args[0] 里不认识的字段：extra'],
    [withRules([{ names: ['read'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 1, 0, 6)] }]), 'syscalls[0].args[0] 的 index 必须是 0..5 的整数'],
    [withRules([{ names: ['read'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 1, 0, -1)] }]), 'syscalls[0].args[0] 的 index 必须是 0..5 的整数'],
    [withRules([{ names: ['read'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 1, 0, 1.5)] }]), 'syscalls[0].args[0] 的 index 必须是 0..5 的整数'],
    [withRules([{ names: ['read'], action: ALLOW, args: [{ ...cmp('SCMP_CMP_EQ', 1), value: -1 }] }]), 'syscalls[0].args[0] 的 value 必须是 uint32'],
    [withRules([{ names: ['read'], action: ALLOW, args: [{ ...cmp('SCMP_CMP_EQ', 1), valueTwo: 'x' }] }]), 'syscalls[0].args[0] 的 valueTwo 必须是 uint32'],
    [withRules([{ names: ['read'], action: ALLOW, args: [cmp('SCMP_CMP_BOGUS', 1)] }]), 'syscalls[0].args[0] 的 op 不合法："SCMP_CMP_BOGUS"'],
    [withRules([{ names: ['read'], action: ALLOW }, { names: ['write'], action: ERRNO }], { attachment: null }), 'seccomp profile 的 attachment 必须是 JSON 对象'],
    [{ ...valid(), attachment: { scope: 'enforced', extra: 1 } }, 'attachment 里不认识的字段：extra'],
    [{ ...valid(), attachment: {} }, 'attachment.scope 必须是 enforced / opt-in（收到 undefined）'],
    [{ ...valid(), attachment: { scope: 'always' } }, 'attachment.scope 必须是 enforced / opt-in（收到 "always"）'],
  ];
  for (const [program, message] of cases) {
    assert.throws(() => validateProgram(program),
      (e) => e instanceof ManifestError && e.message === message, JSON.stringify(program));
  }
});

test('engine：ruleMatches 名字与全部参数条件都成立才命中', () => {
  const cloneRule = { names: ['clone'], action: ALLOW, args: [masked(NS_MASK)] };
  assert.equal(ruleMatches(cloneRule, normalizeRequest({ name: 'clone', args: [CLONE_NEWUSER] })), false);
  assert.equal(ruleMatches(cloneRule, normalizeRequest({ name: 'clone' })), true);
  assert.equal(ruleMatches(cloneRule, normalizeRequest({ name: 'clone', args: [0] })), true);
  assert.equal(ruleMatches(cloneRule, normalizeRequest({ name: 'clone', args: [1] })), true);
  assert.equal(ruleMatches(cloneRule, normalizeRequest({ name: 'read' })), false);
  const personalityRule = { names: ['personality'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 0)] };
  assert.equal(ruleMatches(personalityRule, normalizeRequest({ name: 'personality', args: [0] })), true);
  assert.equal(ruleMatches(personalityRule, normalizeRequest({ name: 'personality' })), true);
  assert.equal(ruleMatches(personalityRule, normalizeRequest({ name: 'personality', args: [8] })), false);
  // 多个参数条件必须全部成立（缺省参数按 0 处理）
  const multi = { names: ['x'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 0), cmp('SCMP_CMP_GT', 5, 0, 1)] };
  assert.equal(ruleMatches(multi, normalizeRequest({ name: 'x', args: [0, 6] })), true);
  assert.equal(ruleMatches(multi, normalizeRequest({ name: 'x', args: [0, 5] })), false);
  assert.equal(ruleMatches(multi, normalizeRequest({ name: 'x', args: [0] })), false);
  assert.equal(ruleMatches(multi, normalizeRequest({ name: 'x', args: [1, 6] })), false);
  // 无 args 条件：名字命中即匹配（任意参数）
  const plain = { names: ['read', 'write'], action: ALLOW };
  assert.equal(ruleMatches(plain, normalizeRequest({ name: 'write', args: [9, 9] })), true);
  assert.equal(ruleMatches(plain, normalizeRequest({ name: 'close' })), false);
  // 条件在非 0 下标上
  const second = { names: ['y'], action: ALLOW, args: [cmp('SCMP_CMP_EQ', 7, 0, 1)] };
  assert.equal(ruleMatches(second, normalizeRequest({ name: 'y', args: [0, 7] })), true);
  assert.equal(ruleMatches(second, normalizeRequest({ name: 'y', args: [7] })), false);
});

test('engine：invoke 默认严格策略 —— SAFE 放行、clone 带 NEWUSER 拦截、personality(8) 拦截、ptrace 拦截', () => {
  const program = strictProgram();
  const read = invoke(program, { name: 'read' });
  assert.equal(read.allowed, true);
  assert.equal(read.deciding, 'rule-1');
  assert.equal(read.ruleIndex, 0);
  assert.equal(read.action, ALLOW);
  assert.deepEqual(read.rule, { names: [...SAFE_ALLOWLIST], action: ALLOW });
  assert.equal(read.rulesEvaluated, 4);
  assert.equal(read.rulesTotal, 4);
  assert.equal(read.mode, 'allowlist');
  assert.equal(read.attached, true);
  assert.equal(read.archCovered, true);
  assert.equal(read.defaultAction, ERRNO);

  const cloneNs = invoke(program, { name: 'clone', args: [CLONE_NEWUSER] });
  assert.equal(cloneNs.allowed, false);
  assert.equal(cloneNs.deciding, 'default');
  assert.equal(cloneNs.ruleIndex, null);
  assert.equal(cloneNs.rule, null);
  assert.equal(cloneNs.action, ERRNO);
  assert.equal(cloneNs.rulesEvaluated, 4);

  const clone0 = invoke(program, { name: 'clone', args: [0] });
  assert.equal(clone0.allowed, true);
  assert.equal(clone0.deciding, 'rule-2');
  assert.equal(clone0.ruleIndex, 1);
  assert.equal(clone0.action, ALLOW);
  assert.equal(invoke(program, { name: 'clone' }).allowed, true);

  const pers8 = invoke(program, { name: 'personality', args: [8] });
  assert.equal(pers8.allowed, false);
  assert.equal(pers8.deciding, 'default');
  assert.equal(pers8.action, ERRNO);
  const pers0 = invoke(program, { name: 'personality', args: [0] });
  assert.equal(pers0.allowed, true);
  assert.equal(pers0.deciding, 'rule-3');
  assert.equal(pers0.ruleIndex, 2);
  assert.equal(invoke(program, { name: 'personality' }).allowed, true);

  const ptrace = invoke(program, { name: 'ptrace' });
  assert.equal(ptrace.allowed, false);
  assert.equal(ptrace.deciding, 'rule-4');
  assert.equal(ptrace.ruleIndex, 3);
  assert.equal(ptrace.action, ERRNO);
  assert.deepEqual(ptrace.rule, { names: [...EXPLICIT_DENY], action: ERRNO });

  for (const name of ['keyctl', 'kcmp', 'io_uring_setup', 'mount']) {
    const r = invoke(program, { name });
    if (name === 'mount') {
      // mount 在 EXPLICIT_DENY 里，命中第 4 条拒绝规则
      assert.equal(r.deciding, 'rule-4', name);
      assert.equal(r.allowed, false, name);
    } else {
      assert.equal(r.deciding, 'default', name);
      assert.equal(r.allowed, false, name);
      assert.equal(r.action, ERRNO, name);
    }
  }
});

test('engine：invoke last-match-wins（后一条匹配的规则生效）', () => {
  const allowThenDeny = withRules([
    { names: ['read'], action: ALLOW },
    { names: ['read'], action: ERRNO },
  ]);
  const a = invoke(allowThenDeny, { name: 'read' });
  assert.equal(a.allowed, false);
  assert.equal(a.deciding, 'rule-2');
  assert.equal(a.ruleIndex, 1);
  assert.equal(a.action, ERRNO);
  assert.equal(a.rulesEvaluated, 2);
  const denyThenAllow = withRules([
    { names: ['read'], action: ERRNO },
    { names: ['read'], action: ALLOW },
  ]);
  const b = invoke(denyThenAllow, { name: 'read' });
  assert.equal(b.allowed, true);
  assert.equal(b.deciding, 'rule-2');
  assert.equal(b.ruleIndex, 1);
  assert.equal(b.action, ALLOW);
  // 三条都匹配：第三条生效
  const three = withRules([
    { names: ['read'], action: ALLOW },
    { names: ['read'], action: LOG },
    { names: ['read'], action: ERRNO },
  ]);
  const c = invoke(three, { name: 'read' });
  assert.equal(c.deciding, 'rule-3');
  assert.equal(c.ruleIndex, 2);
  assert.equal(c.allowed, false);
  // 中间规则不匹配时不影响最后匹配
  const skip = withRules([
    { names: ['read'], action: ALLOW },
    { names: ['write'], action: ERRNO },
    { names: ['read'], action: LOG },
  ]);
  const d = invoke(skip, { name: 'read' });
  assert.equal(d.deciding, 'rule-3');
  assert.equal(d.action, LOG);
  assert.equal(d.allowed, true);
});

test('engine：invoke 未命中规则回落到默认动作（allow / log 放行，errno / kill 拦截）', () => {
  const cases = [
    [ALLOW, true, 'blacklist'],
    [LOG, true, 'blacklist'],
    [ERRNO, false, 'allowlist'],
    [KILL, false, 'allowlist'],
  ];
  for (const [defaultAction, allowed, mode] of cases) {
    const r = invoke(withRules([], { defaultAction }), { name: 'kcmp' });
    assert.equal(r.allowed, allowed, defaultAction);
    assert.equal(r.action, defaultAction, defaultAction);
    assert.equal(r.deciding, 'default', defaultAction);
    assert.equal(r.ruleIndex, null, defaultAction);
    assert.equal(r.rule, null, defaultAction);
    assert.equal(r.mode, mode, defaultAction);
    assert.equal(r.defaultAction, defaultAction, defaultAction);
    assert.equal(r.rulesEvaluated, 0, defaultAction);
    assert.equal(r.rulesTotal, 0, defaultAction);
    // 有一条不匹配的规则时 rulesEvaluated 计 1
    const r2 = invoke(withRules([{ names: ['read'], action: ALLOW }], { defaultAction }), { name: 'kcmp' });
    assert.equal(r2.rulesEvaluated, 1, defaultAction);
    assert.equal(r2.deciding, 'default', defaultAction);
    assert.equal(r2.allowed, allowed, defaultAction);
  }
});

test('engine：invoke 架构未覆盖回落到默认动作，rulesEvaluated=0', () => {
  const black = withRules([{ names: ['ptrace'], action: ERRNO }], { defaultAction: ALLOW });
  for (const arch of ['x86', 'x32']) {
    const r = invoke(black, { arch, name: 'ptrace' });
    assert.equal(r.archCovered, false, arch);
    assert.equal(r.deciding, 'default', arch);
    assert.equal(r.allowed, true, arch);
    assert.equal(r.action, ALLOW, arch);
    assert.equal(r.rule, null, arch);
    assert.equal(r.ruleIndex, null, arch);
    assert.equal(r.rulesEvaluated, 0, arch);
    assert.equal(r.rulesTotal, 1, arch);
    assert.equal(r.mode, 'blacklist', arch);
    assert.equal(r.request.arch, arch);
  }
  // 覆盖的架构照常逐条求值
  const native = invoke(black, { arch: 'x86_64', name: 'ptrace' });
  assert.equal(native.archCovered, true);
  assert.equal(native.deciding, 'rule-1');
  assert.equal(native.allowed, false);
  assert.equal(native.action, ERRNO);
  assert.equal(native.rulesEvaluated, 1);
  // 白名单模式（默认拒绝）下未覆盖架构回落到 ERRNO
  const white = withRules([{ names: ['ptrace'], action: ALLOW }], { defaultAction: ERRNO });
  const w = invoke(white, { arch: 'x32', name: 'ptrace' });
  assert.equal(w.archCovered, false);
  assert.equal(w.deciding, 'default');
  assert.equal(w.allowed, false);
  assert.equal(w.action, ERRNO);
  assert.equal(w.rulesEvaluated, 0);
});

test('engine：invoke scope=opt-in 且 seccompAttached=false → unconfined 放行', () => {
  const program = optInProgram();
  const r = invoke(program, { name: 'ptrace', seccompAttached: false });
  assert.equal(r.attached, false);
  assert.equal(r.deciding, 'unconfined');
  assert.equal(r.allowed, true);
  assert.equal(r.action, ALLOW);
  assert.equal(r.rule, null);
  assert.equal(r.ruleIndex, null);
  assert.equal(r.rulesEvaluated, 0);
  assert.equal(r.rulesTotal, 4);
  assert.equal(r.archCovered, true);
  assert.equal(r.mode, 'allowlist');
  assert.equal(r.defaultAction, ERRNO);
  assert.equal(r.request.seccompAttached, false);
  // 其他调用同样 unconfined
  const k = invoke(program, { name: 'kcmp', seccompAttached: false });
  assert.equal(k.deciding, 'unconfined');
  assert.equal(k.allowed, true);
  // opt-in 但请求声明已挂载：正常求值
  const attached = invoke(program, { name: 'ptrace', seccompAttached: true });
  assert.equal(attached.attached, true);
  assert.equal(attached.deciding, 'rule-4');
  assert.equal(attached.allowed, false);
  assert.equal(attached.action, ERRNO);
  // 缺省 seccompAttached 视为已挂载
  assert.equal(invoke(program, { name: 'ptrace' }).deciding, 'rule-4');
  // 挂载检查先于架构检查：未覆盖架构 + 未挂载 → unconfined
  const custom = withRules([], { defaultAction: ERRNO, attachment: { scope: 'opt-in' } });
  const u = invoke(custom, { arch: 'x32', name: 'ptrace', seccompAttached: false });
  assert.equal(u.deciding, 'unconfined');
  assert.equal(u.allowed, true);
  assert.equal(u.action, ALLOW);
  assert.equal(u.archCovered, false);
  assert.equal(u.attached, false);
  assert.equal(u.rulesEvaluated, 0);
});

test('engine：invoke scope=enforced 忽略 seccompAttached=false', () => {
  const program = strictProgram();
  const ptrace = invoke(program, { name: 'ptrace', seccompAttached: false });
  assert.equal(ptrace.attached, true);
  assert.equal(ptrace.request.seccompAttached, false);
  assert.equal(ptrace.deciding, 'rule-4');
  assert.equal(ptrace.allowed, false);
  assert.equal(ptrace.action, ERRNO);
  assert.equal(ptrace.rulesEvaluated, 4);
  const read = invoke(program, { name: 'read', seccompAttached: false });
  assert.equal(read.attached, true);
  assert.equal(read.deciding, 'rule-1');
  assert.equal(read.allowed, true);
});

test('engine：invoke 按 SCMP_ACT_LOG 判放行、按 ERRNO / KILL 判拦截', () => {
  const program = withRules([
    { names: ['ptrace'], action: LOG },
    { names: ['mount'], action: KILL },
    { names: ['bpf'], action: ERRNO },
    { names: ['read'], action: ALLOW },
  ]);
  const log = invoke(program, { name: 'ptrace' });
  assert.equal(log.allowed, true);
  assert.equal(log.action, LOG);
  assert.equal(log.deciding, 'rule-1');
  const kill = invoke(program, { name: 'mount' });
  assert.equal(kill.allowed, false);
  assert.equal(kill.action, KILL);
  assert.equal(kill.deciding, 'rule-2');
  const errno = invoke(program, { name: 'bpf' });
  assert.equal(errno.allowed, false);
  assert.equal(errno.action, ERRNO);
  assert.equal(errno.deciding, 'rule-3');
  const allow = invoke(program, { name: 'read' });
  assert.equal(allow.allowed, true);
  assert.equal(allow.action, ALLOW);
  assert.equal(allow.deciding, 'rule-4');
  // 默认动作是 LOG 时未命中规则也放行
  const defaultLog = invoke(withRules([], { defaultAction: LOG }), { name: 'kcmp' });
  assert.equal(defaultLog.allowed, true);
  assert.equal(defaultLog.action, LOG);
  assert.equal(defaultLog.deciding, 'default');
});

test('engine：invoke 返回字段与键序固定', () => {
  const program = strictProgram();
  const keys = ['request', 'mode', 'attached', 'archCovered', 'defaultAction', 'rulesTotal', 'rulesEvaluated', 'allowed', 'deciding', 'ruleIndex', 'rule', 'action'];
  for (const raw of [{ name: 'read' }, { name: 'ptrace' }, { name: 'kcmp' }]) {
    const r = invoke(program, raw);
    assert.deepEqual(Object.keys(r), keys);
    assert.deepEqual(Object.keys(r.request), ['arch', 'name', 'args', 'seccompAttached']);
  }
  const unconfined = invoke(optInProgram(), { name: 'ptrace', seccompAttached: false });
  assert.deepEqual(Object.keys(unconfined), keys);
  // validateProgram 先于 normalizeRequest：程序不合法时抛 ManifestError，即使请求也不合法
  assert.throws(() => invoke(null, null), ManifestError);
  assert.throws(() => invoke(program, null), ScenarioError);
  assert.throws(() => invoke({ ...base(), syscalls: 'x' }, { name: 'read' }), ManifestError);
  // 返回的 rule 是程序里的那条规则对象（不复制）
  const r = invoke(program, { name: 'ptrace' });
  assert.equal(r.rule, program.syscalls[3]);
});

test('engine：decisionLabel 四种文案契约', () => {
  assert.equal(decisionLabel({ deciding: 'unconfined', allowed: true }),
    '放行｜容器未挂载 seccomp 过滤器（unconfined）');
  const program = strictProgram();
  assert.equal(decisionLabel(invoke(program, { name: 'read' })),
    '放行｜命中第 1 条规则（read, write 等 84 个 → SCMP_ACT_ALLOW）');
  assert.equal(decisionLabel(invoke(program, { name: 'ptrace' })),
    '拦截｜命中第 4 条规则（ptrace, unshare 等 4 个 → SCMP_ACT_ERRNO）');
  assert.equal(decisionLabel(invoke(program, { name: 'clone', args: [0] })),
    '放行｜命中第 2 条规则（clone → SCMP_ACT_ALLOW）');
  assert.equal(decisionLabel(invoke(program, { name: 'kcmp' })),
    '拦截｜未命中任何规则，回落到默认动作 SCMP_ACT_ERRNO');
  const black = withRules([], { defaultAction: ALLOW, architectures: ['SCMP_ARCH_X86_64'] });
  assert.equal(decisionLabel(invoke(black, { arch: 'x32', name: 'ptrace' })),
    '放行｜架构 x32 未被 architectures 覆盖，回落到默认动作 SCMP_ACT_ALLOW');
  const white = withRules([], { defaultAction: ERRNO, architectures: ['SCMP_ARCH_X86_64'] });
  assert.equal(decisionLabel(invoke(white, { arch: 'x86', name: 'ptrace' })),
    '拦截｜架构 x86 未被 architectures 覆盖，回落到默认动作 SCMP_ACT_ERRNO');
  const log = withRules([{ names: ['ptrace'], action: LOG }]);
  assert.equal(decisionLabel(invoke(log, { name: 'ptrace' })),
    '放行｜命中第 1 条规则（ptrace → SCMP_ACT_LOG）');
  // 直接构造的观测对象：ruleIndex 为 0 基下标，展示时 +1
  assert.equal(decisionLabel({ deciding: 'rule-5', allowed: true, rule: { names: ['x'] }, action: ALLOW, ruleIndex: 4 }),
    '放行｜命中第 5 条规则（x → SCMP_ACT_ALLOW）');
  assert.equal(decisionLabel({ deciding: 'rule-1', allowed: false, rule: { names: ['a', 'b', 'c', 'd'] }, action: ERRNO, ruleIndex: 0 }),
    '拦截｜命中第 1 条规则（a, b 等 4 个 → SCMP_ACT_ERRNO）');
});
