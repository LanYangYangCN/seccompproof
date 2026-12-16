import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ARCHES, ARCH_TO_OCI, OCI_ARCHES, ALLOW, ERRNO, KILL, LOG, ACTIONS, ALLOWING_ACTIONS, DEFAULT_ERRNO_RET, OPS,
  MAX_ARGS, MAX_UINT32, NS_MASK, CLONE_NEWUSER, NS_MASK_WITHOUT_USER, PERSONALITY_ARG, SAFE_ALLOWLIST, HIGH_RISK,
  EXPLICIT_DENY, IO_URING, PROBE_DEFAULT, PROBE_HIGH_RISK, PROBE_IO_URING,
  isPlainObject, isNonEmptyString, isUint32, isArch, isOciArch, isAction, isOp, isAllowingAction,
  argAt, argMatches, ruleLabel, describeSyscall,
} from '../src/seccomp.mjs';

test('seccomp：常量固定（架构映射 / 动作 / 掩码 / 三张系统调用清单）', () => {
  assert.deepEqual(ARCHES, ['x86_64', 'x86', 'x32']);
  assert.deepEqual(ARCH_TO_OCI, {
    x86_64: 'SCMP_ARCH_X86_64', x86: 'SCMP_ARCH_X86', x32: 'SCMP_ARCH_X32',
  });
  assert.deepEqual(OCI_ARCHES, ['SCMP_ARCH_X86_64', 'SCMP_ARCH_X86', 'SCMP_ARCH_X32']);
  assert.equal(ALLOW, 'SCMP_ACT_ALLOW');
  assert.equal(ERRNO, 'SCMP_ACT_ERRNO');
  assert.equal(KILL, 'SCMP_ACT_KILL_PROCESS');
  assert.equal(LOG, 'SCMP_ACT_LOG');
  assert.deepEqual(ACTIONS, [ALLOW, ERRNO, KILL, LOG]);
  assert.deepEqual(ALLOWING_ACTIONS, [ALLOW, LOG]);
  assert.equal(DEFAULT_ERRNO_RET, 1);
  assert.deepEqual(OPS, [
    'SCMP_CMP_EQ', 'SCMP_CMP_NE', 'SCMP_CMP_LT', 'SCMP_CMP_LE',
    'SCMP_CMP_GT', 'SCMP_CMP_GE', 'SCMP_CMP_MASKED_EQ',
  ]);
  assert.equal(MAX_ARGS, 6);
  assert.equal(MAX_UINT32, 0xffffffff);
  assert.equal(NS_MASK, 0x7e020000);
  assert.equal(CLONE_NEWUSER, 0x10000000);
  assert.equal(NS_MASK_WITHOUT_USER, 0x6e020000);
  assert.equal(NS_MASK & CLONE_NEWUSER, CLONE_NEWUSER);
  assert.equal(NS_MASK_WITHOUT_USER & CLONE_NEWUSER, 0);
  assert.equal(PERSONALITY_ARG, 0x8);
  assert.equal(SAFE_ALLOWLIST.length, 84);
  assert.equal(HIGH_RISK.length, 31);
  assert.equal(new Set(SAFE_ALLOWLIST).size, 84);
  assert.equal(new Set(HIGH_RISK).size, 31);
  assert.equal(SAFE_ALLOWLIST.includes('read'), true);
  assert.equal(SAFE_ALLOWLIST.includes('clone'), false);
  assert.equal(SAFE_ALLOWLIST.includes('personality'), false);
  assert.equal(SAFE_ALLOWLIST.includes('kcmp'), false);
  assert.equal(HIGH_RISK.includes('ptrace'), true);
  assert.equal(HIGH_RISK.includes('keyctl'), true);
  assert.equal(HIGH_RISK.includes('io_uring_setup'), false);
  assert.equal(HIGH_RISK.includes('kcmp'), false);
  assert.deepEqual(EXPLICIT_DENY, ['ptrace', 'unshare', 'bpf', 'mount']);
  assert.deepEqual(IO_URING, ['io_uring_setup', 'io_uring_enter', 'io_uring_register']);
  assert.equal(PROBE_DEFAULT, 'kcmp');
  assert.equal(PROBE_HIGH_RISK, 'keyctl');
  assert.equal(PROBE_IO_URING, 'io_uring_setup');
  // 三张清单互不相交
  for (const name of HIGH_RISK) assert.equal(SAFE_ALLOWLIST.includes(name), false, name);
  for (const name of IO_URING) assert.equal(HIGH_RISK.includes(name), false, name);
  for (const name of IO_URING) assert.equal(SAFE_ALLOWLIST.includes(name), false, name);
});

test('seccomp：isPlainObject / isNonEmptyString / isUint32 / isArch / isOciArch / isAction / isOp', () => {
  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject({ a: 1 }), true);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject(null), false);
  assert.equal(isPlainObject(undefined), false);
  assert.equal(isPlainObject('x'), false);
  assert.equal(isNonEmptyString('x'), true);
  assert.equal(isNonEmptyString(''), false);
  assert.equal(isNonEmptyString(1), false);
  assert.equal(isNonEmptyString(null), false);
  assert.equal(isUint32(0), true);
  assert.equal(isUint32(4294967295), true);
  assert.equal(isUint32(4294967296), false);
  assert.equal(isUint32(-1), false);
  assert.equal(isUint32(1.5), false);
  assert.equal(isUint32('1'), false);
  assert.equal(isUint32(NaN), false);
  assert.equal(isArch('x86_64'), true);
  assert.equal(isArch('x86'), true);
  assert.equal(isArch('x32'), true);
  assert.equal(isArch('arm64'), false);
  assert.equal(isOciArch('SCMP_ARCH_X86_64'), true);
  assert.equal(isOciArch('SCMP_ARCH_X32'), true);
  assert.equal(isOciArch('x86_64'), false);
  assert.equal(isAction('SCMP_ACT_ALLOW'), true);
  assert.equal(isAction('SCMP_ACT_KILL_PROCESS'), true);
  assert.equal(isAction('SCMP_ACT_TRAP'), false);
  assert.equal(isOp('SCMP_CMP_MASKED_EQ'), true);
  assert.equal(isOp('SCMP_CMP_BOGUS'), false);
});

test('seccomp：isAllowingAction 只认 ALLOW 与 LOG', () => {
  assert.equal(isAllowingAction(ALLOW), true);
  assert.equal(isAllowingAction(LOG), true);
  assert.equal(isAllowingAction(ERRNO), false);
  assert.equal(isAllowingAction(KILL), false);
  assert.equal(isAllowingAction('SCMP_ACT_TRACE'), false);
  assert.equal(isAllowingAction(undefined), false);
});

test('seccomp：argAt 缺省为 0，argMatches 七种比较语义', () => {
  assert.equal(argAt([], 0), 0);
  assert.equal(argAt([5], 1), 0);
  assert.equal(argAt([5, 7], 1), 7);
  const spec = (op, value, valueTwo = 0, index = 0) => ({ index, value, valueTwo, op });
  assert.equal(argMatches(spec('SCMP_CMP_EQ', 5), [5]), true);
  assert.equal(argMatches(spec('SCMP_CMP_EQ', 5), [6]), false);
  assert.equal(argMatches(spec('SCMP_CMP_EQ', 0), []), true);
  assert.equal(argMatches(spec('SCMP_CMP_NE', 5), [6]), true);
  assert.equal(argMatches(spec('SCMP_CMP_NE', 5), [5]), false);
  assert.equal(argMatches(spec('SCMP_CMP_LT', 5), [4]), true);
  assert.equal(argMatches(spec('SCMP_CMP_LT', 5), [5]), false);
  assert.equal(argMatches(spec('SCMP_CMP_LE', 5), [5]), true);
  assert.equal(argMatches(spec('SCMP_CMP_LE', 5), [6]), false);
  assert.equal(argMatches(spec('SCMP_CMP_GT', 5), [6]), true);
  assert.equal(argMatches(spec('SCMP_CMP_GT', 5), [5]), false);
  assert.equal(argMatches(spec('SCMP_CMP_GE', 5), [5]), true);
  assert.equal(argMatches(spec('SCMP_CMP_GE', 5), [4]), false);
  assert.equal(argMatches(spec('SCMP_CMP_EQ', 7, 0, 1), [5, 7]), true);
  assert.equal(argMatches(spec('SCMP_CMP_EQ', 7, 0, 1), [7]), false);
  assert.equal(argMatches(spec('SCMP_CMP_BOGUS', 1), [1]), false);
});

test('seccomp：argMatches 的 MASKED_EQ 按无符号 32 位判 (arg & value) === valueTwo', () => {
  const masked = (mask) => ({ index: 0, value: mask, valueTwo: 0, op: 'SCMP_CMP_MASKED_EQ' });
  assert.equal(argMatches(masked(NS_MASK), [0]), true);
  assert.equal(argMatches(masked(NS_MASK), []), true);
  assert.equal(argMatches(masked(NS_MASK), [1]), true);
  assert.equal(argMatches(masked(NS_MASK), [CLONE_NEWUSER]), false);
  assert.equal(argMatches(masked(NS_MASK_WITHOUT_USER), [CLONE_NEWUSER]), true);
  assert.equal(argMatches(masked(NS_MASK_WITHOUT_USER), [0x20000000]), false);
  // 高位符号位：0x80000000 & 0x80000000 必须按无符号比较为 0x80000000
  const high = { index: 0, value: 0x80000000, valueTwo: 0x80000000, op: 'SCMP_CMP_MASKED_EQ' };
  assert.equal(argMatches(high, [0x80000000]), true);
  assert.equal(argMatches(high, [0x00000000]), false);
  // valueTwo 非 0 时必须掩码结果精确等于 valueTwo
  const eqMask = { index: 0, value: 0xff, valueTwo: 0x0f, op: 'SCMP_CMP_MASKED_EQ' };
  assert.equal(argMatches(eqMask, [0x10f]), true);
  assert.equal(argMatches(eqMask, [0x1f]), false);
  assert.equal(argMatches(eqMask, [0x2f]), false);
});

test('seccomp：ruleLabel 三个以内全列、超过三个折叠', () => {
  assert.equal(ruleLabel({ names: ['clone'] }), 'clone');
  assert.equal(ruleLabel({ names: ['ptrace', 'unshare', 'bpf'] }), 'ptrace, unshare, bpf');
  assert.equal(ruleLabel({ names: ['ptrace', 'unshare', 'bpf', 'mount'] }), 'ptrace, unshare 等 4 个');
  assert.equal(ruleLabel({ names: ['ptrace', 'mount', 'umount2', 'unshare'] }), 'ptrace, mount 等 4 个');
  assert.equal(ruleLabel({ names: HIGH_RISK }), 'ptrace, mount 等 31 个');
  assert.equal(ruleLabel({ names: IO_URING }), 'io_uring_setup, io_uring_enter, io_uring_register');
  assert.equal(ruleLabel({ names: SAFE_ALLOWLIST }), 'read, write 等 84 个');
});

test('seccomp：describeSyscall 无参数与有参数两种描述', () => {
  assert.equal(describeSyscall({ arch: 'x86_64', name: 'kcmp', args: [] }), '架构 x86_64 调用 kcmp（无参数）');
  assert.equal(describeSyscall({ arch: 'x86_64', name: 'clone', args: [CLONE_NEWUSER] }), '架构 x86_64 调用 clone(0x10000000)');
  assert.equal(describeSyscall({ arch: 'x86', name: 'ptrace', args: [] }), '架构 x86 调用 ptrace（无参数）');
  assert.equal(describeSyscall({ arch: 'x32', name: 'foo', args: [1, 255] }), '架构 x32 调用 foo(0x1, 0xff)');
  assert.equal(describeSyscall({ arch: 'x86_64', name: 'personality', args: [PERSONALITY_ARG] }), '架构 x86_64 调用 personality(0x8)');
});
