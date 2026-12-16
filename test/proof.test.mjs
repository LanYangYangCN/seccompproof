import test from 'node:test';
import assert from 'node:assert/strict';
import { OBLIGATION_SPECS, provePolicy } from '../src/proof.mjs';
import { validatePolicy } from '../src/policy.mjs';

const MIN = { schema: 'seccompproof.policy.v1', name: 'p' };
const prove = (patch = {}) => provePolicy(validatePolicy({ ...MIN, ...patch }));
const statusOf = (proof, id) => proof.obligations.find((o) => o.id === id).status;
const detailOf = (proof, id) => proof.obligations.find((o) => o.id === id).detail;
const unsoundIds = (proof) => proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id);
const unprovenIds = (proof) => proof.obligations.filter((o) => o.status === 'unproven').map((o) => o.id);

test('proof：OBLIGATION_SPECS 10 条义务、id / code / dependsOn 固定', () => {
  assert.deepEqual(OBLIGATION_SPECS.map((o) => [o.id, o.code, o.dependsOn]), [
    ['P-DEFAULT-DENY', 'SC101', ['defaultAction']],
    ['P-HIGH-RISK-DENIED', 'SC102', ['highRisk']],
    ['P-CLONE-NS-BLOCKED', 'SC103', ['argFilters']],
    ['P-PERSONALITY-RESTRICTED', 'SC104', ['argFilters']],
    ['P-IO-URING-DENIED', 'SC105', ['ioUring']],
    ['P-X32-COVERED', 'SC106', ['compatArch']],
    ['P-X86-COVERED', 'SC107', ['compatArch']],
    ['P-DENY-NOT-SHADOWED', 'SC108', ['explicitDeny']],
    ['P-DENY-ACTION-ERRNO', 'SC109', ['explicitDeny']],
    ['P-PROFILE-ENFORCED', 'SC110', ['scope']],
  ]);
  assert.equal(OBLIGATION_SPECS.length, 10);
  for (const spec of OBLIGATION_SPECS) {
    assert.equal(typeof spec.claim, 'string', spec.id);
    assert.equal(spec.claim.length > 10, true, spec.id);
    assert.equal(spec.dependsOn.length, 1, spec.id);
  }
  assert.equal(new Set(OBLIGATION_SPECS.map((o) => o.id)).size, 10);
});

test('proof：默认严格策略 10 条义务全 sound，status sound，opaqueDials 空', () => {
  const p = prove();
  assert.equal(p.status, 'sound');
  assert.deepEqual(p.opaqueDials, []);
  assert.equal(p.obligations.length, 10);
  assert.deepEqual(Object.keys(p), ['status', 'obligations', 'opaqueDials']);
  for (const o of p.obligations) {
    assert.deepEqual(Object.keys(o), ['id', 'claim', 'status', 'detail']);
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.detail, 'string');
    assert.equal(o.detail.length > 0, true, o.id);
  }
  assert.equal(detailOf(p, 'P-DEFAULT-DENY'), 'defaultAction=errno：未命中任何规则的系统调用回落到默认拒绝动作');
  assert.equal(detailOf(p, 'P-HIGH-RISK-DENIED'), 'highRisk=denied：高危系统调用组不在允许路径里');
  assert.equal(detailOf(p, 'P-CLONE-NS-BLOCKED'), 'argFilters=masked：clone 掩码覆盖 CLONE_NEWUSER 在内的全部命名空间标志');
  assert.equal(detailOf(p, 'P-PERSONALITY-RESTRICTED'), 'argFilters=masked：personality 规则限定 arg0 为 0');
  assert.equal(detailOf(p, 'P-IO-URING-DENIED'), 'ioUring=denied：io_uring 三件套不在允许路径里');
  assert.equal(detailOf(p, 'P-X32-COVERED'), 'compatArch=complete：architectures 覆盖 x86_64、x86 与 x32');
  assert.equal(detailOf(p, 'P-X86-COVERED'), 'compatArch=complete：architectures 覆盖 x86_64、x86 与 x32');
  assert.equal(detailOf(p, 'P-DENY-NOT-SHADOWED'), 'highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');
  assert.equal(detailOf(p, 'P-DENY-ACTION-ERRNO'), 'explicitDeny=after-allow：显式拒绝规则的动作是 SCMP_ACT_ERRNO');
  assert.equal(detailOf(p, 'P-PROFILE-ENFORCED'), 'scope=enforced：每个容器都被强制挂上过滤器');
  // kill 同样是严格默认动作
  assert.equal(prove({ default: { defaultAction: 'kill' } }).status, 'sound');
});

test('proof：每个 dial 偏离默认值时对应义务判 unsound，其余保持 sound', () => {
  const cases = [
    [{ default: { defaultAction: 'allow' } }, ['P-DEFAULT-DENY']],
    [{ default: { defaultAction: 'log' } }, ['P-DEFAULT-DENY']],
    [{ allowlist: { highRisk: 'allowed' } }, ['P-HIGH-RISK-DENIED']],
    [{ allowlist: { argFilters: 'user-ns-open' } }, ['P-CLONE-NS-BLOCKED']],
    [{ allowlist: { argFilters: 'personality-open' } }, ['P-PERSONALITY-RESTRICTED']],
    [{ allowlist: { argFilters: 'unfiltered' } }, ['P-CLONE-NS-BLOCKED', 'P-PERSONALITY-RESTRICTED']],
    [{ allowlist: { ioUring: 'allowed' } }, ['P-IO-URING-DENIED']],
    [{ ordering: { explicitDeny: 'log-only' } }, ['P-DENY-ACTION-ERRNO']],
    [{ binding: { scope: 'opt-in' } }, ['P-PROFILE-ENFORCED']],
  ];
  for (const [patch, expected] of cases) {
    const p = prove(patch);
    assert.deepEqual(unsoundIds(p), expected, JSON.stringify(patch));
    assert.equal(p.status, 'unsound', JSON.stringify(patch));
    assert.equal(p.obligations.length, 10);
    assert.equal(p.obligations.filter((o) => o.status === 'unproven').length, 0);
  }
  // compatArch 的偏离只在默认放行时显性；默认拒绝下 SC106 / SC107 休眠（见下一条用例）
  for (const compatArch of ['no-x32', 'native-only']) {
    const dormant = prove({ arch: { compatArch } });
    assert.equal(dormant.status, 'sound', compatArch);
    assert.deepEqual(unsoundIds(dormant), [], compatArch);
  }
  // before-allow 在 highRisk=denied 下休眠（见下一条用例），单改它不产生 unsound
  assert.deepEqual(unsoundIds(prove({ ordering: { explicitDeny: 'before-allow' } })), []);
  // 文案抽查
  assert.equal(detailOf(prove({ allowlist: { argFilters: 'user-ns-open' } }), 'P-CLONE-NS-BLOCKED'),
    'argFilters=user-ns-open：clone 掩码排除了 CLONE_NEWUSER，可创建用户命名空间');
  assert.equal(detailOf(prove({ allowlist: { argFilters: 'unfiltered' } }), 'P-CLONE-NS-BLOCKED'),
    'argFilters=unfiltered：clone 规则没有参数条件，可带任意命名空间标志');
  assert.equal(detailOf(prove({ allowlist: { argFilters: 'unfiltered' } }), 'P-PERSONALITY-RESTRICTED'),
    'argFilters=unfiltered：personality 规则没有参数条件');
  assert.equal(detailOf(prove({ allowlist: { argFilters: 'personality-open' } }), 'P-PERSONALITY-RESTRICTED'),
    'argFilters=personality-open：personality 规则没有参数条件');
  assert.equal(detailOf(prove({ allowlist: { ioUring: 'allowed' } }), 'P-IO-URING-DENIED'),
    'ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径');
  assert.equal(detailOf(prove({ ordering: { explicitDeny: 'log-only' } }), 'P-DENY-ACTION-ERRNO'),
    'explicitDeny=log-only：显式拒绝规则的动作是 SCMP_ACT_LOG（放行并记录）而不是 ERRNO');
  assert.equal(detailOf(prove({ binding: { scope: 'opt-in' } }), 'P-PROFILE-ENFORCED'),
    'scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined）');
});

test('proof：黑名单模式（allow|log）休眠 SC103 / SC104 / SC108 的义务', () => {
  for (const defaultAction of ['allow', 'log']) {
    const p = prove({
      default: { defaultAction },
      allowlist: { highRisk: 'allowed', argFilters: 'unfiltered' },
      ordering: { explicitDeny: 'before-allow' },
    });
    assert.deepEqual(unsoundIds(p), ['P-DEFAULT-DENY', 'P-HIGH-RISK-DENIED'], defaultAction);
    assert.equal(statusOf(p, 'P-CLONE-NS-BLOCKED'), 'sound', defaultAction);
    assert.equal(statusOf(p, 'P-PERSONALITY-RESTRICTED'), 'sound', defaultAction);
    assert.equal(statusOf(p, 'P-DENY-NOT-SHADOWED'), 'sound', defaultAction);
    assert.equal(detailOf(p, 'P-CLONE-NS-BLOCKED'), '默认放行（黑名单）模式下不存在 clone 参数过滤，缺口由 SC101 的义务吸收');
    assert.equal(detailOf(p, 'P-PERSONALITY-RESTRICTED'), '默认放行（黑名单）模式下不存在 personality 参数过滤，缺口由 SC101 的义务吸收');
    assert.equal(detailOf(p, 'P-DENY-NOT-SHADOWED'), '默认放行（黑名单）模式下没有允许规则，显式拒绝规则的位置不可被覆盖');
    assert.equal(statusOf(p, 'P-DENY-ACTION-ERRNO'), 'sound');
  }
  // log-only 在黑名单模式下仍然单独判 unsound（动作写成 LOG 与默认动作无关）
  const logOnly = prove({ default: { defaultAction: 'allow' }, ordering: { explicitDeny: 'log-only' } });
  assert.deepEqual(unsoundIds(logOnly), ['P-DEFAULT-DENY', 'P-DENY-ACTION-ERRNO']);
});

test('proof：highRisk=denied 时 SC108 义务休眠，before-allow 不判 unsound', () => {
  const dormant = prove({ ordering: { explicitDeny: 'before-allow' } });
  assert.equal(statusOf(dormant, 'P-DENY-NOT-SHADOWED'), 'sound');
  assert.equal(detailOf(dormant, 'P-DENY-NOT-SHADOWED'), 'highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');
  assert.equal(dormant.status, 'sound');
  const live = prove({ allowlist: { highRisk: 'allowed' }, ordering: { explicitDeny: 'before-allow' } });
  assert.deepEqual(unsoundIds(live), ['P-HIGH-RISK-DENIED', 'P-DENY-NOT-SHADOWED']);
  assert.equal(detailOf(live, 'P-DENY-NOT-SHADOWED'), 'explicitDeny=before-allow：显式拒绝规则在前，后面的 HIGH_RISK 允许规则覆盖了拒绝');
  // highRisk=allowed 但 explicitDeny=after-allow：SC108 仍 sound
  const safeOrder = prove({ allowlist: { highRisk: 'allowed' } });
  assert.equal(statusOf(safeOrder, 'P-DENY-NOT-SHADOWED'), 'sound');
  assert.equal(detailOf(safeOrder, 'P-DENY-NOT-SHADOWED'), 'explicitDeny=after-allow：显式拒绝规则位于允许规则之后');
});

test('proof：默认拒绝时未覆盖架构 SC106 / SC107 休眠，no-x32 时 SC107 仍 sound', () => {
  for (const defaultAction of ['errno', 'kill']) {
    const p = prove({ default: { defaultAction }, arch: { compatArch: 'native-only' } });
    assert.equal(p.status, 'sound', defaultAction);
    assert.equal(statusOf(p, 'P-X32-COVERED'), 'sound', defaultAction);
    assert.equal(statusOf(p, 'P-X86-COVERED'), 'sound', defaultAction);
    assert.equal(detailOf(p, 'P-X32-COVERED'), '默认动作拒绝：x32 请求回落到拒绝动作，未覆盖不构成放行');
    assert.equal(detailOf(p, 'P-X86-COVERED'), '默认动作拒绝：x86 请求回落到拒绝动作，未覆盖不构成放行');
  }
  // 默认放行 + no-x32：SC106 unsound，SC107 sound（x86 仍覆盖）
  const noX32 = prove({ default: { defaultAction: 'allow' }, arch: { compatArch: 'no-x32' } });
  assert.deepEqual(unsoundIds(noX32), ['P-DEFAULT-DENY', 'P-X32-COVERED']);
  assert.equal(statusOf(noX32, 'P-X86-COVERED'), 'sound');
  assert.equal(detailOf(noX32, 'P-X86-COVERED'), 'compatArch=no-x32：x86 仍被 architectures 覆盖');
  assert.equal(detailOf(noX32, 'P-X32-COVERED'), 'compatArch=no-x32：architectures 未覆盖 SCMP_ARCH_X32，x32 ABI 请求回落到默认放行动作');
  // 默认放行 + native-only：SC106 与 SC107 都 unsound
  const native = prove({ default: { defaultAction: 'log' }, arch: { compatArch: 'native-only' } });
  assert.deepEqual(unsoundIds(native), ['P-DEFAULT-DENY', 'P-X32-COVERED', 'P-X86-COVERED']);
  assert.equal(detailOf(native, 'P-X86-COVERED'), 'compatArch=native-only：architectures 未覆盖 SCMP_ARCH_X86，32 位兼容 ABI 请求回落到默认放行动作');
});

test('proof：单个 dial opaque —— OPAQUE-* 排最前，依赖它的义务判 unproven', () => {
  const p = prove({ allowlist: { argFilters: 'opaque' } });
  assert.equal(p.status, 'unproven');
  assert.deepEqual(p.opaqueDials, ['argFilters']);
  assert.equal(p.obligations.length, 11);
  assert.deepEqual(p.obligations[0], {
    id: 'OPAQUE-argFilters',
    claim: 'dial argFilters 的取值不在模型内（opaque）',
    status: 'unproven',
    detail: 'argFilters 标为 opaque：该处行为无法从策略文本判读',
  });
  // 10 条义务按 OBLIGATION_SPECS 原顺序跟在 OPAQUE 条目之后
  assert.deepEqual(p.obligations.slice(1).map((o) => o.id), OBLIGATION_SPECS.map((s) => s.id));
  assert.deepEqual(p.obligations[1], {
    id: 'P-DEFAULT-DENY',
    claim: OBLIGATION_SPECS[0].claim,
    status: 'sound',
    detail: 'defaultAction=errno：未命中任何规则的系统调用回落到默认拒绝动作',
  });
  assert.deepEqual(p.obligations.find((o) => o.id === 'P-CLONE-NS-BLOCKED'), {
    id: 'P-CLONE-NS-BLOCKED',
    claim: OBLIGATION_SPECS.find((s) => s.id === 'P-CLONE-NS-BLOCKED').claim,
    status: 'unproven',
    detail: 'argFilters 标为 opaque：该义务无法证明',
  });
  assert.deepEqual(unprovenIds(p), ['OPAQUE-argFilters', 'P-CLONE-NS-BLOCKED', 'P-PERSONALITY-RESTRICTED']);
  assert.equal(p.obligations.filter((o) => o.status === 'sound').length, 8);
});

test('proof：argFilters opaque 同时阻塞 SC103 与 SC104 两条义务', () => {
  const p = prove({ allowlist: { argFilters: 'opaque' } });
  assert.equal(statusOf(p, 'P-CLONE-NS-BLOCKED'), 'unproven');
  assert.equal(statusOf(p, 'P-PERSONALITY-RESTRICTED'), 'unproven');
  assert.equal(detailOf(p, 'P-PERSONALITY-RESTRICTED'), 'argFilters 标为 opaque：该义务无法证明');
  // 其他 dial 的 opaque 各自只阻塞自己的义务
  const cases = [
    [{ default: { defaultAction: 'opaque' } }, ['OPAQUE-defaultAction', 'P-DEFAULT-DENY']],
    [{ allowlist: { highRisk: 'opaque' } }, ['OPAQUE-highRisk', 'P-HIGH-RISK-DENIED']],
    [{ allowlist: { ioUring: 'opaque' } }, ['OPAQUE-ioUring', 'P-IO-URING-DENIED']],
    [{ arch: { compatArch: 'opaque' } }, ['OPAQUE-compatArch', 'P-X32-COVERED', 'P-X86-COVERED']],
    [{ ordering: { explicitDeny: 'opaque' } }, ['OPAQUE-explicitDeny', 'P-DENY-NOT-SHADOWED', 'P-DENY-ACTION-ERRNO']],
    [{ binding: { scope: 'opaque' } }, ['OPAQUE-scope', 'P-PROFILE-ENFORCED']],
  ];
  for (const [patch, expected] of cases) {
    assert.deepEqual(unprovenIds(prove(patch)), expected, JSON.stringify(patch));
  }
  // 多个 opaque dial：OPAQUE-* 按 DIAL_SPECS 登记顺序排最前
  const multi = prove({
    default: { defaultAction: 'opaque' },
    allowlist: { ioUring: 'opaque', argFilters: 'opaque' },
    binding: { scope: 'opaque' },
  });
  assert.deepEqual(multi.opaqueDials, ['defaultAction', 'argFilters', 'ioUring', 'scope']);
  assert.deepEqual(multi.obligations.slice(0, 4).map((o) => o.id),
    ['OPAQUE-defaultAction', 'OPAQUE-argFilters', 'OPAQUE-ioUring', 'OPAQUE-scope']);
  assert.equal(multi.status, 'unproven');
  assert.equal(unprovenIds(multi).length, 4 + 5);
});

test('proof：unsound 与 opaque 同时存在时 status 仍为 unsound（优先级 unsound > unproven）', () => {
  const p = prove({ default: { defaultAction: 'allow' }, arch: { compatArch: 'opaque' } });
  assert.deepEqual(p.opaqueDials, ['compatArch']);
  assert.equal(p.obligations[0].id, 'OPAQUE-compatArch');
  assert.equal(statusOf(p, 'P-DEFAULT-DENY'), 'unsound');
  assert.equal(statusOf(p, 'P-X32-COVERED'), 'unproven');
  assert.equal(statusOf(p, 'P-X86-COVERED'), 'unproven');
  assert.equal(p.status, 'unsound');
  const p2 = prove({ binding: { scope: 'opt-in' }, allowlist: { highRisk: 'opaque' } });
  assert.deepEqual(unprovenIds(p2), ['OPAQUE-highRisk', 'P-HIGH-RISK-DENIED']);
  assert.deepEqual(unsoundIds(p2), ['P-PROFILE-ENFORCED']);
  assert.equal(p2.status, 'unsound');
});

test('proof：opaque 的 dial 不再按默认值求值', () => {
  // 默认值下这三条都是 sound；标 opaque 后必须变成 unproven，而不是回落默认值判 sound
  const cases = [
    [{ allowlist: { argFilters: 'opaque' } }, 'P-CLONE-NS-BLOCKED'],
    [{ allowlist: { argFilters: 'opaque' } }, 'P-PERSONALITY-RESTRICTED'],
    [{ default: { defaultAction: 'opaque' } }, 'P-DEFAULT-DENY'],
    [{ allowlist: { highRisk: 'opaque' } }, 'P-HIGH-RISK-DENIED'],
    [{ allowlist: { ioUring: 'opaque' } }, 'P-IO-URING-DENIED'],
    [{ arch: { compatArch: 'opaque' } }, 'P-X32-COVERED'],
    [{ arch: { compatArch: 'opaque' } }, 'P-X86-COVERED'],
    [{ ordering: { explicitDeny: 'opaque' } }, 'P-DENY-NOT-SHADOWED'],
    [{ ordering: { explicitDeny: 'opaque' } }, 'P-DENY-ACTION-ERRNO'],
    [{ binding: { scope: 'opaque' } }, 'P-PROFILE-ENFORCED'],
  ];
  for (const [patch, id] of cases) {
    const p = prove(patch);
    assert.equal(statusOf(p, id), 'unproven', `${JSON.stringify(patch)} → ${id}`);
    assert.notEqual(statusOf(p, id), 'sound', `${JSON.stringify(patch)} → ${id}`);
    assert.equal(p.status, 'unproven', `${JSON.stringify(patch)} → ${id}`);
  }
});
