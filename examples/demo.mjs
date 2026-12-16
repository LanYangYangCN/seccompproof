// 演示：一条命令看完 seccompproof 能回答的二十四个问题。node examples/demo.mjs
//   1. minimal.json                           —— 默认严格口径（7 个 dial 全默认：errno / denied / masked /
//                                               denied / complete / after-allow / enforced）→ sound
//   2. sound-strict.json                      —— 显式写全的严格口径 → sound
//   3. dormant-arch-by-deny.json              —— compatArch=native-only 但默认动作拒绝：x86/x32 未覆盖义务休眠 → sound
//   4. dormant-shadow-by-highrisk-denied.json —— explicitDeny=before-allow 但 highRisk=denied：遮蔽义务休眠 → sound
//   5. sc101-default-allow.json               —— defaultAction=allow：kcmp 回落到默认放行 → bypassable（SC101）
//   6. sc101-default-log.json                 —— defaultAction=log：只记录不拦截，kcmp 仍被放行 → bypassable（SC101）
//   7. sc102-high-risk.json                   —— highRisk=allowed：高危系统调用组进允许路径，keyctl 被放行 → bypassable（SC102）
//   8. sc103-clone-user-ns.json               —— argFilters=user-ns-open：clone 掩码排除 CLONE_NEWUSER → bypassable（SC103）
//   9. sc104-personality-open.json            —— argFilters=personality-open：personality 无参数条件 → bypassable（SC104）
//  10. sc105-io-uring.json                    —— ioUring=allowed：io_uring_setup 被放行 → bypassable（SC105）
//  11. sc106-x32-uncovered.json               —— compatArch=no-x32：x32 ABI 未覆盖，ptrace 回落默认放行 → bypassable（SC101 + SC106）
//  12. sc107-x86-uncovered.json               —— compatArch=native-only：x86 与 x32 都未覆盖 → bypassable（SC101 + SC106 + SC107）
//  13. sc108-deny-shadowed.json               —— explicitDeny=before-allow：后面的 HIGH_RISK 允许规则覆盖 ptrace 拒绝 → bypassable（SC102 + SC108）
//  14. sc109-deny-log-only.json               —— explicitDeny=log-only：显式拒绝规则动作写成 SCMP_ACT_LOG → bypassable（SC109）
//  15. sc110-opt-in.json                      —— scope=opt-in：未声明的容器 unconfined，ptrace 被直接放行 → bypassable（SC110）
//  16. sc103-sc104-arg-unfiltered.json        —— argFilters=unfiltered：clone 与 personality 两条参数条件都丢 → bypassable（SC103 + SC104）
//  17. multi-bypass.json                      —— 五处偏离叠加（highRisk + argFilters + ioUring + explicitDeny + scope）→ bypassable（SC102 + SC103 + SC104 + SC105 + SC108 + SC110）
//  18. multi-bypass-all.json                  —— 七个 dial 全部偏离 → bypassable（SC101 + SC102 + SC105 + SC106 + SC107 + SC109 + SC110）
//  19. dormant-argfilters-by-blacklist.json   —— defaultAction=allow + argFilters=unfiltered：黑名单模式下参数过滤义务休眠 → bypassable（SC101）
//  20. sc111-opaque-single.json               —— argFilters=opaque：无法从策略文本判读 → unproven（SC111）
//  21. sc111-opaque-arch.json                 —— compatArch=opaque：架构义务无法证明 → unproven（SC111）
//  22. sc111-opaque-multi.json                —— defaultAction 与 scope 两个 opaque → unproven（SC111）
//  23. unsafe-plus-opaque.json                —— defaultAction=allow 与 compatArch=opaque 并存 → bypassable（SC101 + SC111）
//  24. opaque-deny-with-shadow.json           —— highRisk=allowed + explicitDeny=opaque：已证实的 SC102 与弃权的 SC111 并存 → bypassable（SC102 + SC111）
//
// 每个场景都断言「结论 + 退出码 + 规则码数组」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SOUND = EXIT_CODES.SOUND;
const BYP = EXIT_CODES.BYPASSABLE;
const UNP = EXIT_CODES.UNPROVEN;

const SCENARIOS = [
  { file: 'minimal.json', verdict: 'sound', exit: SOUND, codes: [], note: '默认严格口径（7 个 dial 全默认）' },
  { file: 'sound-strict.json', verdict: 'sound', exit: SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'dormant-arch-by-deny.json', verdict: 'sound', exit: SOUND, codes: [], note: 'compatArch=native-only 但默认拒绝：架构义务休眠' },
  { file: 'dormant-shadow-by-highrisk-denied.json', verdict: 'sound', exit: SOUND, codes: [], note: 'explicitDeny=before-allow 但 highRisk=denied：遮蔽义务休眠' },
  { file: 'sc101-default-allow.json', verdict: 'bypassable', exit: BYP, codes: ['SC101'], note: 'defaultAction=allow：kcmp 回落到默认放行' },
  { file: 'sc101-default-log.json', verdict: 'bypassable', exit: BYP, codes: ['SC101'], note: 'defaultAction=log：只记录不拦截，kcmp 仍被放行' },
  { file: 'sc102-high-risk.json', verdict: 'bypassable', exit: BYP, codes: ['SC102'], note: 'highRisk=allowed：高危系统调用组进允许路径' },
  { file: 'sc103-clone-user-ns.json', verdict: 'bypassable', exit: BYP, codes: ['SC103'], note: 'argFilters=user-ns-open：clone 掩码排除 CLONE_NEWUSER' },
  { file: 'sc104-personality-open.json', verdict: 'bypassable', exit: BYP, codes: ['SC104'], note: 'argFilters=personality-open：personality 无参数条件' },
  { file: 'sc105-io-uring.json', verdict: 'bypassable', exit: BYP, codes: ['SC105'], note: 'ioUring=allowed：io_uring_setup 被放行' },
  { file: 'sc106-x32-uncovered.json', verdict: 'bypassable', exit: BYP, codes: ['SC101', 'SC106'], note: 'compatArch=no-x32：x32 ABI 未覆盖' },
  { file: 'sc107-x86-uncovered.json', verdict: 'bypassable', exit: BYP, codes: ['SC101', 'SC106', 'SC107'], note: 'compatArch=native-only：x86 与 x32 都未覆盖' },
  { file: 'sc108-deny-shadowed.json', verdict: 'bypassable', exit: BYP, codes: ['SC102', 'SC108'], note: 'explicitDeny=before-allow：后面的允许规则覆盖 ptrace 拒绝' },
  { file: 'sc109-deny-log-only.json', verdict: 'bypassable', exit: BYP, codes: ['SC109'], note: 'explicitDeny=log-only：显式拒绝规则动作写成 SCMP_ACT_LOG' },
  { file: 'sc110-opt-in.json', verdict: 'bypassable', exit: BYP, codes: ['SC110'], note: 'scope=opt-in：未声明的容器 unconfined' },
  { file: 'sc103-sc104-arg-unfiltered.json', verdict: 'bypassable', exit: BYP, codes: ['SC103', 'SC104'], note: 'argFilters=unfiltered：clone 与 personality 参数条件都丢' },
  { file: 'multi-bypass.json', verdict: 'bypassable', exit: BYP, codes: ['SC102', 'SC103', 'SC104', 'SC105', 'SC108', 'SC110'], note: '五处偏离叠加（highRisk + argFilters + ioUring + explicitDeny + scope）' },
  { file: 'multi-bypass-all.json', verdict: 'bypassable', exit: BYP, codes: ['SC101', 'SC102', 'SC105', 'SC106', 'SC107', 'SC109', 'SC110'], note: '七个 dial 全部偏离' },
  { file: 'dormant-argfilters-by-blacklist.json', verdict: 'bypassable', exit: BYP, codes: ['SC101'], note: 'defaultAction=allow + argFilters=unfiltered：参数过滤义务休眠' },
  { file: 'sc111-opaque-single.json', verdict: 'unproven', exit: UNP, codes: ['SC111'], note: 'argFilters=opaque：无法从策略文本判读' },
  { file: 'sc111-opaque-arch.json', verdict: 'unproven', exit: UNP, codes: ['SC111'], note: 'compatArch=opaque：架构义务无法证明' },
  { file: 'sc111-opaque-multi.json', verdict: 'unproven', exit: UNP, codes: ['SC111'], note: 'defaultAction 与 scope 两个 opaque' },
  { file: 'unsafe-plus-opaque.json', verdict: 'bypassable', exit: BYP, codes: ['SC101', 'SC111'], note: 'defaultAction=allow 与 compatArch=opaque 并存' },
  { file: 'opaque-deny-with-shadow.json', verdict: 'bypassable', exit: BYP, codes: ['SC102', 'SC111'], note: 'highRisk=allowed + explicitDeny=opaque：已证实的 SC102 与弃权的 SC111 并存' },
];

// 详细报告只打印 4 个代表场景（sound / 单缺陷 / 多处偏离 / opaque），其余在总结里一行带过。
const DETAILED = new Set([
  'sound-strict.json',
  'sc103-clone-user-ns.json',
  'multi-bypass.json',
  'sc111-opaque-multi.json',
]);

const detail = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({
    file: sc.file, verdict: result.verdict, exit: code, codes,
    expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note,
  });
  if (DETAILED.has(sc.file)) detail.push(render(result, 'text'));
}

const lines = [];
lines.push('seccompproof 演示：二十四份 seccomp 策略声明，三种结论（全部离线，零网络）');
lines.push('');
lines.push(detail.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(42)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
