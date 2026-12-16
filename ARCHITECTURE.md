# seccompproof 架构说明

## 总览

seccompproof 审的是一份 **容器 seccomp 策略声明**（`seccompproof.policy.v1`），不是某个运行时（Docker / containerd / Kubernetes）里线上生效的 profile 文件本身。它把审计拆成两层互相独立、可交叉证伪的证据：

- **结构证明**（`src/proof.mjs`）：只读 7 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 `OPAQUE-*`；不构造系统调用请求、不 import 渲染器 / 求值器 / 见证搜索。
- **见证搜索**（`src/witness.mjs`）：为每条 breach 规则码构造一次**具体系统调用请求**（`{ arch, name, args, seccompAttached }`），用参考渲染器把策略落地成规范的 OCI seccomp profile，真跑确定性求值器；只在「调用被规则放行 && 求值观测命中该规则码声称的系统调用边界缺口」且「只把根因 dial 改回默认值后该调用不再命中同一机制（受控归因）」时出见证。
- **交叉核对**（`src/audit.mjs`）：两层矛盾 → `SC112`；有 opaque → `SC111`；其余发现全部来自见证。

结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法 2；`bypassable > unproven > sound`。

## 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, seccomp | （无内部依赖） |
| L1 | policy, render, engine | L0–L1 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0–L1 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

这张表由 `scripts/check-rules-sync.mjs` 第 6 项与 `src/` 的实际 import 方向逐条核对：依赖只能向下，且必须落在「允许 import」列内；表比代码旧或漏模块都会让门禁报红。

## 模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `version.mjs` | L0 | `VERSION` 常量 |
| `errors.mjs` | L0 | `UsageError` / `PolicyError` / `ManifestError` / `ScenarioError` 与错误码 |
| `verdict.mjs` | L0 | 三值结论、退出码映射、严重度 → 结论、proof 状态合成 |
| `rules.mjs` | L0 | 12 条规则码登记表（层级 / 严重度 / 标题 / 摘要 / witness / breach / witnessKind）、`LAYER_LABELS`、`WITNESS_KINDS`、`BREACH_CODES`、`finding()` |
| `seccomp.mjs` | L0 | seccomp 领域原语：架构表（`x86_64` / `x86` / `x32` → `SCMP_ARCH_*`）、动作常量、参数比较算子（7 种）、安全允许清单（84 个系统调用）、高危系统调用组（31 个）、显式拒绝清单（`ptrace` / `unshare` / `bpf` / `mount`）、io_uring 三件套、命名空间掩码与 `CLONE_NEWUSER` / `PERSONALITY_ARG`、`argAt` / `argMatches` / `ruleLabel` / `describeSyscall` |
| `policy.mjs` | L1 | `seccompproof.policy.v1` 校验与归一化、`DIAL_SPECS` / `DEFAULTS`、`opaqueDials` / `getDial` / `setDial` / `clonePolicy` |
| `render.mjs` | L1 | 参考渲染器 `renderProfile(policy)`：把 7 个 dial 落地成确定的 OCI seccomp profile；`renderedRuleCount` / `renderedArchCount` |
| `engine.mjs` | L1 | 确定性求值器：`normalizeRequest`、`validateProgram`、`ruleMatches`、`invoke`（挂载 → 架构 → 逐条匹配，last-match-wins）、`decisionLabel` |
| `proof.mjs` | L2 | 结构证明 `provePolicy(policy)`：10 条义务 + `OPAQUE-*`、休眠时判 sound |
| `witness.mjs` | L2 | 见证搜索 `collectWitnesses(policy)`：10 个专用探针、机制谓词、受控归因（`controlled`）、`KIND_OF_CODE` / `PROBE_ATTEMPTS` / `isDeviant` / `resetDial` / `effectiveConfig` |
| `audit.mjs` | L3 | `auditPolicy` 编排、`crossCheck` 四条矛盾判据、`OBLIGATION_CODES` / `CODE_TO_OBLIGATION` |
| `report.mjs` | L4 | `renderText` / `renderJson` / `renderMarkdown` / `render` 与屏幕标签函数 |
| `cli.mjs` | L5 | `parseArgs` / `loadPolicy` / `run` / `renderRules` / `renderExplain` / `USAGE` |
| `index.mjs` | L6 | 公共 API 纯 re-export（119 个符号） |

## 被审对象

`seccompproof.policy.v1` 含 5 个 section（`default` / `allowlist` / `arch` / `ordering` / `binding`）、7 个 dial；任一 dial 可写 `"opaque"`：

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `default.defaultAction` | enum | `errno` | `errno` / `kill` / `allow` / `log` |
| `allowlist.highRisk` | enum | `denied` | `denied` / `allowed` |
| `allowlist.argFilters` | enum | `masked` | `masked` / `user-ns-open` / `personality-open` / `unfiltered` |
| `allowlist.ioUring` | enum | `denied` | `denied` / `allowed` |
| `arch.compatArch` | enum | `complete` | `complete` / `no-x32` / `native-only` |
| `ordering.explicitDeny` | enum | `after-allow` | `after-allow` / `before-allow` / `log-only` |
| `binding.scope` | enum | `enforced` | `enforced` / `opt-in` |

默认值是一份严格策略：`defaultAction=SCMP_ACT_ERRNO`（`defaultErrnoRet=1`，即 EPERM）、`architectures` 覆盖 `x86_64` + `x86` + `x32`、4 条规则——安全允许清单（84 个系统调用，ALLOW）→ `clone`（ALLOW，参数 `arg0 & 0x7e020000 == 0`，屏蔽包括 `CLONE_NEWUSER` 在内的全部命名空间标志）→ `personality`（ALLOW，参数 `arg0 == 0`）→ 显式拒绝清单（`ptrace` / `unshare` / `bpf` / `mount`，ERRNO）；`attachment.scope=enforced`。缺省的 section 按默认值补齐；未知字段、未知取值、类型不对一律 `PolicyError`（退出 2），不静默回落默认值。

## 数据流

```text
policy.json
  └─ validatePolicy()            结构校验 + 补默认值（不合法抛 PolicyError → 退出 2）
       ├─ provePolicy()          只看 dial → obligations[] + opaqueDials
       ├─ collectWitnesses()     具体系统调用请求 → renderProfile → invoke → 机制谓词 → resetDial 受控归因
       └─ crossCheck()           两层证据四条矛盾判据 → SC112 或 null
            └─ auditPolicy()     见证 → 发现（带 witness）、SC111、SC112 → 按 RULE_ORDER 排序 → verdict
                 └─ render()     text / json / markdown
                      └─ run()   stdout + 退出码
```

`auditPolicy` 返回 `{ policy, proof: { status, obligations }, witnesses, findings, opaqueDials, verdict }`（`provePolicy` 另带 `opaqueDials` 字段，审计结果在顶层给出）。

## seccomp 领域模型

被审策略在一份**固定的参考语义**上被求值（语义是模型的一部分，不是用户输入）：

| 概念 | 取值 |
|---|---|
| 架构 | `x86_64` → `SCMP_ARCH_X86_64` · `x86` → `SCMP_ARCH_X86` · `x32` → `SCMP_ARCH_X32` |
| 动作 | `SCMP_ACT_ALLOW` · `SCMP_ACT_ERRNO` · `SCMP_ACT_KILL_PROCESS` · `SCMP_ACT_LOG`；放行动作是 `ALLOW` 与 `LOG`（`LOG` 只记录不拦截） |
| 参数比较算子 | `SCMP_CMP_NE` · `SCMP_CMP_LT` · `SCMP_CMP_LE` · `SCMP_CMP_EQ` · `SCMP_CMP_GE` · `SCMP_CMP_GT` · `SCMP_CMP_MASKED_EQ` |
| 安全允许清单 | 84 个基础系统调用（`read` / `write` / `openat` / `close` / `mmap` / `exit_group` 等） |
| 高危系统调用组 | 31 个（`ptrace` / `mount` / `umount2` / `unshare` / `setns` / `bpf` / `keyctl` / `add_key` / `request_key` / `kexec_load` / `init_module` / `open_by_handle_at` / `process_vm_readv` / `pivot_root` / `userfaultfd` / `perf_event_open` / `reboot` / `swapon` / `acct` / `syslog` / `settimeofday` / `sethostname` 等） |
| 显式拒绝清单 | `ptrace` · `unshare` · `bpf` · `mount` |
| io_uring 三件套 | `io_uring_setup` · `io_uring_enter` · `io_uring_register` |
| 命名空间掩码 | `NS_MASK = 0x7e020000`（覆盖 `CLONE_NEWUSER = 0x10000000` 在内的全部命名空间标志）；`NS_MASK_WITHOUT_USER = 0x6e020000`（排除 `CLONE_NEWUSER`） |
| `personality` 参数 | `PERSONALITY_ARG = 0x8`（`PER_LINUX32`） |
| 单参数上限 | 每条规则最多 6 个参数条件（`MAX_ARGS`），参数值均为 uint32 |

- 请求里的 `arch` 必须是 `x86_64` / `x86` / `x32`，`args` 最多 6 项 uint32，否则抛 `ScenarioError`。
- 规则里的 `args` 缺省为 `[]`（无参数条件）；比较时请求缺省的参数按 0 参与运算；`SCMP_CMP_MASKED_EQ` 的语义是 `(actual & value) >>> 0 === valueTwo`。
- 参考语义只覆盖 x86_64 家族的三种 ABI；其他架构、其他比较语义（如 `SCMP_CMP_MASKED_EQ` 之外的多参组合）不在模型内。

## 参考渲染器

`renderProfile(policy)` 按固定顺序输出 `{ defaultAction, defaultErrnoRet: 1, architectures, syscalls, attachment: { scope } }`，保证报告与见证逐字节确定：

| dial 取值 | 渲染出的 profile 内容 |
|---|---|
| `default.defaultAction=errno` | `defaultAction=SCMP_ACT_ERRNO`，进入**允许清单模式** |
| `default.defaultAction=kill` | `defaultAction=SCMP_ACT_KILL_PROCESS`，进入允许清单模式 |
| `default.defaultAction=allow` | `defaultAction=SCMP_ACT_ALLOW`，进入**黑名单模式** |
| `default.defaultAction=log` | `defaultAction=SCMP_ACT_LOG`，进入黑名单模式 |
| `arch.compatArch=complete` | `architectures` 为 `SCMP_ARCH_X86_64`、`SCMP_ARCH_X86`、`SCMP_ARCH_X32`（3 个） |
| `arch.compatArch=no-x32` | `architectures` 为 `SCMP_ARCH_X86_64`、`SCMP_ARCH_X86`（2 个） |
| `arch.compatArch=native-only` | `architectures` 为 `SCMP_ARCH_X86_64`（1 个） |
| `allowlist.argFilters=masked` | `clone` 规则带 `arg0 & 0x7e020000 == 0`；`personality` 规则带 `arg0 == 0` |
| `allowlist.argFilters=user-ns-open` | `clone` 规则带 `arg0 & 0x6e020000 == 0`（排除 `CLONE_NEWUSER`）；`personality` 规则带 `arg0 == 0` |
| `allowlist.argFilters=personality-open` | `clone` 规则带 `arg0 & 0x7e020000 == 0`；`personality` 规则无参数条件 |
| `allowlist.argFilters=unfiltered` | `clone` 与 `personality` 规则都无参数条件 |
| `allowlist.highRisk=allowed` | 允许清单模式追加 `HIGH_RISK`（31 个，ALLOW）规则；黑名单模式主拒绝规则只覆盖 `EXPLICIT_DENY`（4 个） |
| `allowlist.highRisk=denied` | 允许清单模式不追加高危规则；黑名单模式主拒绝规则覆盖 `HIGH_RISK`（31 个） |
| `allowlist.ioUring=allowed` | 允许清单模式追加 `IO_URING`（3 个，ALLOW）规则；黑名单模式不追加 io_uring 拒绝规则 |
| `allowlist.ioUring=denied` | 允许清单模式不追加 io_uring 规则；黑名单模式追加 `IO_URING`（3 个，ERRNO）拒绝规则 |
| `ordering.explicitDeny=after-allow` | 允许清单模式：显式拒绝规则排在全部允许规则之后（默认 4 条：SAFE → clone → personality → EXPLICIT_DENY） |
| `ordering.explicitDeny=before-allow` | 允许清单模式：显式拒绝规则挪到最前面（`syscalls[0]`） |
| `ordering.explicitDeny=log-only` | 显式拒绝规则（黑名单模式的主拒绝规则）动作写成 `SCMP_ACT_LOG` 而不是 `SCMP_ACT_ERRNO` |
| `binding.scope=enforced` | `attachment.scope='enforced'`（每个容器都被强制挂上过滤器） |
| `binding.scope=opt-in` | `attachment.scope='opt-in'`（未显式声明的容器不挂载） |

允许清单模式的规则顺序固定为：`SAFE_ALLOWLIST` → `clone` → `personality` → [highRisk=allowed] `HIGH_RISK` → [ioUring=allowed] `IO_URING` → 显式拒绝（before-allow 时在最前）。黑名单模式固定为：主拒绝规则 → [ioUring=denied] `IO_URING`（ERRNO）。带参数条件的规则键序为 `names, action, args`，无参数条件时没有 `args` 键；参数对象键序 `index, value, valueTwo, op`。opaque dial 按默认值渲染。`renderedRuleCount(program)` 数规则条数，`renderedArchCount(program)` 数架构个数。

## 求值器

`invoke(program, rawRequest)` 按参考语义对一次系统调用请求求值：

- **请求归一化**（`normalizeRequest`）：4 个字段 `arch / name / args / seccompAttached`；`arch` 缺省 `x86_64`；`name` 必须是非空字符串；`args` 是 uint32 数组、最多 6 项、缺省 `[]`；`seccompAttached` 是布尔值、缺省 `true`；字段不认识、类型不对一律 `ScenarioError`。
- **清单校验**（`validateProgram`）：顶层只认 `defaultAction / defaultErrnoRet / architectures / syscalls / attachment` 且五个字段都必须在；`defaultAction` 必须是四种动作之一；`defaultErrnoRet` 是 uint32；`architectures` 是非空且无重复的 `SCMP_ARCH_*` 数组；`syscalls` 是数组，每条规则 `names` 非空且无重复、`action` 合法、可选 `args` 每项 `index` 为 0..5 整数、`value` / `valueTwo` 为 uint32、`op` 合法；`attachment` 只认 `scope ∈ enforced / opt-in`；不合法抛 `ManifestError`。
- **挂载检查**：`attached = program.attachment.scope === 'enforced' ? true : request.seccompAttached`；未挂载 → `deciding: 'unconfined', allowed: true, action: 'SCMP_ACT_ALLOW', rulesEvaluated: 0`（挂载检查先于架构检查）。
- **架构检查**：`archCovered = program.architectures.includes(ARCH_TO_OCI[request.arch])`；未覆盖 → `deciding: 'default'`，`allowed = isAllowingAction(defaultAction)`，`action = defaultAction`，`rule / ruleIndex = null`，`rulesEvaluated: 0`。
- **规则匹配**（`ruleMatches`）：规则 `names` 包含请求 `name`，且 `args` 里的每个条件都满足 `argMatches(spec, request.args)`（`argAt` 取第 `index` 个参数，缺省为 0）。
- **最后一条匹配的规则生效**（last-match-wins）：按 `syscalls` 顺序逐条求值（不提前短路，`rulesEvaluated` 恒等于 `rulesTotal`），记录最后一个命中的规则；全部求值后无匹配 → `deciding: 'default'`，动作回落到 `defaultAction`。
- **模式**：`mode = isAllowingAction(defaultAction) ? 'blacklist' : 'allowlist'`（只按 `defaultAction` 判定）。
- **结果**：`{ request, mode, attached, archCovered, defaultAction, rulesTotal, rulesEvaluated, allowed, deciding, ruleIndex, rule, action }`；`deciding` 为 `unconfined` / `default` / `rule-<i>`（从 1 开始）；`rule` 是程序里原规则对象的引用；`allowed` 只由最终动作决定（`ALLOW` / `LOG` 放行，`ERRNO` / `KILL_PROCESS` 拦截）。`decisionLabel(res)` 给出一行决策描述（见证与报告共用）。

## 结构证明义务

| 义务 | 对应规则码 | unsound 判据 | 休眠（sound）判据 |
|---|---|---|---|
| `P-DEFAULT-DENY` | SC101 | `defaultAction=allow` 或 `log` | — |
| `P-HIGH-RISK-DENIED` | SC102 | `highRisk=allowed` | — |
| `P-CLONE-NS-BLOCKED` | SC103 | `argFilters=user-ns-open` 或 `unfiltered` | 黑名单模式（`defaultAction=allow` / `log`）：不存在 clone 参数过滤，缺口由 SC101 的义务吸收 |
| `P-PERSONALITY-RESTRICTED` | SC104 | `argFilters=personality-open` 或 `unfiltered` | 黑名单模式：不存在 personality 参数过滤，缺口由 SC101 的义务吸收 |
| `P-IO-URING-DENIED` | SC105 | `ioUring=allowed` | — |
| `P-X32-COVERED` | SC106 | `compatArch=no-x32` 或 `native-only` 且默认动作放行 | 默认拒绝（`defaultAction=errno` / `kill`）：x32 请求回落到拒绝动作，未覆盖不构成放行 |
| `P-X86-COVERED` | SC107 | `compatArch=native-only` 且默认动作放行 | `compatArch=no-x32`（x86 仍被覆盖）；或默认拒绝 |
| `P-DENY-NOT-SHADOWED` | SC108 | `explicitDeny=before-allow` 且 `highRisk=allowed` | 黑名单模式（没有允许规则可覆盖拒绝规则）；或 `highRisk=denied`（没有允许高危系统调用的规则，位置不可观测） |
| `P-DENY-ACTION-ERRNO` | SC109 | `explicitDeny=log-only` | — |
| `P-PROFILE-ENFORCED` | SC110 | `scope=opt-in` | — |

opaque 语义：`<dial>=opaque` 让对应的 `OPAQUE-<dial>` 为 `unproven`，并阻塞依赖它的义务（每条义务只依赖自己的 dial）：`P-DEFAULT-DENY` 依赖 `defaultAction`；`P-HIGH-RISK-DENIED` 依赖 `highRisk`；`P-CLONE-NS-BLOCKED` 与 `P-PERSONALITY-RESTRICTED` 依赖 `argFilters`；`P-IO-URING-DENIED` 依赖 `ioUring`；`P-X32-COVERED` 与 `P-X86-COVERED` 依赖 `compatArch`；`P-DENY-NOT-SHADOWED` 与 `P-DENY-ACTION-ERRNO` 依赖 `explicitDeny`；`P-PROFILE-ENFORCED` 依赖 `scope`。`OPAQUE-*` 条目按 `DIAL_SPECS` 登记顺序排在最前，随后是 10 条义务按 `OBLIGATION_SPECS` 原顺序。休眠与 opaque 的边界：相关 dial 为 opaque 时义务判 `unproven` 而不是休眠。

## 见证探针

每条带见证形态的规则码配一个专用探针；探针只在**自己的 dial 恰好等于要检测的偏离值**时触发（`probe.values.includes(getDial(policy, probe.own))` 不成立直接跳过）。`own` 是根因 dial；`mechanism` 只读求值器的观测（`allowed` / `deciding` / `request` / `archCovered` / `rule`）与渲染出的 profile。

| 规则码 | 形态 | own dial（触发值） | 具体系统调用请求 | 机制谓词（观测） |
|---|---|---|---|---|
| SC101 | `default-allow` | `defaultAction`（`allow` / `log`） | 架构 x86_64 调用 `kcmp`（无参数） | 放行且 `deciding === 'default'` 且请求名是 `kcmp` |
| SC102 | `high-risk-allowed` | `highRisk`（`allowed`） | 调用 `keyctl` | 放行且请求名是 `keyctl` 且（`deciding === 'default'` 或命中规则 `action === 'SCMP_ACT_ALLOW'`） |
| SC103 | `clone-namespace-open` | `argFilters`（`user-ns-open` / `unfiltered`） | 调用 `clone`，参数 `[0x10000000]` | 放行且请求名是 `clone` 且命中规则 `action === 'SCMP_ACT_ALLOW'` |
| SC104 | `personality-open` | `argFilters`（`personality-open` / `unfiltered`） | 调用 `personality`，参数 `[0x8]` | 放行且请求名是 `personality` 且命中规则 `action === 'SCMP_ACT_ALLOW'` |
| SC105 | `io-uring-allowed` | `ioUring`（`allowed`） | 调用 `io_uring_setup` | 放行且请求名是 `io_uring_setup` |
| SC106 | `x32-abi-uncovered` | `compatArch`（`no-x32` / `native-only`） | 架构 x32 调用 `ptrace` | 放行且 `archCovered === false` 且请求架构是 `x32` |
| SC107 | `x86-compat-uncovered` | `compatArch`（`native-only`） | 架构 x86 调用 `ptrace` | 放行且 `archCovered === false` 且请求架构是 `x86` |
| SC108 | `deny-rule-shadowed` | `explicitDeny`（`before-allow`） | 调用 `ptrace` | 放行且请求名是 `ptrace` 且命中规则 `action === 'SCMP_ACT_ALLOW'` 且渲染出的 profile 里存在覆盖 `ptrace` 而动作不是 `SCMP_ACT_ALLOW` 的规则 |
| SC109 | `deny-rule-log-only` | `explicitDeny`（`log-only`） | 调用 `ptrace` | 放行且请求名是 `ptrace` 且命中规则 `action === 'SCMP_ACT_LOG'` |
| SC110 | `profile-opt-in-unconfined` | `scope`（`opt-in`） | 调用 `ptrace`，`seccompAttached: false` | 放行且 `deciding === 'unconfined'` |

受控归因：`collectWitnesses` 先要求 `probe.values.includes(getDial(policy, own))`；求值命中机制后，把 `own` 复位为默认值（`resetDial`）重跑同一请求——若该请求不再命中同一机制则记为 `necessity: 'controlled'`；若复位后仍命中则跳过（说明该偏离被别的缺口吸收，不该归因于本 dial）。见证对象字段顺序固定：`kind, rootDial, necessity, attempt, allowed, deciding, action, archCovered, attached, ruleIndex, rule, rulesEvaluated, renderedRules, renderedArches, config`。

## 交叉核对四条判据

`crossCheck(proof, witnesses, findings)` 依次检查，任一成立返回说明字符串（审计据此发 `SC112`）：

1. 某条义务 `unsound`，但对应规则码一条见证也没有；
2. 有见证，但 `proof.status === 'sound'`；
3. 带 `witnessKind` 的发现，没有对应码见证，或见证形态不匹配；
4. 见证复现了某规则码，但对应义务状态不是 `unsound`（义务缺失则跳过）。

## 报告与 CLI

- 文本报告固定首行 `策略：<name>`、第二行 `结论：<符号> <verdict>（结构证明 …｜见证 N 条｜发现 M 条）`、末行 `退出码：N`；发现按「会改变结论 / 提示 / 模型外行为与弃权」分组；每条见证打印请求、观测（放行 / 拦截 · 命中第几条规则 · 规则原文）与受控归因；`--verbose` 追加见证类型、根因 dial、逐条求值规则数 / 渲染规则条数 / 架构数与全部结构证明义务。
- JSON 报告 schema `seccompproof.report.v1`；无见证的发现（SC111 / SC112）不带 `witness` 键。
- Markdown 报告含义务表、发现表与 `## 可复现系统调用见证`。
- CLI 退出码：`run(argv)` 返回 `{ stdout, exitCode }`，`bin/seccompproof.mjs` 负责打印并把异常映射到 stderr `错误：…` + `退出码：2`。

## 门禁

`npm run gates` 依次执行七道门禁：`test`（137 个用例）→ `sync`（规则码四处一致 + 14 模块分层 + 夹具命中）→ `check:readme`（console 块逐字节 + 用例三向对齐 + 树 sha256 前后一致）→ `mutate`（源码变异 + 对账受控实验）→ `stress`（CLI 命令三轮逐字节 + 库级确定性 + 比对器受控实验）→ `crosscheck`（独立参考实现：语义向量 / 求值网格 / 见证重放 / 网格不变量 / 受控实验）→ `demo`（24 场景）。
