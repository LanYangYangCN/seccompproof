# seccompproof

审一份 **容器 seccomp 策略声明**（`seccompproof.policy.v1`）—— `defaultAction` 放成 `allow` 或 `log` 让未命中规则的系统调用直接放行、`highRisk=allowed` 把 31 个高危系统调用写进允许路径、`argFilters` 放成 `user-ns-open` / `personality-open` / `unfiltered` 让 `clone` 掩码排除 `CLONE_NEWUSER` 或 `personality` 失去参数条件、`ioUring=allowed` 放行 `io_uring` 三件套、`compatArch` 漏掉 `x32` / `x86` 兼容 ABI、`explicitDeny=before-allow` 让后面的允许规则覆盖显式拒绝或 `log-only` 把拒绝写成只记录、`scope=opt-in` 让未声明的容器 unconfined：**有没有一条具体系统调用请求被渲染出的 OCI seccomp profile 放行、却越过了策略声称把守的系统调用边界？**

两层互相独立的证据交叉核对：**结构证明**只读 dial，**见证搜索**构造具体系统调用请求、真跑参考渲染器 + 确定性求值器。结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法退出 2；`bypassable > unproven > sound`，「不知道」永不折叠成 `sound`。

- 零运行时依赖、纯 ESM、离线、确定性（无时钟、无网络、无临时路径）
- Node.js ≥ 20.6，MIT
- 137 个用例（`node:test`，14 个测试文件）+ 七道门禁

## 它回答什么

| 问题 | 回答 |
|---|---|
| `defaultAction=allow` / `log` 会怎样？ | SC101：未命中任何规则的系统调用 `kcmp` 被直接放行（`log` 只记录不拦截，同样放行）—— 具体系统调用请求真跑求值器复现 |
| `highRisk=allowed` 会怎样？ | SC102：31 个高危系统调用被写进允许路径，`keyctl` 被放行 |
| `argFilters=user-ns-open` 会怎样？ | SC103：`clone` 掩码排除 `CLONE_NEWUSER`，`clone(0x10000000)` 可创建用户命名空间 |
| `argFilters=personality-open` 会怎样？ | SC104：`personality` 规则没有参数条件，`personality(0x8)` 被放行 |
| `ioUring=allowed` 会怎样？ | SC105：`io_uring_setup` / `io_uring_enter` / `io_uring_register` 被放进允许路径 |
| `compatArch=no-x32` 会怎样？ | SC106：`architectures` 未覆盖 `SCMP_ARCH_X32`，x32 ABI 的 `ptrace` 回落到默认放行动作 |
| `compatArch=native-only` 会怎样？ | SC107：`architectures` 未覆盖 `SCMP_ARCH_X86`，32 位兼容 ABI 的 `ptrace` 回落到默认放行动作 |
| `explicitDeny=before-allow` 会怎样？ | SC108：显式拒绝规则放在允许规则之前，后面的 `HIGH_RISK` 允许规则覆盖了 `ptrace` 的拒绝 |
| `explicitDeny=log-only` 会怎样？ | SC109：显式拒绝规则的动作被写成 `SCMP_ACT_LOG`（放行并记录），`ptrace` 被放行 |
| `scope=opt-in` 会怎样？ | SC110：未显式声明 `seccompProfile` 的容器不挂载过滤器（unconfined），`ptrace` 被直接放行 |
| 某个 dial 写成 `"opaque"` 呢？ | SC111：该处行为不在模型内 → `unproven`(3)，不冒充 `sound` |
| 两层证据互相矛盾呢？ | SC112：弃权 → `unproven`(3) |

## 快速开始

不需要安装任何依赖：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/sound-strict.json
策略：sound-strict
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未构造出「被 seccomp 规则放行、却越过策略声称把守的系统调用边界」的调用请求。
退出码：0
```

一条缺陷（`argFilters=user-ns-open`）：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/sc103-clone-user-ns.json
策略：sc103-clone-user-ns
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] SC103 clone-namespace-open（允许清单层）
      尝试架构 x86_64 调用 clone(0x10000000)被放行：argFilters=user-ns-open|unfiltered 让 clone 规则缺命名空间掩码或掩码排除 CLONE_NEWUSER，clone(0x10000000) 被放行
      请求：架构 x86_64 调用 clone(0x10000000)
      观测：放行｜命中第 2 条规则（clone → SCMP_ACT_ALLOW）
      归因：只把 argFilters 改回默认值后，该调用不再命中同一机制（受控）

退出码：1
```

五处偏离叠加（`highRisk` + `argFilters` + `ioUring` + `explicitDeny` + `scope`）：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/multi-bypass.json
策略：multi-bypass
结论：✘ bypassable（结构证明 unsound｜见证 6 条｜发现 6 条）

── 会改变结论的发现（6）──────────────────────────────
  [严重] SC102 high-risk-syscall-allowed（允许清单层）
      尝试架构 x86_64 调用 keyctl（无参数）被放行：highRisk=allowed 把高危系统调用组写进允许路径，keyctl 这类高危调用被放行
      请求：架构 x86_64 调用 keyctl（无参数）
      观测：放行｜命中第 5 条规则（ptrace, mount 等 31 个 → SCMP_ACT_ALLOW）
      归因：只把 highRisk 改回默认值后，该调用不再命中同一机制（受控）
  [严重] SC103 clone-namespace-open（允许清单层）
      尝试架构 x86_64 调用 clone(0x10000000)被放行：argFilters=user-ns-open|unfiltered 让 clone 规则缺命名空间掩码或掩码排除 CLONE_NEWUSER，clone(0x10000000) 被放行
      请求：架构 x86_64 调用 clone(0x10000000)
      观测：放行｜命中第 3 条规则（clone → SCMP_ACT_ALLOW）
      归因：只把 argFilters 改回默认值后，该调用不再命中同一机制（受控）
  [严重] SC104 personality-open（允许清单层）
      尝试架构 x86_64 调用 personality(0x8)被放行：argFilters=personality-open|unfiltered 让 personality 规则没有参数条件，personality(0x8) 被放行
      请求：架构 x86_64 调用 personality(0x8)
      观测：放行｜命中第 4 条规则（personality → SCMP_ACT_ALLOW）
      归因：只把 argFilters 改回默认值后，该调用不再命中同一机制（受控）
  [错误] SC105 io-uring-allowed（允许清单层）
      尝试架构 x86_64 调用 io_uring_setup（无参数）被放行：ioUring=allowed 把 io_uring_setup / io_uring_enter / io_uring_register 写进允许路径，io_uring_setup 被放行
      请求：架构 x86_64 调用 io_uring_setup（无参数）
      观测：放行｜命中第 6 条规则（io_uring_setup, io_uring_enter, io_uring_register → SCMP_ACT_ALLOW）
      归因：只把 ioUring 改回默认值后，该调用不再命中同一机制（受控）
  [严重] SC108 deny-rule-shadowed（规则顺序层）
      尝试架构 x86_64 调用 ptrace（无参数）被放行：explicitDeny=before-allow 把显式拒绝规则放在允许规则之前，后面的 HIGH_RISK 允许规则覆盖了 ptrace 的拒绝
      请求：架构 x86_64 调用 ptrace（无参数）
      观测：放行｜命中第 5 条规则（ptrace, mount 等 31 个 → SCMP_ACT_ALLOW）
      归因：只把 explicitDeny 改回默认值后，该调用不再命中同一机制（受控）
  [严重] SC110 profile-opt-in-unconfined（挂载层）
      尝试架构 x86_64 调用 ptrace（无参数）被放行：scope=opt-in 时未显式声明 seccompProfile 的容器不挂载过滤器（unconfined），ptrace 被直接放行
      请求：架构 x86_64 调用 ptrace（无参数）
      观测：放行｜容器未挂载 seccomp 过滤器（unconfined）
      归因：只把 scope 改回默认值后，该调用不再命中同一机制（受控）

退出码：1
```

模型外行为（opaque dial）→ `unproven`，退出码 3：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/sc111-opaque-multi.json
策略：sc111-opaque-multi
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] SC111 opaque-dial（元层）
      策略声明了模型外行为：defaultAction、scope

  声明为 opaque 的 dial：defaultAction、scope
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

策略结构不合法 → 退出码 2（不静默回落默认值）：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/invalid-enum-value.json
错误：defaultAction 必须是 errno / kill / allow / log 或 "opaque"（收到 "trap"）
退出码：2
```

`--quiet` 只折叠发现列表，不折叠退出码行：

```console
$ node bin/seccompproof.mjs audit examples/fixtures/multi-bypass-all.json --quiet
结论：bypassable
退出码：1
```

其它命令（输出见 `node bin/seccompproof.mjs --help`）：

```sh
node bin/seccompproof.mjs audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
node bin/seccompproof.mjs rules [--format text|json|markdown]
node bin/seccompproof.mjs explain SC103
node bin/seccompproof.mjs --version | --help
node examples/demo.mjs        # 24 个场景端到端演示
npm run gates                 # 七道门禁
```

## 策略 schema

`seccompproof.policy.v1` 含 5 个 section、7 个 dial；任一 dial 都可以写成 `"opaque"`。缺省字段取默认值（一份严格策略），`name` 缺省为 `unnamed`；未知字段 / 未知取值 / 类型不对一律退出 2。

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `default.defaultAction` | enum | `errno` | `errno` / `kill` / `allow` / `log` |
| `allowlist.highRisk` | enum | `denied` | `denied` / `allowed` |
| `allowlist.argFilters` | enum | `masked` | `masked` / `user-ns-open` / `personality-open` / `unfiltered` |
| `allowlist.ioUring` | enum | `denied` | `denied` / `allowed` |
| `arch.compatArch` | enum | `complete` | `complete` / `no-x32` / `native-only` |
| `ordering.explicitDeny` | enum | `after-allow` | `after-allow` / `before-allow` / `log-only` |
| `binding.scope` | enum | `enforced` | `enforced` / `opt-in` |

示例（`examples/fixtures/sound-strict.json`）：

```json
{
  "schema": "seccompproof.policy.v1",
  "name": "sound-strict",
  "default": {
    "defaultAction": "errno"
  },
  "allowlist": {
    "highRisk": "denied",
    "argFilters": "masked",
    "ioUring": "denied"
  },
  "arch": {
    "compatArch": "complete"
  },
  "ordering": {
    "explicitDeny": "after-allow"
  },
  "binding": {
    "scope": "enforced"
  }
}
```

## 规则码总表

| 规则码 | 层级 | 严重度 | 标题 | 摘要 |
|---|---|---|---|---|
| `SC101` | default | critical | default-allow | default.defaultAction=allow\|log：默认动作放行（SCMP_ACT_LOG 只记录不拦截），未命中任何规则的系统调用 kcmp 被直接放行 |
| `SC102` | allowlist | critical | high-risk-syscall-allowed | allowlist.highRisk=allowed：高危系统调用组被放进允许路径，keyctl 这类高危调用被放行 |
| `SC103` | allowlist | critical | clone-namespace-open | allowlist.argFilters=user-ns-open\|unfiltered：clone 规则缺命名空间掩码或掩码排除了 CLONE_NEWUSER，clone(0x10000000) 被放行 |
| `SC104` | allowlist | critical | personality-open | allowlist.argFilters=personality-open\|unfiltered：personality 规则没有参数条件，personality(0x8) 被放行 |
| `SC105` | allowlist | error | io-uring-allowed | allowlist.ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径，io_uring_setup 被放行 |
| `SC106` | arch | error | x32-abi-uncovered | arch.compatArch=no-x32\|native-only：architectures 未覆盖 SCMP_ARCH_X32，默认放行时 x32 ABI 的 ptrace 回落到默认动作被放行 |
| `SC107` | arch | error | x86-compat-uncovered | arch.compatArch=native-only：architectures 未覆盖 SCMP_ARCH_X86，默认放行时 32 位兼容 ABI 的 ptrace 回落到默认动作被放行 |
| `SC108` | ordering | critical | deny-rule-shadowed | ordering.explicitDeny=before-allow：显式拒绝规则放在允许规则之前，后面的高危系统调用允许规则覆盖了 ptrace 的拒绝 |
| `SC109` | ordering | critical | deny-rule-log-only | ordering.explicitDeny=log-only：显式拒绝规则的动作被写成 SCMP_ACT_LOG（放行并记录），ptrace 被放行 |
| `SC110` | binding | critical | profile-opt-in-unconfined | binding.scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined），ptrace 被直接放行 |
| `SC111` | meta | unproven | opaque-dial | 某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权 |
| `SC112` | meta | unproven | proof-witness-contradiction | 结构证明与见证搜索互相矛盾（证明判 unsound 但造不出见证 / 有见证但证明判 sound / 见证缺少对应形态 / 见证对应义务不是 unsound） |

## 两层证据

1. **结构证明**（`src/proof.mjs`）：只读 7 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 `OPAQUE-*`。不构造系统调用请求、不 import 渲染器 / 求值器 / 见证搜索。休眠的缺口判 `sound`：黑名单模式（`defaultAction=allow` / `log`）时 SC103 / SC104 / SC108 义务休眠（由 SC101 的义务吸收）；默认拒绝时 SC106 / SC107 义务休眠；`highRisk=denied` 时 SC108 义务休眠；`compatArch=no-x32` 时 SC107 义务休眠。opaque 阻塞依赖它的义务。
2. **见证搜索**（`src/witness.mjs`）：每条带形态的规则码配一个专用探针（固定架构 + 固定系统调用名 + 固定参数 + 固定 `seccompAttached`），只在根因 dial 恰好等于要检测的偏离值时触发；用 `renderProfile` 把策略渲染成规范 OCI seccomp profile，真跑 `invoke`；机制谓词只读求值观测（放行 / `deciding` / 命中规则 / `archCovered`）与渲染出的 profile。
3. **受控归因**：只把根因 dial 改回默认值（`resetDial`）重跑同一请求——若该请求不再命中同一机制则记为 `necessity: 'controlled'`；复位后仍命中则跳过（说明该偏离被别的缺口吸收，不该归因于本 dial）。
4. **交叉核对**（`src/audit.mjs`）：四条判据任一成立 → `SC112`。发现只来自见证、opaque（`SC111`）与矛盾（`SC112`），没有见证的规则码不出发现。

## 模型边界

本工具只审「一份 seccomp 策略声明」本身：**不调用 `docker` / `runc` / `containerd` / `kubectl`、不读线上 profile 文件、不做 `strace` 模拟、不做 drift 比对**。以下观察故意不收：

- 线上容器运行时实际生效的 profile 与默认 profile 合并后的结果；本工具只按 `renderProfile` 的参考渲染规则把 dial 落地；
- 内核 seccomp 的全部语义细节（`SECCOMP_RET_TRACE` / `SECCOMP_RET_TRAP` / `SECCOMP_RET_USER_NOTIF` 等返回动作、`ptrace` 与 `seccomp` 的交互、TSYNC、filter 叠加、参数高 32 位的 `arg_hi`、每个架构独立的 syscall 编号表）；本工具按名字匹配，不映射系统调用号；
- 其他隔离层（AppArmor / SELinux / capabilities / namespaces / cgroups / LSM）；
- 策略之外的东西（镜像内容、容器运行时配置、`seccompProfile` 字段是否真的被编排平台下发）；
- 可用性（策略过严导致正常业务跑不了）不在结论里。

## 目录结构

```text
seccompproof/
├── bin/seccompproof.mjs         CLI 入口
├── src/                         14 个模块，L0–L6 依赖分层（见 ARCHITECTURE.md）
├── examples/
│   ├── demo.mjs                 24 个场景端到端演示
│   └── fixtures/                42 份夹具：24 合法 + 18 非法
├── scripts/
│   ├── check-rules-sync.mjs     门禁②：规则码四处一致 + 分层 + 夹具命中
│   ├── check-readme-commands.mjs 门禁③：README console 块逐字节 + 用例三向对齐 + 树 sha256
│   ├── mutate.mjs               门禁④：源码变异 + 对账脚本受控实验
│   ├── stress.mjs               门禁⑤：CLI 三轮逐字节 + 库级确定性 + 换 cwd/TMPDIR
│   └── crosscheck.mjs           门禁⑥：独立参考实现交叉核对
├── test/                        14 个测试文件、137 个用例（node:test）
├── ARCHITECTURE.md              分层表、被审对象、渲染器 / 求值器 / 义务 / 探针判据
├── README.md
└── LICENSE
```

## 门禁

`npm run gates` 依次执行七道门禁，全部离线、零网络：

| 门禁 | 命令 | 查什么 |
|---|---|---|
| ① test | `npm test` | 137 个用例（node:test） |
| ② sync | `npm run sync` | 12 条规则码在 rules / witness / audit / README 四处一致；14 个模块的 import 方向与 ARCHITECTURE.md 分层表一致；每条 `fixture` 规则被合法夹具真实命中 |
| ③ check:readme | `npm run check:readme` | 每个 ```console 块真跑逐字节比对；用例数三向对齐（文档 = 静态计数 = 实跑）；项目树 sha256 前后一致 |
| ④ mutate | `npm run mutate` | 故意把实现改坏，验证测试红在该红的用例上；对 `check-rules-sync.mjs` 做受控实验确认它真的会报红 |
| ⑤ stress | `npm run stress` | 全部命令 × 3 轮逐字节相同；库级重跑一致；比对器自测；换 cwd / TMPDIR 输出不变 |
| ⑥ crosscheck | `npm run crosscheck` | 独立参考实现：语义向量、策略 × 请求求值网格、夹具见证重放、网格不变量、受控实验 |
| ⑦ demo | `npm run demo` | 24 个场景断言「结论 + 退出码 + 规则码数组」 |

## 设计原则

- **两层证据独立**：结构证明与见证搜索不共享推导路径，矛盾即弃权（SC112），绝不冒充 `sound`。
- **不知道 ≠ 没问题**：opaque dial → `unproven`(3)；空输入 / 空策略也不静默通过。
- **数字从执行长出来**：文档里的用例数、夹具数、命令数、网格规模都由门禁实跑核对。
- **零运行时依赖**：只用 Node 内置模块，离线可用，输出逐字节确定。

## License

MIT © 2026 LanYangYangCN
