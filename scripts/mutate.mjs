#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试红在该红的用例上；并对 scripts/check-rules-sync.mjs 做受控实验，
// 确认它的每条断言都能被证伪（否则「门禁通过」只是空话，铁律 11/127/130）。
//
// 每条变异：{ id, why, file, find, replace, expect }。
//   · find 必须在目标文件里恰好出现一次（--lint 会先核对，避免变异落到另一个函数上，铁律 159）；
//   · expect 必须是 test/*.test.mjs 里逐字存在的用例名，且该用例必须真的因为这次变异而变红。
// 状态：
//   被杀 —— 测试失败，且失败集合包含 expect 用例；
//   存活 —— 测试仍然全绿（变异等价或断言不足，不允许留着）；
//   指错 —— 测试红了，但红在别的用例上（说明 expect 选错或变异打到了别处）；
//   无效 —— find 在目标文件里出现次数不是 1（变异没落下去）。
//
// 对账受控实验（SYNC_EXPERIMENTS）：把 check-rules-sync.mjs 的每类检查各改坏一处，确认脚本真的报红。
//
// 用法：
//   node scripts/mutate.mjs                 # 全量
//   node scripts/mutate.mjs V001,V002,S01   # 只跑指定 id
//   node scripts/mutate.mjs --lint          # 只核对 find 唯一性与 expect 合法性
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const T = {
  version: 'version：VERSION 与 package.json 一致',
  errors: 'errors：四类错误的 name 与 code',
  effect: 'verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）',
  verdictFindings: 'verdict：verdictFromFindings 优先级 bypassable > unproven > sound',
  exitCode: 'verdict：exitCodeForVerdict 与未知结论回落 2',
  combine: 'verdict：combineProofStatuses 合成顺序 unsound > unproven > sound',
  findingThrow: 'rules：finding 构造 —— 键序固定、witness 条件展开、未知规则码抛错',
  findingWitness: 'finding：带 witness 才出现 witness 键，字段与规则表一致',
  rulesDist: 'rules：层级 / 严重度分布固定',
  rulesLayers: '规则表：层级分布（default/allowlist/arch/ordering/binding/meta）与 meta 只放弃权',
  rulesKinds: '规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复',
  rulesLabels: '规则表：LAYER_LABELS 覆盖每个层级且含中文说明',
  rulesBreach: '规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码',
  rulesOrder: 'rules：12 条规则码 SC101..SC112 按登记顺序排列',
  seccompConst: 'seccomp：常量固定（架构映射 / 动作 / 掩码 / 三张系统调用清单）',
  seccompGuards: 'seccomp：isPlainObject / isNonEmptyString / isUint32 / isArch / isOciArch / isAction / isOp',
  seccompAllowing: 'seccomp：isAllowingAction 只认 ALLOW 与 LOG',
  seccompArgAt: 'seccomp：argAt 缺省为 0，argMatches 七种比较语义',
  seccompMasked: 'seccomp：argMatches 的 MASKED_EQ 按无符号 32 位判 (arg & value) === valueTwo',
  seccompRuleLabel: 'seccomp：ruleLabel 三个以内全列、超过三个折叠',
  seccompDescribe: 'seccomp：describeSyscall 无参数与有参数两种描述',
  polConst: 'policy：常量 SCHEMA / SECTIONS / OPAQUE 固定',
  polDefaults: 'policy：默认值是一份严格策略（DIAL_SPECS 7 项，默认与 DEFAULTS 一致）',
  polMinimal: 'policy：minimal 归一为全默认值，缺 name 时为 unnamed，不修改输入',
  polEnum: 'policy：enum dial 非法取值 / 非字符串抛 PolicyError',
  polOpaque: 'policy：opaque 对全部 dial 都合法，opaqueDials 按登记顺序',
  polUnknown: 'policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError',
  polSchema: 'policy：schema 不符 / name 非空字符串校验',
  polGet: 'policy：getDial 读原始值（含 opaque）并拒绝未登记 dial',
  polSet: 'policy：setDial 返回新策略、不修改原策略',
  polClone: 'policy：clonePolicy 深拷贝且键序稳定',
  polMsg: 'policy：opaque 之外的非法值文案带可选值与收到值',
  polSectionDefault: 'policy：每个 section 的 dial 都能独立缺省',
  rdDefault: 'render：默认严格策略渲染 —— 4 条允许规则 + 1 条显式拒绝，默认动作 ERRNO、3 个架构',
  rdAction: 'render：defaultAction 四值映射到动作常量，defaultErrnoRet 恒为 1',
  rdArch: 'render：compatArch 三值映射到 architectures',
  rdArgFilters: 'render：argFilters 四值映射到 clone / personality 参数条件',
  rdAllowRules: 'render：highRisk=allowed 追加 HIGH_RISK 允许规则，ioUring=allowed 追加 IO_URING 允许规则',
  rdOrder: 'render：explicitDeny 三值映射到拒绝规则位置与动作',
  rdBlacklist: 'render：黑名单模式（allow / log）渲染主拒绝规则，highRisk 与 ioUring 决定覆盖范围',
  rdScope: 'render：scope 映射到 attachment.scope；opaque 按默认值渲染，不修改策略',
  rdCount: 'render：renderedRuleCount / renderedArchCount 计数',
  enReq: 'engine：normalizeRequest 校验字段并拒绝不合法请求',
  enNorm: 'engine：normalizeRequest 归一默认值（arch=x86_64、args=[]、seccompAttached=true）',
  enValidate: 'engine：validateProgram 接受合法程序并拒绝非法结构',
  enRule: 'engine：ruleMatches 名字与全部参数条件都成立才命中',
  enStrict: 'engine：invoke 默认严格策略 —— SAFE 放行、clone 带 NEWUSER 拦截、personality(8) 拦截、ptrace 拦截',
  enLast: 'engine：invoke last-match-wins（后一条匹配的规则生效）',
  enDefault: 'engine：invoke 未命中规则回落到默认动作（allow / log 放行，errno / kill 拦截）',
  enArch: 'engine：invoke 架构未覆盖回落到默认动作，rulesEvaluated=0',
  enUnconfined: 'engine：invoke scope=opt-in 且 seccompAttached=false → unconfined 放行',
  enEnforced: 'engine：invoke scope=enforced 忽略 seccompAttached=false',
  enLogAllow: 'engine：invoke 按 SCMP_ACT_LOG 判放行、按 ERRNO / KILL 判拦截',
  enShape: 'engine：invoke 返回字段与键序固定',
  enLabel: 'engine：decisionLabel 四种文案契约',
  prSpecs: 'proof：OBLIGATION_SPECS 10 条义务、id / code / dependsOn 固定',
  prDefault: 'proof：默认严格策略 10 条义务全 sound，status sound，opaqueDials 空',
  prDeviate: 'proof：每个 dial 偏离默认值时对应义务判 unsound，其余保持 sound',
  prBlacklist: 'proof：黑名单模式（allow|log）休眠 SC103 / SC104 / SC108 的义务',
  prShadow: 'proof：highRisk=denied 时 SC108 义务休眠，before-allow 不判 unsound',
  prArchDormant: 'proof：默认拒绝时未覆盖架构 SC106 / SC107 休眠，no-x32 时 SC107 仍 sound',
  prOpaqueOne: 'proof：单个 dial opaque —— OPAQUE-* 排最前，依赖它的义务判 unproven',
  prOpaqueArg: 'proof：argFilters opaque 同时阻塞 SC103 与 SC104 两条义务',
  prPriority: 'proof：unsound 与 opaque 同时存在时 status 仍为 unsound（优先级 unsound > unproven）',
  prOpaqueNoDefault: 'proof：opaque 的 dial 不再按默认值求值',
  wiKinds: 'witness：KIND_OF_CODE 覆盖 10 条 breach 规则码，形态名与规则表 witnessKind 一一对应',
  wiAttempts: 'witness：ALL_DIALS 等于 DIAL_NAMES，PROBE_ATTEMPTS 是归一化后的 10 条系统调用请求',
  wiDeviant: 'witness：isDeviant 只把偏离默认值的非 opaque 取值算作偏离',
  wiReset: 'witness：resetDial 只把一个 dial 改回默认值，返回新策略且不修改原策略',
  wiConfig: 'witness：effectiveConfig 按 DIAL_NAMES 顺序给出 7 个 dial 的当前取值（含 opaque）',
  wiEval: 'witness：evaluateProbe 用参考渲染器与求值器真跑探针，未知探针返回 null',
  wiAllowed: 'witness：allowedFor 要求调用被放行且机制谓词成立',
  wiSingle: 'witness：单缺陷夹具各自只产出对应规则码的一条见证',
  wi103: 'witness：SC103 见证字段契约（键序 / 请求 / 规则 / 计数 / config / 文案）',
  wi104: 'witness：SC104 见证（personality 规则没有参数条件）',
  wi109: 'witness：SC109 见证（显式拒绝规则的动作被写成 SCMP_ACT_LOG）',
  wi108: 'witness：SC108 见证（显式拒绝被后置的高危允许规则覆盖），与 SC102 共用同一条命中规则',
  wiArch: 'witness：架构未覆盖见证 SC106 / SC107（archCovered=false，逐条求值 0）',
  wi110: 'witness：SC110 见证（unconfined：attached=false、未逐条求值）',
  wiMulti: 'witness：multi-bypass 六条见证与 multi-bypass-all 七条见证的规则码顺序与命中位置',
  wiDormant: 'witness：休眠策略不产出见证（arch-by-deny / shadow-by-highrisk-denied / argfilters-by-blacklist）',
  wiOpaque: 'witness：opaque dial 不产出对应见证，也不按默认值求值',
  wiControl: 'witness：受控归因 —— 每条见证只把根因 dial 改回默认值后不再命中同一机制',
  auObligation: 'audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 把每条义务映射到唯一规则码',
  auCross0: 'audit：crossCheck 在两层证据一致时返回 null',
  auCross1: 'audit：crossCheck 义务 unsound 但没有对应见证时报矛盾',
  auCross2: 'audit：crossCheck 有见证但结构证明判 sound 时报矛盾',
  auCross3: 'audit：crossCheck 发现缺少见证或见证形态不符时报矛盾',
  auCross4: 'audit：crossCheck 见证对应的义务不是 unsound 时报矛盾',
  auShape: 'audit：auditPolicy 输出键序与字段契约（minimal 严格策略）',
  auSingle: 'audit：auditPolicy 对单缺陷夹具产出一条发现（subject=根因 dial，witness 透传）',
  auOrder: 'audit：auditPolicy 的发现按 RULE_ORDER 排序（多发现夹具）',
  auOpaque: 'audit：auditPolicy 的 SC111（opaque）—— subject=policy、无 witness 键、opaqueDials 按登记顺序',
  auMixed: 'audit：unsafe-plus-opaque 与 opaque-deny-with-shadow 同时给出真发现与 SC111',
  auTable: 'audit：auditPolicy 三值结论与退出码映射（全部 24 份合法夹具）',
  auSC112: 'audit：SC112 是元层 unproven 规则（witness=mutation、无 witnessKind、finding 不带 witness）',
  rpMarks: 'report：VERDICT_MARK / PROOF_MARK / severityTag / layerShort 映射',
  rpLabels: 'report：requestLabel 与 necessityLabel',
  rpObs: 'report：observationLabel 五个分支（unconfined / 命中规则 / 缺下标 / 架构未覆盖 / 默认回落）',
  rpFinding: 'report：renderFinding —— 有见证 5 行、verbose 6 行、元层 2 行',
  rpSound: 'report：renderText sound 报告逐行契约（minimal）',
  rpBypass: 'report：renderText bypassable 报告逐行契约（sc101-default-allow）',
  rpUnproven: 'report：renderText unproven 报告逐行契约（sc111-opaque-single）',
  rpMixed: 'report：renderText 同时有真发现与 opaque 时两段都出现，退出码按 bypassable（unsafe-plus-opaque）',
  rpVerbose: 'report：renderText --verbose 追加结构证明义务段（10 条，不改变结论行）',
  rpJson: 'report：renderJson 键序、schema、exitCode、witnessCount 与原始结果一致',
  rpMd: 'report：renderMarkdown —— 标题、结论、义务表、发现表与见证列表（multi-bypass）',
  rpMdPlaceholder: 'report：renderMarkdown sound 占位与 unproven 行（minimal / sc111-opaque-single）',
  rpDispatch: 'report：render 按 format 分派（text / json / markdown / md / 未知回落 text）',
  rpDeterminism: 'report：确定性 —— 同一结果多次渲染逐字节相同',
  clParse: 'cli：parseArgs 默认值与选项解析',
  clParseErr: 'cli：parseArgs 非法参数文案',
  clLoad: 'cli：loadPolicy 读取并校验策略文件（补默认值、name 缺省 unnamed）',
  clLoadErr: 'cli：loadPolicy 错误文案（缺路径 / 读不到 / 非法 JSON / 策略不合法）',
  clRunBasic: 'cli：run --version / --help / -h / 空命令',
  clAudit: 'cli：run audit 三值结论的退出码与首末行',
  clQuiet: 'cli：run audit --quiet / -q 只留结论与退出码两行',
  clJson: 'cli：run audit --format json 输出可解析 JSON 且与 renderJson 一致',
  clMd: 'cli：run audit --format markdown / md 输出 Markdown 报告',
  clVerbose: 'cli：run audit --verbose 追加结构证明义务段与见证行',
  clRules: 'cli：run rules 三种格式（text 分层分组 / json 12 项键序 / markdown 14 行表）',
  clExplain: 'cli：run explain 输出判据（breach 规则与元层规则），规则码大小写不敏感',
  clErrors: 'cli：run explain / audit 的错误路径（缺参、未登记规则码、未知子命令）',
  clRenderRules: 'cli：renderRules 对子集与空集的输出',
  clBin: 'cli：bin 子进程 —— 正常路径与错误路径的 stdout / stderr / 退出码（不依赖 cwd）',
  clApi: 'cli：index.mjs 公共导出 119 个、无 default、关键名字齐全且无 undefined',
};

const MUTATIONS = [
  // ── version / errors / verdict ───────────────────────────────
  { id: 'V001', why: '版本号改成 9.9.9', file: 'src/version.mjs', find: "export const VERSION = '0.1.0';", replace: "export const VERSION = '9.9.9';", expect: T.version },
  { id: 'V002', why: 'UsageError 的 code 换成 ERR_POLICY', file: 'src/errors.mjs', find: "    this.name = 'UsageError';\n    this.code = ERR_USAGE;", replace: "    this.name = 'UsageError';\n    this.code = ERR_POLICY;", expect: T.errors },
  { id: 'V003', why: 'PolicyError 的 name 拼错', file: 'src/errors.mjs', find: "    this.name = 'PolicyError';", replace: "    this.name = 'PolicyErr';", expect: T.errors },
  { id: 'V004', why: 'ManifestError 的 name 拼错', file: 'src/errors.mjs', find: "    this.name = 'ManifestError';", replace: "    this.name = 'ManifestErr';", expect: T.errors },
  { id: 'V005', why: 'ScenarioError 的 name 拼错', file: 'src/errors.mjs', find: "    this.name = 'ScenarioError';", replace: "    this.name = 'ScenarioErr';", expect: T.errors },
  { id: 'V006', why: 'ERR_MANIFEST 常量值改名', file: 'src/errors.mjs', find: "export const ERR_MANIFEST = 'ERR_MANIFEST';", replace: "export const ERR_MANIFEST = 'ERR_MANIFEST_X';", expect: T.errors },
  { id: 'V007', why: 'effectOfSeverity 漏掉 error 档', file: 'src/verdict.mjs', find: "  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;", replace: "  if (severity === 'critical') return VERDICTS.BYPASSABLE;", expect: T.effect },
  { id: 'V008', why: 'effectOfSeverity 把 unproven 映射成 bypassable', file: 'src/verdict.mjs', find: "  if (severity === 'unproven') return VERDICTS.UNPROVEN;", replace: "  if (severity === 'unproven') return VERDICTS.BYPASSABLE;", expect: T.effect },
  { id: 'V009', why: 'verdictFromFindings 把 bypassable 降成 unproven', file: 'src/verdict.mjs', find: "    if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;", replace: "    if (effect === VERDICTS.BYPASSABLE) return VERDICTS.UNPROVEN;", expect: T.verdictFindings },
  { id: 'V010', why: 'verdictFromFindings 忽略 unproven 发现', file: 'src/verdict.mjs', find: "    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.UNPROVEN;", replace: "    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.SOUND;", expect: T.verdictFindings },
  { id: 'V011', why: 'unproven 退出码改成 2', file: 'src/verdict.mjs', find: "  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;", replace: "  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;", expect: T.exitCode },
  { id: 'V012', why: '未知结论回落改成 0', file: 'src/verdict.mjs', find: "  return EXIT_CODES.USAGE;\n}\n\nexport function combineProofStatuses", replace: "  return EXIT_CODES.SOUND;\n}\n\nexport function combineProofStatuses", expect: T.exitCode },
  { id: 'V013', why: 'combineProofStatuses 先判 unproven 再判 unsound', file: 'src/verdict.mjs', find: "  if (statuses.includes('unsound')) return 'unsound';\n  if (statuses.includes('unproven')) return 'unproven';", replace: "  if (statuses.includes('unproven')) return 'unproven';\n  if (statuses.includes('unsound')) return 'unsound';", expect: T.combine },
  { id: 'V014', why: 'EXIT_CODES.UNPROVEN 改成 2', file: 'src/verdict.mjs', find: "  USAGE: 2,\n  UNPROVEN: 3,", replace: "  USAGE: 2,\n  UNPROVEN: 2,", expect: T.exitCode },

  // ── rules ────────────────────────────────────────────────────
  { id: 'V015', why: 'finding 对未登记规则码不再抛错', file: 'src/rules.mjs', find: "  if (!rule) throw new Error(`未登记的规则码：${code}`);", replace: "  if (!rule) return null;", expect: T.findingThrow },
  { id: 'V016', why: 'finding 带 witness 时写成 null', file: 'src/rules.mjs', find: "    ...(witness ? { witness } : {}),", replace: "    ...(witness ? { witness: null } : {}),", expect: T.findingWitness },
  { id: 'V017', why: 'LAYERS 漏掉 meta', file: 'src/rules.mjs', find: "export const LAYERS = ['default', 'allowlist', 'arch', 'ordering', 'binding', 'meta'];", replace: "export const LAYERS = ['default', 'allowlist', 'arch', 'ordering', 'binding'];", expect: T.rulesDist },
  { id: 'V018', why: 'LAYER_LABELS 的 default 标签缺分隔符', file: 'src/rules.mjs', find: "  default: '默认动作层 —— defaultAction 决定未命中任何规则时的动作（errno / kill 拒绝，allow / log 放行）',", replace: "  default: '默认动作层：defaultAction 决定未命中任何规则时的动作（errno / kill 拒绝，allow / log 放行）',", expect: T.rulesLabels },
  { id: 'V019', why: 'SC101 严重度从 critical 降成 warning', file: 'src/rules.mjs', find: "    code: 'SC101', layer: 'default', severity: 'critical', title: 'default-allow',", replace: "    code: 'SC101', layer: 'default', severity: 'warning', title: 'default-allow',", expect: T.rulesDist },
  { id: 'V020', why: 'WITNESS_KINDS 漏掉 default-allow', file: 'src/rules.mjs', find: "  'default-allow', 'high-risk-allowed', 'clone-namespace-open', 'personality-open',", replace: "  'high-risk-allowed', 'clone-namespace-open', 'personality-open',", expect: T.rulesKinds },
  { id: 'V021', why: 'BREACH_CODES 漏掉 error 档规则', file: 'src/rules.mjs', find: "  .filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error'))", replace: "  .filter((r) => r.breach && r.severity === 'critical')", expect: T.rulesBreach },
  { id: 'V022', why: 'RULE_ORDER 变成负数下标', file: 'src/rules.mjs', find: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));', replace: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, -i]));', expect: T.rulesOrder },
  { id: 'V023', why: 'SC112 的 witness 从 mutation 改成 fixture', file: 'src/rules.mjs', find: "    witness: 'mutation', breach: false, witnessKind: null,", replace: "    witness: 'fixture', breach: false, witnessKind: null,", expect: T.rulesOrder },
  { id: 'V024', why: 'SC110 层级从 binding 改成 ordering', file: 'src/rules.mjs', find: "    code: 'SC110', layer: 'binding', severity: 'critical', title: 'profile-opt-in-unconfined',", replace: "    code: 'SC110', layer: 'ordering', severity: 'critical', title: 'profile-opt-in-unconfined',", expect: T.rulesLayers },
  { id: 'V025', why: 'LAYER_LABELS 的 meta 键改名', file: 'src/rules.mjs', find: "  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',", replace: "  metadata: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',", expect: T.rulesLabels },
  { id: 'V026', why: 'SC101 的 witnessKind 置空', file: 'src/rules.mjs', find: "    witness: 'fixture', breach: true, witnessKind: 'default-allow',", replace: "    witness: 'fixture', breach: true, witnessKind: null,", expect: T.rulesKinds },
  { id: 'V027', why: 'finding 把 subject / message 键序调换', file: 'src/rules.mjs', find: "    subject,\n    message,", replace: "    message,\n    subject,", expect: T.findingThrow },
  { id: 'V028', why: 'SC111 的 breach 改成 true', file: 'src/rules.mjs', find: "    witness: 'fixture', breach: false, witnessKind: null,", replace: "    witness: 'fixture', breach: true, witnessKind: null,", expect: T.rulesLayers },

  // ── seccomp ──────────────────────────────────────────────────
  { id: 'V029', why: 'ALLOW 动作常量改名', file: 'src/seccomp.mjs', find: "export const ALLOW = 'SCMP_ACT_ALLOW';", replace: "export const ALLOW = 'SCMP_ACT_ALLOW_X';", expect: T.seccompConst },
  { id: 'V030', why: 'ERRNO 动作常量改名', file: 'src/seccomp.mjs', find: "export const ERRNO = 'SCMP_ACT_ERRNO';", replace: "export const ERRNO = 'SCMP_ACT_ERRNO_X';", expect: T.seccompConst },
  { id: 'V031', why: 'x32 架构映射改名', file: 'src/seccomp.mjs', find: "  x32: 'SCMP_ARCH_X32',", replace: "  x32: 'SCMP_ARCH_X32_X',", expect: T.seccompConst },
  { id: 'V032', why: 'NS_MASK 末位改 1', file: 'src/seccomp.mjs', find: 'export const NS_MASK = 0x7e020000;', replace: 'export const NS_MASK = 0x7e020001;', expect: T.seccompConst },
  { id: 'V033', why: 'NS_MASK_WITHOUT_USER 末位改 1', file: 'src/seccomp.mjs', find: 'export const NS_MASK_WITHOUT_USER = 0x6e020000;', replace: 'export const NS_MASK_WITHOUT_USER = 0x6e020001;', expect: T.seccompConst },
  { id: 'V034', why: 'EXPLICIT_DENY 漏掉 mount', file: 'src/seccomp.mjs', find: "export const EXPLICIT_DENY = ['ptrace', 'unshare', 'bpf', 'mount'];", replace: "export const EXPLICIT_DENY = ['ptrace', 'unshare', 'bpf'];", expect: T.seccompConst },
  { id: 'V035', why: 'DEFAULT_ERRNO_RET 改成 2', file: 'src/seccomp.mjs', find: 'export const DEFAULT_ERRNO_RET = 1;', replace: 'export const DEFAULT_ERRNO_RET = 2;', expect: T.seccompConst },
  { id: 'V036', why: 'MAX_ARGS 改成 5', file: 'src/seccomp.mjs', find: 'export const MAX_ARGS = 6;', replace: 'export const MAX_ARGS = 5;', expect: T.seccompConst },
  { id: 'V037', why: 'isAllowingAction 不认 LOG', file: 'src/seccomp.mjs', find: '  return ALLOWING_ACTIONS.includes(action);', replace: '  return action === ALLOW;', expect: T.seccompAllowing },
  { id: 'V038', why: 'argMatches 的 EQ 写反', file: 'src/seccomp.mjs', find: "    case 'SCMP_CMP_EQ': return actual === spec.value;", replace: "    case 'SCMP_CMP_EQ': return actual !== spec.value;", expect: T.seccompArgAt },
  { id: 'V039', why: 'MASKED_EQ 去掉无符号 32 位转换', file: 'src/seccomp.mjs', find: "    case 'SCMP_CMP_MASKED_EQ': return ((actual & spec.value) >>> 0) === spec.valueTwo;", replace: "    case 'SCMP_CMP_MASKED_EQ': return (actual & spec.value) === spec.valueTwo;", expect: T.seccompMasked },
  { id: 'V040', why: 'argAt 缺省参数改成 -1', file: 'src/seccomp.mjs', find: '  return args[index] ?? 0;', replace: '  return args[index] ?? -1;', expect: T.seccompArgAt },
  { id: 'V041', why: 'ruleLabel 三个名字也折叠', file: 'src/seccomp.mjs', find: "  if (rule.names.length <= 3) return rule.names.join(', ');", replace: "  if (rule.names.length < 3) return rule.names.join(', ');", expect: T.seccompRuleLabel },
  { id: 'V042', why: 'describeSyscall 无参数文案改成半角括号', file: 'src/seccomp.mjs', find: '    ? `${req.name}（无参数）`', replace: '    ? `${req.name}(无参数)`', expect: T.seccompDescribe },
  { id: 'V043', why: 'describeSyscall 动词改成「发起」', file: 'src/seccomp.mjs', find: '  return `架构 ${req.arch} 调用 ${argsText}`;', replace: '  return `架构 ${req.arch} 发起 ${argsText}`;', expect: T.seccompDescribe },
  { id: 'V044', why: 'isNonEmptyString 接受空串', file: 'src/seccomp.mjs', find: '  return typeof v === \'string\' && v.length > 0;', replace: '  return typeof v === \'string\' && v.length >= 0;', expect: T.seccompGuards },
  { id: 'V045', why: 'isUint32 不接受 MAX_UINT32', file: 'src/seccomp.mjs', find: '  return Number.isInteger(v) && v >= 0 && v <= MAX_UINT32;', replace: '  return Number.isInteger(v) && v >= 0 && v < MAX_UINT32;', expect: T.seccompGuards },
  { id: 'V046', why: 'isPlainObject 把数组也当对象', file: 'src/seccomp.mjs', find: "  return typeof v === 'object' && v !== null && !Array.isArray(v);", replace: "  return typeof v === 'object' && v !== null;", expect: T.seccompGuards },

  // ── policy ───────────────────────────────────────────────────
  { id: 'V047', why: 'SCHEMA 版本号改成 v2', file: 'src/policy.mjs', find: "export const SCHEMA = 'seccompproof.policy.v1';", replace: "export const SCHEMA = 'seccompproof.policy.v2';", expect: T.polConst },
  { id: 'V048', why: 'SECTIONS 漏掉 binding', file: 'src/policy.mjs', find: "export const SECTIONS = ['default', 'allowlist', 'arch', 'ordering', 'binding'];", replace: "export const SECTIONS = ['default', 'allowlist', 'arch', 'ordering'];", expect: T.polConst },
  { id: 'V049', why: 'OPAQUE 常量值改成 Opaque', file: 'src/policy.mjs', find: "export const OPAQUE = 'opaque';", replace: "export const OPAQUE = 'Opaque';", expect: T.polConst },
  { id: 'V050', why: 'defaultAction 默认值改成 kill', file: 'src/policy.mjs', find: "    values: ['errno', 'kill', 'allow', 'log'], default: 'errno',", replace: "    values: ['errno', 'kill', 'allow', 'log'], default: 'kill',", expect: T.polDefaults },
  { id: 'V051', why: 'pickEnum 不再接受 opaque', file: 'src/policy.mjs', find: '  if (v === OPAQUE) return OPAQUE;', replace: '  if (false) return OPAQUE;', expect: T.polOpaque },
  { id: 'V052', why: 'validatePolicy 不再拒绝未知顶层字段', file: 'src/policy.mjs', find: "    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);", replace: "    if (false) throw new PolicyError(`策略里不认识的字段：${k}`);", expect: T.polUnknown },
  { id: 'V053', why: '缺省 name 改成空串', file: 'src/policy.mjs', find: "  let name = 'unnamed';", replace: "  let name = '';", expect: T.polMinimal },
  { id: 'V054', why: 'validatePolicy 不再拒绝非对象 section', file: 'src/policy.mjs', find: "    if (!isPlainObject(src)) throw new PolicyError(`${section} 必须是 JSON 对象`);", replace: "    if (false) throw new PolicyError(`${section} 必须是 JSON 对象`);", expect: T.polUnknown },
  { id: 'V055', why: 'opaqueDials 逆序输出', file: 'src/policy.mjs', find: '    if (policy[spec.section][spec.key] === OPAQUE) out.push(spec.name);', replace: '    if (policy[spec.section][spec.key] === OPAQUE) out.unshift(spec.name);', expect: T.polOpaque },
  { id: 'V056', why: 'getDial 对未登记 dial 不抛错', file: 'src/policy.mjs', find: "export function getDial(policy, name) {\n  const spec = DIAL_SPECS.find((s) => s.name === name);\n  if (!spec) throw new PolicyError(`未登记的 dial：${name}`);", replace: "export function getDial(policy, name) {\n  const spec = DIAL_SPECS.find((s) => s.name === name);\n  if (!spec) return undefined;", expect: T.polGet },
  { id: 'V057', why: 'setDial 不写入新值', file: 'src/policy.mjs', find: '  out[spec.section][spec.key] = value;\n  return out;', replace: '  return out;', expect: T.polSet },
  { id: 'V058', why: 'clonePolicy 直接复用原 section 引用', file: 'src/policy.mjs', find: '      sec[spec.key] = policy[section][spec.key];\n    }\n    out[section] = sec;\n  }\n  return out;', replace: '      sec[spec.key] = policy[section][spec.key];\n    }\n    out[section] = policy[section];\n  }\n  return out;', expect: T.polClone },
  { id: 'V059', why: '非法取值文案丢掉收到值', file: 'src/policy.mjs', find: '    throw new PolicyError(`${spec.name} 必须是 ${spec.values.join(\' / \')} 或 "opaque"（收到 ${JSON.stringify(v)}）`);', replace: '    throw new PolicyError(`${spec.name} 必须是 ${spec.values.join(\' / \')} 或 "opaque"`);', expect: T.polMsg },
  { id: 'V060', why: '缺省 section 的 dial 填成 opaque', file: 'src/policy.mjs', find: '      for (const spec of DIAL_SPECS.filter((s) => s.section === section)) sec[spec.key] = spec.default;', replace: '      for (const spec of DIAL_SPECS.filter((s) => s.section === section)) sec[spec.key] = OPAQUE;', expect: T.polSectionDefault },
  { id: 'V061', why: 'validatePolicy 不校验 schema 版本', file: 'src/policy.mjs', find: '  if (raw.schema !== SCHEMA) {', replace: '  if (false) {', expect: T.polSchema },

  // ── render ───────────────────────────────────────────────────
  { id: 'V062', why: 'defaultAction=log 映射成 ALLOW', file: 'src/render.mjs', find: "    : defaultAction === 'log' ? LOG : ALLOW;", replace: "    : defaultAction === 'log' ? ALLOW : ALLOW;", expect: T.rdAction },
  { id: 'V063', why: 'compatArch=complete 漏掉 x32', file: 'src/render.mjs', find: '    ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86, ARCH_TO_OCI.x32]', replace: '    ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86]', expect: T.rdArch },
  { id: 'V064', why: 'compatArch=no-x32 多出 x32', file: 'src/render.mjs', find: '      ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86]', replace: '      ? [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86, ARCH_TO_OCI.x32]', expect: T.rdArch },
  { id: 'V065', why: 'compatArch=native-only 多出 x86', file: 'src/render.mjs', find: '      : [ARCH_TO_OCI.x86_64];', replace: '      : [ARCH_TO_OCI.x86_64, ARCH_TO_OCI.x86];', expect: T.rdArch },
  { id: 'V066', why: 'argFilters=masked 的 clone 掩码排除了 CLONE_NEWUSER', file: 'src/render.mjs', find: "  const cloneArgs = (argFilters === 'masked' || argFilters === 'personality-open')\n    ? [masked(NS_MASK)]", replace: "  const cloneArgs = (argFilters === 'masked' || argFilters === 'personality-open')\n    ? [masked(NS_MASK_WITHOUT_USER)]", expect: T.rdArgFilters },
  { id: 'V067', why: 'personality 规则永远没有参数条件', file: 'src/render.mjs', find: "  const personalityArgs = (argFilters === 'masked' || argFilters === 'user-ns-open') ? [eq(0)] : [];", replace: '  const personalityArgs = [];', expect: T.rdArgFilters },
  { id: 'V068', why: 'explicitDeny=log-only 仍渲染成 ERRNO', file: 'src/render.mjs', find: "  const explicitAction = explicitDeny === 'log-only' ? LOG : ERRNO;", replace: "  const explicitAction = explicitDeny === 'log-only' ? ERRNO : ERRNO;", expect: T.rdOrder },
  { id: 'V069', why: 'explicitDeny=before-allow 仍把拒绝规则放最后', file: 'src/render.mjs', find: "    if (explicitDeny === 'before-allow') syscalls.push(denyRule, ...allowRules);", replace: "    if (explicitDeny === 'before-allow') syscalls.push(...allowRules, denyRule);", expect: T.rdOrder },
  { id: 'V070', why: '黑名单模式 highRisk 覆盖范围写反', file: 'src/render.mjs', find: '      names: highRisk === \'denied\' ? [...HIGH_RISK] : [...EXPLICIT_DENY],', replace: '      names: highRisk === \'denied\' ? [...EXPLICIT_DENY] : [...HIGH_RISK],', expect: T.rdBlacklist },
  { id: 'V071', why: '黑名单模式 ioUring 拒绝规则条件写反', file: 'src/render.mjs', find: '    if (ioUring === \'denied\') syscalls.push({ names: [...IO_URING], action: ERRNO });', replace: '    if (ioUring === \'allowed\') syscalls.push({ names: [...IO_URING], action: ERRNO });', expect: T.rdBlacklist },
  { id: 'V072', why: 'attachment.scope 恒为 enforced', file: 'src/render.mjs', find: '    attachment: { scope },', replace: "    attachment: { scope: 'enforced' },", expect: T.rdScope },
  { id: 'V073', why: 'renderedRuleCount 少算一条', file: 'src/render.mjs', find: '  return program.syscalls.length;', replace: '  return program.syscalls.length - 1;', expect: T.rdCount },
  { id: 'V074', why: 'defaultErrnoRet 渲染成 0', file: 'src/render.mjs', find: '    defaultErrnoRet: DEFAULT_ERRNO_RET,', replace: '    defaultErrnoRet: 0,', expect: T.rdAction },

  // ── engine ───────────────────────────────────────────────────
  { id: 'V075', why: '请求缺省 arch 改成 x86', file: 'src/engine.mjs', find: "  let arch = 'x86_64';", replace: "  let arch = 'x86';", expect: T.enNorm },
  { id: 'V076', why: 'args 上限判定 > 改成 >=', file: 'src/engine.mjs', find: '    if (raw.args.length > MAX_ARGS) throw new ScenarioError(`系统调用请求的 args 最多 ${MAX_ARGS} 项`);', replace: '    if (raw.args.length >= MAX_ARGS) throw new ScenarioError(`系统调用请求的 args 最多 ${MAX_ARGS} 项`);', expect: T.enNorm },
  { id: 'V077', why: 'seccompAttached 缺省改成 false', file: 'src/engine.mjs', find: '  let seccompAttached = true;', replace: '  let seccompAttached = false;', expect: T.enNorm },
  { id: 'V078', why: 'normalizeRequest 不再拒绝未知字段', file: 'src/engine.mjs', find: '    if (!REQUEST_KEYS.includes(k)) throw new ScenarioError(`系统调用请求里不认识的字段：${k}`);', replace: '    if (false) throw new ScenarioError(`系统调用请求里不认识的字段：${k}`);', expect: T.enReq },
  { id: 'V079', why: 'validateProgram 不拒绝重复架构', file: 'src/engine.mjs', find: '    if (seenArch.has(a)) throw new ManifestError(`seccomp profile 的 architectures 出现重复项：${a}`);', replace: '    if (false) throw new ManifestError(`seccomp profile 的 architectures 出现重复项：${a}`);', expect: T.enValidate },
  { id: 'V080', why: 'validateProgram 不校验 attachment.scope', file: 'src/engine.mjs', find: '  if (!SCOPES.includes(program.attachment.scope)) {', replace: '  if (false) {', expect: T.enValidate },
  { id: 'V081', why: 'validateProgram 不拒绝缺字段', file: 'src/engine.mjs', find: '    if (!Object.prototype.hasOwnProperty.call(program, k)) {\n      throw new ManifestError(`seccomp profile 缺少字段：${k}`);\n    }', replace: '    if (false) {\n      throw new ManifestError(`seccomp profile 缺少字段：${k}`);\n    }', expect: T.enValidate },
  { id: 'V082', why: 'validateArgSpec 放行 index=MAX_ARGS', file: 'src/engine.mjs', find: '  if (!Number.isInteger(spec.index) || spec.index < 0 || spec.index >= MAX_ARGS) {', replace: '  if (!Number.isInteger(spec.index) || spec.index < 0 || spec.index > MAX_ARGS) {', expect: T.enValidate },
  { id: 'V083', why: 'invoke 忽略 enforced 的强制挂载', file: 'src/engine.mjs', find: "  const attached = program.attachment.scope === 'enforced' ? true : request.seccompAttached;", replace: '  const attached = request.seccompAttached;', expect: T.enEnforced },
  { id: 'V084', why: 'invoke 认为所有架构都被覆盖', file: 'src/engine.mjs', find: '  const archCovered = program.architectures.includes(ARCH_TO_OCI[request.arch]);', replace: '  const archCovered = true;', expect: T.enArch },
  { id: 'V085', why: 'invoke 改成 first-match-wins', file: 'src/engine.mjs', find: '    if (ruleMatches(rule, request)) match = { index: i, rule };', replace: '    if (match === null && ruleMatches(rule, request)) match = { index: i, rule };', expect: T.enLast },
  { id: 'V086', why: 'invoke 未命中规则时一律拦截', file: 'src/engine.mjs', find: "      rulesEvaluated: total,\n      allowed: isAllowingAction(program.defaultAction),\n      deciding: 'default',", replace: "      rulesEvaluated: total,\n      allowed: false,\n      deciding: 'default',", expect: T.enDefault },
  { id: 'V087', why: 'invoke 命中规则时不把 LOG 当放行', file: 'src/engine.mjs', find: '    allowed: isAllowingAction(match.rule.action),', replace: '    allowed: match.rule.action === ALLOW,', expect: T.enLogAllow },
  { id: 'V088', why: 'ruleMatches 忽略参数条件', file: 'src/engine.mjs', find: '  for (const spec of args) {\n    if (!argMatches(spec, request.args)) return false;\n  }', replace: '  // 变异：忽略参数条件', expect: T.enRule },
  { id: 'V089', why: 'decisionLabel 的 unconfined 文案改字', file: 'src/engine.mjs', find: "  if (res.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined）';", replace: "  if (res.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined!）';", expect: T.enLabel },
  { id: 'V090', why: 'decisionLabel 的规则下标不加 1', file: 'src/engine.mjs', find: '  if (res.rule) return `${verb}｜命中第 ${res.ruleIndex + 1} 条规则（${ruleLabel(res.rule)} → ${res.action}）`;', replace: '  if (res.rule) return `${verb}｜命中第 ${res.ruleIndex} 条规则（${ruleLabel(res.rule)} → ${res.action}）`;', expect: T.enLabel },

  // ── proof ────────────────────────────────────────────────────
  { id: 'V091', why: 'P-DEFAULT-DENY 的 unsound 条件写反', file: 'src/proof.mjs', find: '      if (allowsByDefault) return unsound(`defaultAction=${defaultAction}：默认动作放行，未命中任何规则的系统调用被直接放行`);', replace: '      if (!allowsByDefault) return unsound(`defaultAction=${defaultAction}：默认动作放行，未命中任何规则的系统调用被直接放行`);', expect: T.prDeviate },
  { id: 'V092', why: 'P-HIGH-RISK-DENIED 检查 denied 而不是 allowed', file: 'src/proof.mjs', find: "      if (highRisk === 'allowed') return unsound('highRisk=allowed：高危系统调用组被放进允许路径');", replace: "      if (highRisk === 'denied') return unsound('highRisk=allowed：高危系统调用组被放进允许路径');", expect: T.prDeviate },
  { id: 'V093', why: 'P-CLONE-NS-BLOCKED 不再识别 user-ns-open', file: 'src/proof.mjs', find: "      if (argFilters === 'user-ns-open') return unsound('argFilters=user-ns-open：clone 掩码排除了 CLONE_NEWUSER，可创建用户命名空间');", replace: "      if (argFilters === 'user-ns-open-x') return unsound('argFilters=user-ns-open：clone 掩码排除了 CLONE_NEWUSER，可创建用户命名空间');", expect: T.prDeviate },
  { id: 'V094', why: 'P-CLONE-NS-BLOCKED 把 unfiltered 判 sound', file: 'src/proof.mjs', find: "      if (argFilters === 'unfiltered') return unsound('argFilters=unfiltered：clone 规则没有参数条件，可带任意命名空间标志');", replace: "      if (argFilters === 'unfiltered') return sound('argFilters=unfiltered：clone 规则没有参数条件，可带任意命名空间标志');", expect: T.prDeviate },
  { id: 'V095', why: 'P-PERSONALITY-RESTRICTED 不再识别 personality-open', file: 'src/proof.mjs', find: "      if (argFilters === 'personality-open') return unsound('argFilters=personality-open：personality 规则没有参数条件');", replace: "      if (argFilters === 'personality-open-x') return unsound('argFilters=personality-open：personality 规则没有参数条件');", expect: T.prDeviate },
  { id: 'V096', why: 'P-IO-URING-DENIED 检查 denied 而不是 allowed', file: 'src/proof.mjs', find: "      if (ioUring === 'allowed') return unsound('ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径');", replace: "      if (ioUring === 'denied') return unsound('ioUring=allowed：io_uring_setup / io_uring_enter / io_uring_register 被放进允许路径');", expect: T.prDeviate },
  { id: 'V097', why: 'P-X32-COVERED 默认拒绝时不再休眠', file: 'src/proof.mjs', find: "      if (!allowsByDefault) return sound('默认动作拒绝：x32 请求回落到拒绝动作，未覆盖不构成放行');", replace: "      if (false) return sound('默认动作拒绝：x32 请求回落到拒绝动作，未覆盖不构成放行');", expect: T.prArchDormant },
  { id: 'V098', why: 'P-X86-COVERED 的 no-x32 休眠分支失效', file: 'src/proof.mjs', find: "      if (compatArch === 'no-x32') return sound('compatArch=no-x32：x86 仍被 architectures 覆盖');", replace: "      if (compatArch === 'no-x32-x') return sound('compatArch=no-x32：x86 仍被 architectures 覆盖');", expect: T.prArchDormant },
  { id: 'V099', why: 'P-DENY-NOT-SHADOWED 的 highRisk=denied 休眠失效', file: 'src/proof.mjs', find: "      if (highRisk !== 'allowed') return sound('highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');", replace: "      if (highRisk === 'allowed') return sound('highRisk=denied：没有允许高危系统调用的规则，显式拒绝规则的位置不可观测');", expect: T.prShadow },
  { id: 'V100', why: 'P-DENY-ACTION-ERRNO 把 log-only 判 sound', file: 'src/proof.mjs', find: "      if (explicitDeny === 'log-only') return unsound('explicitDeny=log-only：显式拒绝规则的动作是 SCMP_ACT_LOG（放行并记录）而不是 ERRNO');", replace: "      if (explicitDeny === 'log-only') return sound('explicitDeny=log-only：显式拒绝规则的动作是 SCMP_ACT_LOG（放行并记录）而不是 ERRNO');", expect: T.prDeviate },
  { id: 'V101', why: 'P-PROFILE-ENFORCED 检查 enforced 而不是 opt-in', file: 'src/proof.mjs', find: "      if (scope === 'opt-in') return unsound('scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined）');", replace: "      if (scope === 'enforced') return unsound('scope=opt-in：未显式声明 seccompProfile 的容器不挂载过滤器（unconfined）');", expect: T.prDeviate },
  { id: 'V102', why: 'opaque dial 不再阻塞对应义务', file: 'src/proof.mjs', find: '    if (opaque.includes(own)) {', replace: '    if (false) {', expect: T.prOpaqueOne },
  { id: 'V103', why: 'provePolicy 不收集 opaqueDials', file: 'src/proof.mjs', find: '  const opaque = opaqueDials(policy);', replace: '  const opaque = [];', expect: T.prOpaqueOne },
  { id: 'V104', why: 'provePolicy 的 status 恒为 sound', file: 'src/proof.mjs', find: '    status: combineProofStatuses(obligations.map((o) => o.status)),', replace: "    status: 'sound',", expect: T.prDeviate },
  { id: 'V105', why: 'P-CLONE-NS-BLOCKED 的黑名单休眠失效', file: 'src/proof.mjs', find: "      if (allowsByDefault) return sound('默认放行（黑名单）模式下不存在 clone 参数过滤，缺口由 SC101 的义务吸收');", replace: "      if (false) return sound('默认放行（黑名单）模式下不存在 clone 参数过滤，缺口由 SC101 的义务吸收');", expect: T.prBlacklist },
  { id: 'V106', why: 'P-DENY-NOT-SHADOWED 的黑名单休眠失效', file: 'src/proof.mjs', find: "      if (allowsByDefault) return sound('默认放行（黑名单）模式下没有允许规则，显式拒绝规则的位置不可被覆盖');", replace: "      if (false) return sound('默认放行（黑名单）模式下没有允许规则，显式拒绝规则的位置不可被覆盖');", expect: T.prBlacklist },

  // ── witness ──────────────────────────────────────────────────
  { id: 'V107', why: 'KIND_OF_CODE 的 SC101 形态改名', file: 'src/witness.mjs', find: "  SC101: 'default-allow',", replace: "  SC101: 'default-allow-x',", expect: T.wiKinds },
  { id: 'V108', why: 'SC102 探针请求改成 add_key', file: 'src/witness.mjs', find: "  SC102: { name: 'keyctl' },", replace: "  SC102: { name: 'add_key' },", expect: T.wiAttempts },
  { id: 'V109', why: 'SC101 探针不再检测 log', file: 'src/witness.mjs', find: "    code: 'SC101', own: 'defaultAction', values: ['allow', 'log'],", replace: "    code: 'SC101', own: 'defaultAction', values: ['allow'],", expect: T.wiSingle },
  { id: 'V110', why: 'SC101 机制谓词要求 deciding=rule-1', file: 'src/witness.mjs', find: "    mechanism: (res) => res.allowed && res.deciding === 'default' && res.request.name === 'kcmp',", replace: "    mechanism: (res) => res.allowed && res.deciding === 'rule-1' && res.request.name === 'kcmp',", expect: T.wiSingle },
  { id: 'V111', why: 'SC102 探针触发值写错', file: 'src/witness.mjs', find: "    code: 'SC102', own: 'highRisk', values: ['allowed'],", replace: "    code: 'SC102', own: 'highRisk', values: ['allowed-x'],", expect: T.wiSingle },
  { id: 'V112', why: 'SC103 探针不再检测 unfiltered', file: 'src/witness.mjs', find: "    code: 'SC103', own: 'argFilters', values: ['user-ns-open', 'unfiltered'],", replace: "    code: 'SC103', own: 'argFilters', values: ['user-ns-open'],", expect: T.wiMulti },
  { id: 'V113', why: 'SC104 探针不再检测 unfiltered', file: 'src/witness.mjs', find: "    code: 'SC104', own: 'argFilters', values: ['personality-open', 'unfiltered'],", replace: "    code: 'SC104', own: 'argFilters', values: ['personality-open'],", expect: T.wiMulti },
  { id: 'V114', why: 'SC105 机制谓词认错系统调用', file: 'src/witness.mjs', find: "    mechanism: (res) => res.allowed && res.request.name === 'io_uring_setup',", replace: "    mechanism: (res) => res.allowed && res.request.name === 'io_uring_enter',", expect: T.wiSingle },
  { id: 'V115', why: 'SC106 机制谓词认错架构', file: 'src/witness.mjs', find: "    mechanism: (res) => res.allowed && res.archCovered === false && res.request.arch === 'x32',", replace: "    mechanism: (res) => res.allowed && res.archCovered === false && res.request.arch === 'x86',", expect: T.wiArch },
  { id: 'V116', why: 'SC107 探针触发值改成 no-x32', file: 'src/witness.mjs', find: "    code: 'SC107', own: 'compatArch', values: ['native-only'],", replace: "    code: 'SC107', own: 'compatArch', values: ['no-x32'],", expect: T.wiArch },
  { id: 'V117', why: 'SC108 机制谓词要求命中规则是 LOG', file: 'src/witness.mjs', find: "      && res.rule.action === 'SCMP_ACT_ALLOW'\n      && profile.syscalls.some((r) => r.names.includes('ptrace') && r.action !== 'SCMP_ACT_ALLOW'),", replace: "      && res.rule.action === 'SCMP_ACT_LOG'\n      && profile.syscalls.some((r) => r.names.includes('ptrace') && r.action !== 'SCMP_ACT_ALLOW'),", expect: T.wi108 },
  { id: 'V118', why: 'SC109 机制谓词要求命中规则是 ALLOW', file: 'src/witness.mjs', find: "    mechanism: (res) => res.allowed && res.request.name === 'ptrace' && res.rule !== null\n      && res.rule.action === 'SCMP_ACT_LOG',", replace: "    mechanism: (res) => res.allowed && res.request.name === 'ptrace' && res.rule !== null\n      && res.rule.action === 'SCMP_ACT_ALLOW',", expect: T.wi109 },
  { id: 'V119', why: 'SC110 机制谓词认错 deciding', file: 'src/witness.mjs', find: "    mechanism: (res) => res.allowed && res.deciding === 'unconfined',", replace: "    mechanism: (res) => res.allowed && res.deciding === 'default',", expect: T.wi110 },
  { id: 'V120', why: 'isDeviant 把 opaque 也算偏离', file: 'src/witness.mjs', find: "  return v !== 'opaque' && v !== spec.default;", replace: '  return v !== spec.default;', expect: T.wiDeviant },
  { id: 'V121', why: 'resetDial 不修改任何 dial', file: 'src/witness.mjs', find: '  return setDial(policy, name, DEFAULTS[name]);', replace: '  return policy;', expect: T.wiReset },
  { id: 'V122', why: 'effectiveConfig 键序反转', file: 'src/witness.mjs', find: '  for (const name of DIAL_NAMES) out[name] = getDial(policy, name);', replace: '  for (const name of [...DIAL_NAMES].reverse()) out[name] = getDial(policy, name);', expect: T.wiConfig },
  { id: 'V123', why: 'collectWitnesses 要求调用被拦截才出见证', file: 'src/witness.mjs', find: '    if (ev === null || !ev.res.allowed || !probe.mechanism(ev.res, ev.program)) continue;', replace: '    if (ev === null || ev.res.allowed || !probe.mechanism(ev.res, ev.program)) continue;', expect: T.wiSingle },
  { id: 'V124', why: '见证文案丢掉 describeSyscall', file: 'src/witness.mjs', find: '      message: `尝试${describeSyscall(res.request)}被放行：${probe.explain}`,', replace: '      message: `尝试${res.request.name}被放行：${probe.explain}`,', expect: T.wi103 },
  { id: 'V125', why: 'collectWitnesses 触发条件写反', file: 'src/witness.mjs', find: '    if (!probe.values.includes(getDial(policy, probe.own))) continue;', replace: '    if (probe.values.includes(getDial(policy, probe.own))) continue;', expect: T.wiSingle },
  { id: 'V126', why: 'evaluateProbe 遇到 ScenarioError 返回对象而不是 null', file: 'src/witness.mjs', find: '    if (e instanceof ScenarioError) return null;', replace: '    if (e instanceof ScenarioError) return { res: null, program: null };', expect: T.wiEval },
  { id: 'V127', why: 'allowedFor 不要求调用被放行', file: 'src/witness.mjs', find: '  return ev !== null && ev.res.allowed && probe.mechanism(ev.res, ev.program);', replace: '  return ev !== null && probe.mechanism(ev.res, ev.program);', expect: T.wiAllowed },
  { id: 'V128', why: '见证 attempt 丢掉参数', file: 'src/witness.mjs', find: '      attempt: res.request,', replace: '      attempt: { ...res.request, args: [] },', expect: T.wi103 },

  // ── audit ────────────────────────────────────────────────────
  { id: 'V129', why: 'OBLIGATION_CODES 每条义务给两个重复规则码', file: 'src/audit.mjs', find: 'export const OBLIGATION_CODES = Object.fromEntries(OBLIGATION_SPECS.map((s) => [s.id, [s.code]]));', replace: 'export const OBLIGATION_CODES = Object.fromEntries(OBLIGATION_SPECS.map((s) => [s.id, [s.code, s.code]]));', expect: T.auObligation },
  { id: 'V130', why: 'CODE_TO_OBLIGATION 的值加后缀', file: 'src/audit.mjs', find: '  for (const code of OBLIGATION_CODES[spec.id]) CODE_TO_OBLIGATION.set(code, spec.id);', replace: '  for (const code of OBLIGATION_CODES[spec.id]) CODE_TO_OBLIGATION.set(code, `${spec.id}-x`);', expect: T.auObligation },
  { id: 'V131', why: 'crossCheck 判据 1 失效', file: 'src/audit.mjs', find: '    if (codes.length > 0 && !codes.some((c) => witnessByCode.has(c))) {', replace: '    if (false) {', expect: T.auCross1 },
  { id: 'V132', why: 'crossCheck 跳过非 unsound 义务', file: 'src/audit.mjs', find: "    if (o.status !== 'unsound') continue;", replace: "    if (o.status === 'unsound') continue;", expect: T.auCross1 },
  { id: 'V133', why: 'crossCheck 判据 2 失效', file: 'src/audit.mjs', find: "  if (witnesses.length > 0 && proof.status === 'sound') {", replace: '  if (false) {', expect: T.auCross2 },
  { id: 'V134', why: 'crossCheck 判据 3 缺见证文案改字', file: 'src/audit.mjs', find: '    if (!w) return `发现 ${f.code} 缺少对应形态的见证`;', replace: '    if (!w) return `发现 ${f.code} 缺少见证`;', expect: T.auCross3 },
  { id: 'V135', why: 'crossCheck 判据 3 形态比对失效', file: 'src/audit.mjs', find: '    if (!f.witness || f.witness.kind !== rule.witnessKind || w.witness.kind !== rule.witnessKind) {', replace: '    if (false) {', expect: T.auCross3 },
  { id: 'V136', why: 'crossCheck 判据 4 失效', file: 'src/audit.mjs', find: "    if (ob.status !== 'unsound') {", replace: '    if (false) {', expect: T.auCross4 },
  { id: 'V137', why: 'SC111 的 message 用逗号分隔 opaque', file: 'src/audit.mjs', find: "    findings.push(finding('SC111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));", replace: "    findings.push(finding('SC111', 'policy', `策略声明了模型外行为：${opaque.join(', ')}`));", expect: T.auOpaque },
  { id: 'V138', why: 'SC111 的 subject 改成 dial', file: 'src/audit.mjs', find: "    findings.push(finding('SC111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));", replace: "    findings.push(finding('SC111', 'dial', `策略声明了模型外行为：${opaque.join('、')}`));", expect: T.auOpaque },
  { id: 'V139', why: '发现不再按 RULE_ORDER 排序', file: 'src/audit.mjs', find: '  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 0) - (RULE_ORDER.get(b.code) ?? 0));', replace: '  findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 0) - (RULE_ORDER.get(a.code) ?? 0));', expect: T.auOrder },
  { id: 'V140', why: 'verdict 把 unproven 折成 bypassable', file: 'src/audit.mjs', find: '  const verdict = verdictFromFindings(findings);', replace: "  const verdict = findings.length > 0 ? 'bypassable' : 'sound';", expect: T.auTable },
  { id: 'V141', why: '发现不再透传 witness', file: 'src/audit.mjs', find: '    findings.push(finding(w.code, w.witness.rootDial, w.message, w.witness));', replace: '    findings.push(finding(w.code, w.witness.rootDial, w.message));', expect: T.auSingle },
  { id: 'V142', why: '单个 opaque 不产出 SC111', file: 'src/audit.mjs', find: '  if (opaque.length > 0) {', replace: '  if (opaque.length > 1) {', expect: T.auOpaque },

  // ── report ───────────────────────────────────────────────────
  { id: 'V143', why: 'VERDICT_MARK 的 unproven 改成半角问号', file: 'src/report.mjs', find: "export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };", replace: "export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '?' };", expect: T.rpMarks },
  { id: 'V144', why: 'PROOF_MARK 的 unsound 改成「否」', file: 'src/report.mjs', find: "export const PROOF_MARK = { sound: '成立', unsound: '不成立', unproven: '未决' };", replace: "export const PROOF_MARK = { sound: '成立', unsound: '否', unproven: '未决' };", expect: T.rpMarks },
  { id: 'V145', why: 'severityTag 的 warning 改成「警告」', file: 'src/report.mjs', find: "const SEVERITY_TAGS = { critical: '严重', error: '错误', warning: '提示', unproven: '未决' };", replace: "const SEVERITY_TAGS = { critical: '严重', error: '错误', warning: '警告', unproven: '未决' };", expect: T.rpMarks },
  { id: 'V146', why: 'layerShort 取分隔符后半段', file: 'src/report.mjs', find: "  return label ? label.split(' —— ')[0] : layer;", replace: "  return label ? label.split(' —— ')[1] : layer;", expect: T.rpMarks },
  { id: 'V147', why: 'observationLabel 的 unconfined 文案改字', file: 'src/report.mjs', find: "  if (w.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined）';", replace: "  if (w.deciding === 'unconfined') return '放行｜容器未挂载 seccomp 过滤器（unconfined!）';", expect: T.rpObs },
  { id: 'V148', why: 'observationLabel 的规则下标加 2', file: 'src/report.mjs', find: "    const idx = typeof w.ruleIndex === 'number' ? w.ruleIndex + 1 : '?';", replace: "    const idx = typeof w.ruleIndex === 'number' ? w.ruleIndex + 2 : '?';", expect: T.rpObs },
  { id: 'V149', why: 'observationLabel 的架构未覆盖分支条件写反', file: 'src/report.mjs', find: '  if (w.archCovered === false) {', replace: '  if (w.archCovered === true) {', expect: T.rpObs },
  { id: 'V150', why: 'necessityLabel 的受控文案改字', file: 'src/report.mjs', find: '  if (w.necessity === \'controlled\') return `只把 ${w.rootDial} 改回默认值后，该调用不再命中同一机制（受控）`;', replace: '  if (w.necessity === \'controlled\') return `只把 ${w.rootDial} 改回默认值后，该调用不再命中同一机制（受控归因）`;', expect: T.rpLabels },
  { id: 'V151', why: 'renderFinding 的观测行写成请求行', file: 'src/report.mjs', find: '    L.push(`      观测：${observationLabel(f.witness)}`);', replace: '    L.push(`      观测：${requestLabel(f.witness)}`);', expect: T.rpFinding },
  { id: 'V152', why: 'renderFinding 的 verbose 见证行改字', file: 'src/report.mjs', find: '      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，逐条求值 ${f.witness.rulesEvaluated} 条规则，命中第 ${idx} 条，共渲染 ${f.witness.renderedRules} 条规则 / ${f.witness.renderedArches} 个架构）`);', replace: '      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，求值 ${f.witness.rulesEvaluated} 条规则，命中第 ${idx} 条，共渲染 ${f.witness.renderedRules} 条规则 / ${f.witness.renderedArches} 个架构）`);', expect: T.rpFinding },
  { id: 'V153', why: 'renderText 的 unproven 分组过滤错档', file: 'src/report.mjs', find: "  const unproven = findings.filter((f) => f.severity === 'unproven');", replace: "  const unproven = findings.filter((f) => f.severity === 'warning');", expect: T.rpUnproven },
  { id: 'V154', why: 'renderText 的「会改变结论」分组标题少一条横线', file: 'src/report.mjs', find: '    L.push(`── 会改变结论的发现（${deciding.length}）──────────────────────────────`);', replace: '    L.push(`── 会改变结论的发现（${deciding.length}）─────────────────────────────`);', expect: T.rpBypass },
  { id: 'V155', why: 'renderText 的 sound 占位文案改字', file: 'src/report.mjs', find: "    L.push('未发现任何会改变结论的发现。');\n    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被 seccomp 规则放行、却越过策略声称把守的系统调用边界」的调用请求。');", replace: "    L.push('未发现任何发现。');\n    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被 seccomp 规则放行、却越过策略声称把守的系统调用边界」的调用请求。');", expect: T.rpSound },
  { id: 'V156', why: 'renderText 的末行退出码恒为 0', file: 'src/report.mjs', find: '  L.push(`退出码：${exitCodeForVerdict(result.verdict)}`);', replace: "  L.push('退出码：0');", expect: T.rpBypass },
  { id: 'V157', why: 'renderText 的 verbose 义务段标题少算一条', file: 'src/report.mjs', find: '    L.push(`── 结构证明义务（${result.proof.obligations.length}）──`);', replace: '    L.push(`── 结构证明义务（${result.proof.obligations.length - 1}）──`);', expect: T.rpVerbose },
  { id: 'V158', why: 'renderText 在发现后不再补空行', file: 'src/report.mjs', find: "  if (findings.length > 0) L.push('');", replace: "  if (false) L.push('');", expect: T.rpBypass },
  { id: 'V159', why: 'renderJson 的 schema 改成 v2', file: 'src/report.mjs', find: "    schema: 'seccompproof.report.v1',", replace: "    schema: 'seccompproof.report.v2',", expect: T.rpJson },
  { id: 'V160', why: 'renderJson 的 witnessCount 用了发现数', file: 'src/report.mjs', find: '    witnessCount: result.witnesses.length,', replace: '    witnessCount: result.findings.length,', expect: T.rpJson },
  { id: 'V161', why: 'renderMarkdown 的标题改字', file: 'src/report.mjs', find: '  L.push(`# seccomp 策略审计 — ${result.policy}`);', replace: '  L.push(`# seccomp 审计 — ${result.policy}`);', expect: T.rpMd },
  { id: 'V162', why: 'renderMarkdown 的发现表列序调换', file: 'src/report.mjs', find: '      L.push(`| \\`${f.code}\\` | ${f.severity} | ${f.title} | ${f.subject} | ${f.message} |`);', replace: '      L.push(`| \\`${f.code}\\` | ${f.title} | ${f.severity} | ${f.subject} | ${f.message} |`);', expect: T.rpMd },
  { id: 'V163', why: 'renderMarkdown 的见证小节标题改字', file: 'src/report.mjs', find: "  L.push('## 可复现系统调用见证');", replace: "  L.push('## 系统调用见证');", expect: T.rpMd },
  { id: 'V164', why: 'render 不再认 md 别名', file: 'src/report.mjs', find: "  if (format === 'markdown' || format === 'md') return renderMarkdown(result);", replace: "  if (format === 'markdown') return renderMarkdown(result);", expect: T.rpDispatch },

  // ── cli ──────────────────────────────────────────────────────
  { id: 'V165', why: 'USAGE 的 explain 参数文案改成 <code>', file: 'src/cli.mjs', find: '  seccompproof explain <规则码>', replace: '  seccompproof explain <code>', expect: T.clRunBasic },
  { id: 'V166', why: 'parseArgs 不再认 -q', file: 'src/cli.mjs', find: "    if (a === '--quiet' || a === '-q') { out.quiet = true; continue; }", replace: "    if (a === '--quiet') { out.quiet = true; continue; }", expect: T.clParse },
  { id: 'V167', why: 'parseArgs 放行 --format 后跟选项', file: 'src/cli.mjs', find: "      if (v === undefined || v.startsWith('-')) throw new UsageError('--format 需要一个值（text / json / markdown）');", replace: "      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');", expect: T.clParseErr },
  { id: 'V168', why: 'FORMATS 漏掉 md', file: 'src/cli.mjs', find: "const FORMATS = ['text', 'json', 'markdown', 'md'];", replace: "const FORMATS = ['text', 'json', 'markdown'];", expect: T.clParse },
  { id: 'V169', why: 'parseArgs 放行未知选项', file: 'src/cli.mjs', find: "    if (a.startsWith('-') && a !== '-') throw new UsageError(`不认识的选项：${a}`);", replace: "    if (false) throw new UsageError(`不认识的选项：${a}`);", expect: T.clParseErr },
  { id: 'V170', why: 'parseArgs 放行第三个位置参数', file: 'src/cli.mjs', find: "  if (positional.length > 2) throw new UsageError(`多余的参数：${positional.slice(2).join(' ')}`);", replace: "  if (positional.length > 3) throw new UsageError(`多余的参数：${positional.slice(2).join(' ')}`);", expect: T.clParseErr },
  { id: 'V171', why: 'loadPolicy 缺路径文案改字', file: 'src/cli.mjs', find: "  if (!path) throw new UsageError('缺少策略文件路径：seccompproof audit <policy.json>');", replace: "  if (!path) throw new UsageError('缺少策略文件路径');", expect: T.clLoadErr },
  { id: 'V172', why: 'loadPolicy 的 JSON 解析错误改成 UsageError', file: 'src/cli.mjs', find: '    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);', replace: '    throw new UsageError(`策略文件不是合法 JSON：${e.message}`);', expect: T.clLoadErr },
  { id: 'V173', why: 'loadPolicy 的读文件错误改成 PolicyError', file: 'src/cli.mjs', find: '    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);', replace: '    throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);', expect: T.clLoadErr },
  { id: 'V174', why: 'renderRules 的 json 漏掉 witnessKind', file: 'src/cli.mjs', find: '      summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,', replace: '      summary: r.summary, breach: r.breach,', expect: T.clRules },
  { id: 'V175', why: 'renderRules 的末尾计数文案改字', file: 'src/cli.mjs', find: '  L.push(`共 ${rules.length} 条规则码。`);', replace: '  L.push(`共 ${rules.length} 条。`);', expect: T.clRenderRules },
  { id: 'V176', why: 'renderExplain 的「会改变结论」写反', file: 'src/cli.mjs', find: "  L.push(`会改变结论：${rule.breach ? '是' : '否'}`);", replace: "  L.push(`会改变结论：${rule.breach ? '否' : '是'}`);", expect: T.clExplain },
  { id: 'V177', why: 'renderExplain 的元层见证形态文案改字', file: 'src/cli.mjs', find: "    L.push('见证形态：无（元层规则）');", replace: "    L.push('见证形态：无');", expect: T.clExplain },
  { id: 'V178', why: 'run --version 多出 v 前缀', file: 'src/cli.mjs', find: '  if (args.version) return { stdout: `seccompproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };', replace: '  if (args.version) return { stdout: `seccompproof v${VERSION}`, exitCode: EXIT_CODES.SOUND };', expect: T.clRunBasic },
  { id: 'V179', why: 'run --help 的退出码改成 2', file: 'src/cli.mjs', find: '  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', replace: '  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', expect: T.clRunBasic },
  { id: 'V180', why: 'run 空命令的退出码改成 0', file: 'src/cli.mjs', find: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', replace: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', expect: T.clRunBasic },
  { id: 'V181', why: 'run audit 的退出码恒为 0', file: 'src/cli.mjs', find: '    const code = exitCodeForVerdict(result.verdict);', replace: '    const code = 0;', expect: T.clAudit },
  { id: 'V182', why: 'run --quiet 只输出结论行', file: 'src/cli.mjs', find: '    if (args.quiet) return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };', replace: '    if (args.quiet) return { stdout: `结论：${result.verdict}`, exitCode: code };', expect: T.clQuiet },
  { id: 'V183', why: 'run rules 的退出码改成 2', file: 'src/cli.mjs', find: '    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };', replace: '    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.USAGE };', expect: T.clRules },
  { id: 'V184', why: 'run explain 规则码不再转大写', file: 'src/cli.mjs', find: '    const rule = RULES_BY_CODE.get(args.target.toUpperCase());', replace: '    const rule = RULES_BY_CODE.get(args.target);', expect: T.clExplain },
  { id: 'V185', why: 'run explain 未登记规则码文案改字', file: 'src/cli.mjs', find: '    if (!rule) throw new UsageError(`未登记的规则码：${args.target}（可用 seccompproof rules 查看全部）`);', replace: '    if (!rule) throw new UsageError(`未登记的规则码：${args.target}`);', expect: T.clErrors },
  { id: 'V186', why: 'run 未知子命令文案改字', file: 'src/cli.mjs', find: '  throw new UsageError(`不认识的子命令：${args.command}`);', replace: '  throw new UsageError(`未知子命令：${args.command}`);', expect: T.clErrors },
  { id: 'V187', why: 'run explain 缺参文案改字', file: 'src/cli.mjs', find: "    if (!args.target) throw new UsageError('缺少规则码：seccompproof explain SC101');", replace: "    if (!args.target) throw new UsageError('缺少规则码');", expect: T.clErrors },

  // ── bin / index ──────────────────────────────────────────────
  { id: 'V188', why: 'bin 成功输出不再带换行', file: 'bin/seccompproof.mjs', find: '  process.stdout.write(`${stdout}\\n`);', replace: '  process.stdout.write(stdout);', expect: T.clBin },
  { id: 'V189', why: 'bin 错误路径退出码改成 1', file: 'bin/seccompproof.mjs', find: '    process.exitCode = 2;', replace: '    process.exitCode = 1;', expect: T.clBin },
  { id: 'V190', why: 'index 不再导出 VERSION', file: 'src/index.mjs', find: "export { VERSION } from './version.mjs';", replace: '// 变异：不再导出 VERSION', expect: T.clApi },
  { id: 'V191', why: 'index 多导出一个符号', file: 'src/index.mjs', find: "export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';", replace: "export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';\nexport const EXTRA = 1;", expect: T.clApi },
  { id: 'V192', why: 'index 多出 default 导出', file: 'src/index.mjs', find: "export { VERSION } from './version.mjs';", replace: "export { VERSION } from './version.mjs';\nexport default null;", expect: T.clApi },
];

const SYNC_EXPERIMENTS = [
  { id: 'S01', why: 'KIND_OF_CODE 的 SC101 形态改名 → 检查 1 必须报不一致', file: 'src/witness.mjs', find: "  SC101: 'default-allow',", replace: "  SC101: 'default-allow-x'," },
  { id: 'S02', why: 'KIND_OF_CODE 多出未登记规则码 SC999 → 检查 1/2 必须报', file: 'src/witness.mjs', find: "  SC110: 'profile-opt-in-unconfined',", replace: "  SC110: 'profile-opt-in-unconfined',\n  SC999: 'fake-kind'," },
  { id: 'S03', why: 'src 注释里出现未登记规则码 SC999 → 检查 2 必须报', file: 'src/rules.mjs', find: '// 纯叶子模块：规则表 + 发现构造函数。零内部 import。', replace: '// 纯叶子模块：规则表 + 发现构造函数。零内部 import。SC999' },
  { id: 'S04', why: 'README 规则表 SC101 严重度改成 error → 检查 3 必须报', file: 'README.md', find: '| `SC101` | default | critical | default-allow |', replace: '| `SC101` | default | error | default-allow |' },
  { id: 'S05', why: 'README 规则表 SC103 层级改成 arch → 检查 3 必须报', file: 'README.md', find: '| `SC103` | allowlist | critical | clone-namespace-open |', replace: '| `SC103` | arch | critical | clone-namespace-open |' },
  { id: 'S06', why: 'README 规则表 SC104 行重复 → 检查 3 必须报', file: 'README.md', find: '| `SC104` | allowlist | critical | personality-open |', replace: '| `SC104` | allowlist | critical | personality-open |\n| `SC104` | allowlist | critical | personality-open |' },
  { id: 'S07', why: 'README 出现已删除规则码 SC999 → 检查 3 必须报', file: 'README.md', find: '## License', replace: '## License\n\nSC999' },
  { id: 'S08', why: 'README 规则表 SC105 行换成 SC915 → 检查 3 必须报', file: 'README.md', find: '| `SC105` | allowlist | error | io-uring-allowed |', replace: '| `SC915` | allowlist | error | io-uring-allowed |' },
  { id: 'S09', why: 'LAYER_LABELS 的 meta 键改名 → 检查 4 必须报', file: 'src/rules.mjs', find: "  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',", replace: "  metadata: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权'," },
  { id: 'S10', why: 'SC101 的 witnessKind 改成未登记形态 → 检查 4 必须报', file: 'src/rules.mjs', find: "witnessKind: 'default-allow',", replace: "witnessKind: 'default-allow-x'," },
  { id: 'S11', why: 'SC101 的 witness 从 fixture 改成 mutation → 检查 5 必须报', file: 'src/rules.mjs', find: "    witness: 'fixture', breach: true, witnessKind: 'default-allow',", replace: "    witness: 'mutation', breach: true, witnessKind: 'default-allow'," },
  { id: 'S12', why: 'ARCHITECTURE 把 L4 的允许 import 改成无内部依赖 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L4 | report | L0–L1 |', replace: '| L4 | report | （无内部依赖） |' },
  { id: 'S13', why: 'ARCHITECTURE 把 L4 的模块名写错 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L4 | report | L0–L1 |', replace: '| L4 | reporter | L0–L1 |' },
  { id: 'S14', why: 'engine（L1）跨层 import proof（L2）→ 检查 6 必须报', file: 'src/engine.mjs', find: "import { ManifestError, ScenarioError } from './errors.mjs';", replace: "import { provePolicy } from './proof.mjs';\nimport { ManifestError, ScenarioError } from './errors.mjs';" },
  { id: 'S15', why: 'engine import 分层表里没有的模块 → 检查 6 必须报', file: 'src/engine.mjs', find: "import { ManifestError, ScenarioError } from './errors.mjs';", replace: "import { ManifestError, ScenarioError } from './nosuch.mjs';" },
  { id: 'S16', why: 'ARCHITECTURE 的 L0 漏掉 seccomp → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L0 | version, errors, verdict, rules, seccomp | （无内部依赖） |', replace: '| L0 | version, errors, verdict, rules | （无内部依赖） |' },
  { id: 'S17', why: 'SC110 探针触发值写错 → 所有夹具都命中不了 SC110，检查 7 必须报', file: 'src/witness.mjs', find: "    code: 'SC110', own: 'scope', values: ['opt-in'],", replace: "    code: 'SC110', own: 'scope', values: ['opt-in-x']," },
];

// ── 执行器 ────────────────────────────────────────────────────
function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test'))
    .filter((n) => n.endsWith('.test.mjs'))
    .sort()
    .map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  const failed = [];
  for (const line of text.split('\n')) {
    const m = /^not ok \d+ - (.+)$/.exec(line);
    if (m) failed.push(m[1].replace(/\\(.)/g, '$1'));
  }
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? NaN);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? NaN);
  return { status: r.status, failed, total, pass, text };
}

function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

function testNames() {
  const names = new Set();
  const dir = join(ROOT, 'test');
  for (const n of readdirSync(dir).filter((x) => x.endsWith('.test.mjs'))) {
    const src = readFileSync(join(dir, n), 'utf8');
    for (const m of src.matchAll(/^test\('([^']+)'/gm)) names.add(m[1]);
  }
  return names;
}

const picked = (id) => {
  if (pickedIds.length === 0) return true;
  return pickedIds.some((p) => id === p || id.startsWith(p));
};
let pickedIds = [];

function lint() {
  const names = testNames();
  let bad = 0;
  for (const m of MUTATIONS) {
    const p = join(ROOT, m.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${m.id} 文件不存在：${m.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), m.find);
    if (n !== 1) {
      console.log(`  ✘ ${m.id} ${m.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 60)}`);
      bad += 1;
    }
    if (!names.has(m.expect)) {
      console.log(`  ✘ ${m.id} expect 不是任何测试用例名：${m.expect}`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    const p = join(ROOT, e.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${e.id} 文件不存在：${e.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), e.find);
    if (n !== 1) {
      console.log(`  ✘ ${e.id} ${e.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 60)}`);
      bad += 1;
    }
  }
  console.log(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 / expect 不合法 ${bad} 条`);
  process.exitCode = bad === 0 ? 0 : 1;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--lint')) {
    lint();
    return;
  }
  pickedIds = args.filter((a) => !a.startsWith('-'));
  const names = testNames();

  const base = runTests(ROOT);
  if (base.status !== 0 || base.pass !== base.total || base.total !== base.pass) {
    console.error(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：`);
    for (const f of base.failed.slice(0, 5)) console.error(`  · ${f}`);
    process.exitCode = 2;
    return;
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));

  const rows = [];
  let killed = 0;
  let survived = 0;
  let misdirected = 0;
  const work = mkdtempSync(join(tmpdir(), 'seccompproof-mutate-'));
  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));
      const target = join(dir, m.file);
      if (!existsSync(target)) {
        rows.push({ id: m.id, state: '无效', detail: `目标文件不存在：${m.file}` });
        misdirected += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);
      if (!names.has(m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → expect 不是合法用例名：${m.expect}` });
        misdirected += 1;
      } else if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
      } else if (!r.failed.some((name) => name === m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
      } else {
        rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
        killed += 1;
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'seccompproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) cpSync(join(ROOT, f), join(dir, f));
      const target = join(dir, e.file);
      if (!existsSync(target)) {
        syncRows.push({ id: e.id, state: '漏检', detail: `目标文件不存在：${e.file}` });
        syncMissed += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '漏检', detail: `变异点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 48)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（check-rules-sync 仍通过）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  const out = [];
  out.push('seccompproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push(`被杀 ${killed} / 存活 ${survived} / 指错 ${misdirected} / 对账漏检 ${syncMissed}`);
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  console.log(out.join('\n'));
  process.exitCode = ok ? 0 : 1;
}

main();
