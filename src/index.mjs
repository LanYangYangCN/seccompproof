// 公共 API 纯 re-export。任何子模块的新导出都必须在这里登记（test/cli.test.mjs 核对导出数量与名字）。
export { VERSION } from './version.mjs';
export { ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO, UsageError, PolicyError, ManifestError, ScenarioError } from './errors.mjs';
export {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from './verdict.mjs';
export {
  LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES,
  WITNESS_KINDS, finding,
} from './rules.mjs';
export {
  ARCHES, ARCH_TO_OCI, OCI_ARCHES, ALLOW, ERRNO, KILL, LOG, ACTIONS, ALLOWING_ACTIONS, DEFAULT_ERRNO_RET, OPS,
  MAX_ARGS, MAX_UINT32, NS_MASK, CLONE_NEWUSER, NS_MASK_WITHOUT_USER, PERSONALITY_ARG, SAFE_ALLOWLIST, HIGH_RISK,
  EXPLICIT_DENY, IO_URING, PROBE_DEFAULT, PROBE_HIGH_RISK, PROBE_IO_URING, isPlainObject, isNonEmptyString, isUint32,
  isArch, isOciArch, isAction, isOp, isAllowingAction, argAt, argMatches, ruleLabel, describeSyscall,
} from './seccomp.mjs';
export {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES, validatePolicy,
  opaqueDials, getDial, clonePolicy, setDial,
} from './policy.mjs';
export { renderProfile, renderedRuleCount, renderedArchCount } from './render.mjs';
export {
  REQUEST_KEYS, PROGRAM_KEYS, RULE_KEYS, ARG_KEYS, SCOPES, normalizeRequest, validateProgram, ruleMatches, invoke,
  decisionLabel,
} from './engine.mjs';
export { OBLIGATION_SPECS, provePolicy } from './proof.mjs';
export {
  KIND_OF_CODE, ALL_DIALS, PROBE_ATTEMPTS, isDeviant, resetDial, effectiveConfig, evaluateProbe, allowedFor,
  collectWitnesses,
} from './witness.mjs';
export { OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck, auditPolicy } from './audit.mjs';
export {
  VERDICT_MARK, PROOF_MARK, severityTag, layerShort, requestLabel, observationLabel, necessityLabel,
  renderFinding, renderText, renderJson, renderMarkdown, render,
} from './report.mjs';
export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';
