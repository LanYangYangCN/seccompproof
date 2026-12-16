// 三值结论与退出码映射。零内部 import。
//
// sound(0)      没有发现会改变结论的规则码：结构证明每条义务成立，见证搜索也造不出越过边界的系统调用。
// bypassable(1) 至少一条 critical / error 级发现（有具体系统调用见证）。
// unproven(3)   只有 unproven 级发现（opaque dial 或两层证据矛盾）—— 「不知道」永不折叠成 sound。
// 用法 / 策略 / profile / 请求不合法 → 2。
export const VERDICTS = {
  SOUND: 'sound',
  BYPASSABLE: 'bypassable',
  UNPROVEN: 'unproven',
};

export const EXIT_CODES = {
  SOUND: 0,
  BYPASSABLE: 1,
  USAGE: 2,
  UNPROVEN: 3,
};

export function effectOfSeverity(severity) {
  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;
  if (severity === 'unproven') return VERDICTS.UNPROVEN;
  return null;
}

export function verdictFromFindings(findings) {
  let verdict = VERDICTS.SOUND;
  for (const f of findings) {
    const effect = effectOfSeverity(f.severity);
    if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;
    if (effect === VERDICTS.UNPROVEN) verdict = VERDICTS.UNPROVEN;
  }
  return verdict;
}

export function exitCodeForVerdict(verdict) {
  if (verdict === VERDICTS.SOUND) return EXIT_CODES.SOUND;
  if (verdict === VERDICTS.BYPASSABLE) return EXIT_CODES.BYPASSABLE;
  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;
  return EXIT_CODES.USAGE;
}

export function combineProofStatuses(statuses) {
  if (statuses.includes('unsound')) return 'unsound';
  if (statuses.includes('unproven')) return 'unproven';
  return 'sound';
}
