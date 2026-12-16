import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from '../src/verdict.mjs';

test('verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）', () => {
  assert.deepEqual(VERDICTS, { SOUND: 'sound', BYPASSABLE: 'bypassable', UNPROVEN: 'unproven' });
  assert.deepEqual(EXIT_CODES, { SOUND: 0, BYPASSABLE: 1, USAGE: 2, UNPROVEN: 3 });
  assert.equal(effectOfSeverity('critical'), 'bypassable');
  assert.equal(effectOfSeverity('error'), 'bypassable');
  assert.equal(effectOfSeverity('unproven'), 'unproven');
  assert.equal(effectOfSeverity('warning'), null);
  assert.equal(effectOfSeverity('weird'), null);
});

test('verdict：verdictFromFindings 优先级 bypassable > unproven > sound', () => {
  assert.equal(verdictFromFindings([]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'critical' }, { severity: 'unproven' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }]), 'bypassable');
});

test('verdict：exitCodeForVerdict 与未知结论回落 2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('bypassable'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('unknown'), 2);
  assert.equal(exitCodeForVerdict(undefined), 2);
  assert.equal(exitCodeForVerdict(''), 2);
});

test('verdict：combineProofStatuses 合成顺序 unsound > unproven > sound', () => {
  assert.equal(combineProofStatuses([]), 'sound');
  assert.equal(combineProofStatuses(['sound', 'sound']), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound']), 'unsound');
  assert.equal(combineProofStatuses(['unsound', 'unproven', 'sound']), 'unsound');
  assert.equal(combineProofStatuses(['unproven', 'sound', 'unproven']), 'unproven');
});
