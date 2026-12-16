import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ERR_USAGE, ERR_POLICY, ERR_MANIFEST, ERR_SCENARIO,
  UsageError, PolicyError, ManifestError, ScenarioError,
} from '../src/errors.mjs';

test('errors：四类错误的 name 与 code', () => {
  assert.equal(ERR_USAGE, 'ERR_USAGE');
  assert.equal(ERR_POLICY, 'ERR_POLICY');
  assert.equal(ERR_MANIFEST, 'ERR_MANIFEST');
  assert.equal(ERR_SCENARIO, 'ERR_SCENARIO');
  const cases = [
    [UsageError, 'UsageError', ERR_USAGE],
    [PolicyError, 'PolicyError', ERR_POLICY],
    [ManifestError, 'ManifestError', ERR_MANIFEST],
    [ScenarioError, 'ScenarioError', ERR_SCENARIO],
  ];
  for (const [Ctor, name, code] of cases) {
    const e = new Ctor('出错了');
    assert.equal(e instanceof Error, true, name);
    assert.equal(e instanceof Ctor, true, name);
    assert.equal(e.name, name);
    assert.equal(e.code, code);
    assert.equal(e.message, '出错了');
  }
  // 四类错误互不继承
  assert.equal(new UsageError('x') instanceof PolicyError, false);
  assert.equal(new PolicyError('x') instanceof ManifestError, false);
  assert.equal(new ManifestError('x') instanceof ScenarioError, false);
  assert.equal(new ScenarioError('x') instanceof UsageError, false);
});
