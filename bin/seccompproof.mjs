#!/usr/bin/env node
// CLI 入口：打印 run() 的结果；四类错误统一映射到 stderr「错误：…」+「退出码：2」，退出码 2。
import { run } from '../src/cli.mjs';
import { UsageError, PolicyError, ManifestError, ScenarioError } from '../src/errors.mjs';

try {
  const { stdout, exitCode } = run(process.argv.slice(2));
  process.stdout.write(`${stdout}\n`);
  process.exitCode = exitCode;
} catch (e) {
  if (e instanceof UsageError || e instanceof PolicyError || e instanceof ManifestError || e instanceof ScenarioError) {
    process.stderr.write(`错误：${e.message}\n退出码：2\n`);
    process.exitCode = 2;
  } else {
    throw e;
  }
}
