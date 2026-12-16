// 四类错误：用法错误 / 策略不合法 / profile 不合法 / 系统调用请求不合法。
// 四者都映射到退出码 2（不是「策略有问题」的 1 或 3），调用方可以按 code 区分来源。
export const ERR_USAGE = 'ERR_USAGE';
export const ERR_POLICY = 'ERR_POLICY';
export const ERR_MANIFEST = 'ERR_MANIFEST';
export const ERR_SCENARIO = 'ERR_SCENARIO';

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = ERR_USAGE;
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = ERR_POLICY;
  }
}

export class ManifestError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ManifestError';
    this.code = ERR_MANIFEST;
  }
}

export class ScenarioError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScenarioError';
    this.code = ERR_SCENARIO;
  }
}
