// 被审对象：seccompproof.policy.v1 —— 5 个 section、7 个 enum dial；任一 dial 可写 "opaque"。
// 缺省字段取默认值（一份严格策略）；未知字段 / 未知取值 / 类型不对一律 PolicyError（退出 2），不静默回落。
import { isPlainObject, isNonEmptyString } from './seccomp.mjs';
import { PolicyError } from './errors.mjs';

export const SCHEMA = 'seccompproof.policy.v1';
export const SECTIONS = ['default', 'allowlist', 'arch', 'ordering', 'binding'];
export const OPAQUE = 'opaque';

export const DIAL_SPECS = [
  {
    name: 'defaultAction', section: 'default', key: 'defaultAction', type: 'enum',
    values: ['errno', 'kill', 'allow', 'log'], default: 'errno',
  },
  {
    name: 'highRisk', section: 'allowlist', key: 'highRisk', type: 'enum',
    values: ['denied', 'allowed'], default: 'denied',
  },
  {
    name: 'argFilters', section: 'allowlist', key: 'argFilters', type: 'enum',
    values: ['masked', 'user-ns-open', 'personality-open', 'unfiltered'], default: 'masked',
  },
  {
    name: 'ioUring', section: 'allowlist', key: 'ioUring', type: 'enum',
    values: ['denied', 'allowed'], default: 'denied',
  },
  {
    name: 'compatArch', section: 'arch', key: 'compatArch', type: 'enum',
    values: ['complete', 'no-x32', 'native-only'], default: 'complete',
  },
  {
    name: 'explicitDeny', section: 'ordering', key: 'explicitDeny', type: 'enum',
    values: ['after-allow', 'before-allow', 'log-only'], default: 'after-allow',
  },
  {
    name: 'scope', section: 'binding', key: 'scope', type: 'enum',
    values: ['enforced', 'opt-in'], default: 'enforced',
  },
];

export const DEFAULTS = Object.fromEntries(DIAL_SPECS.map((s) => [s.name, s.default]));
export const DIAL_NAMES = DIAL_SPECS.map((s) => s.name);
export const ENUM_DIAL_NAMES = [...DIAL_NAMES];

const TOP_KEYS = ['schema', 'name', ...SECTIONS];

function pickEnum(raw, spec) {
  const v = raw[spec.key];
  if (v === undefined) return spec.default;
  if (v === OPAQUE) return OPAQUE;
  if (typeof v !== 'string' || !spec.values.includes(v)) {
    throw new PolicyError(`${spec.name} 必须是 ${spec.values.join(' / ')} 或 "opaque"（收到 ${JSON.stringify(v)}）`);
  }
  return v;
}

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);
  }
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  let name = 'unnamed';
  if (raw.name !== undefined) {
    if (!isNonEmptyString(raw.name)) throw new PolicyError('name 必须是非空字符串');
    name = raw.name;
  }
  const out = { schema: SCHEMA, name };
  for (const section of SECTIONS) {
    const src = raw[section];
    if (src === undefined) {
      const sec = {};
      for (const spec of DIAL_SPECS.filter((s) => s.section === section)) sec[spec.key] = spec.default;
      out[section] = sec;
      continue;
    }
    if (!isPlainObject(src)) throw new PolicyError(`${section} 必须是 JSON 对象`);
    const specs = DIAL_SPECS.filter((s) => s.section === section);
    const allowed = specs.map((s) => s.key);
    for (const k of Object.keys(src)) {
      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);
    }
    const sec = {};
    for (const spec of specs) sec[spec.key] = pickEnum(src, spec);
    out[section] = sec;
  }
  return out;
}

export function opaqueDials(policy) {
  const out = [];
  for (const spec of DIAL_SPECS) {
    if (policy[spec.section][spec.key] === OPAQUE) out.push(spec.name);
  }
  return out;
}

export function getDial(policy, name) {
  const spec = DIAL_SPECS.find((s) => s.name === name);
  if (!spec) throw new PolicyError(`未登记的 dial：${name}`);
  return policy[spec.section][spec.key];
}

export function clonePolicy(policy) {
  const out = { schema: policy.schema, name: policy.name };
  for (const section of SECTIONS) {
    const sec = {};
    for (const spec of DIAL_SPECS.filter((s) => s.section === section)) {
      sec[spec.key] = policy[section][spec.key];
    }
    out[section] = sec;
  }
  return out;
}

export function setDial(policy, name, value) {
  const spec = DIAL_SPECS.find((s) => s.name === name);
  if (!spec) throw new PolicyError(`未登记的 dial：${name}`);
  const out = clonePolicy(policy);
  out[spec.section][spec.key] = value;
  return out;
}
