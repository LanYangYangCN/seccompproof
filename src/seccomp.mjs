// 纯叶子模块：seccomp / OCI seccomp profile 领域原语。零内部 import。
//
// 语义依据 OCI runtime-spec 的 linux.seccomp 结构（defaultAction / defaultErrnoRet /
// architectures / syscalls[].{names, action, args}）与 libseccomp 的过滤器模型：
//   · 默认动作 defaultAction 是未命中任何规则时的动作：SCMP_ACT_ALLOW 放行，
//     SCMP_ACT_LOG 放行并记录（不是拦截），SCMP_ACT_ERRNO 以 errnoRet 拦截，SCMP_ACT_KILL_PROCESS 终止进程；
//   · architectures 列出 profile 覆盖的 ABI；未列出的架构上的请求按默认动作求值（本工具的参考语义）；
//   · syscalls 数组按声明顺序逐条匹配，最后一条匹配的规则生效（last-match-wins）；
//   · 每条规则 names 命中且全部 args 条件成立才算匹配；args 缺省视为无参数条件；
//   · 参数比较：EQ / NE / LT / LE / GT / GE 直接比较，MASKED_EQ 判 (arg & value) === valueTwo；
//   · 未提供的参数寄存器按 0 处理。
export const ARCHES = ['x86_64', 'x86', 'x32'];

export const ARCH_TO_OCI = {
  x86_64: 'SCMP_ARCH_X86_64',
  x86: 'SCMP_ARCH_X86',
  x32: 'SCMP_ARCH_X32',
};

export const OCI_ARCHES = Object.values(ARCH_TO_OCI);

export const ALLOW = 'SCMP_ACT_ALLOW';
export const ERRNO = 'SCMP_ACT_ERRNO';
export const KILL = 'SCMP_ACT_KILL_PROCESS';
export const LOG = 'SCMP_ACT_LOG';

export const ACTIONS = [ALLOW, ERRNO, KILL, LOG];
export const ALLOWING_ACTIONS = [ALLOW, LOG];
export const DEFAULT_ERRNO_RET = 1;

export const OPS = [
  'SCMP_CMP_EQ', 'SCMP_CMP_NE', 'SCMP_CMP_LT', 'SCMP_CMP_LE',
  'SCMP_CMP_GT', 'SCMP_CMP_GE', 'SCMP_CMP_MASKED_EQ',
];

export const MAX_ARGS = 6;
export const MAX_UINT32 = 0xffffffff;
// CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET
export const NS_MASK = 0x7e020000;
export const CLONE_NEWUSER = 0x10000000;
export const NS_MASK_WITHOUT_USER = 0x6e020000;
export const PERSONALITY_ARG = 0x8;

export const SAFE_ALLOWLIST = [
  'read', 'write', 'close', 'fstat', 'newfstatat', 'statx', 'lseek', 'mmap', 'mprotect', 'munmap',
  'brk', 'rt_sigaction', 'rt_sigprocmask', 'rt_sigreturn', 'ioctl', 'pread64', 'pwrite64',
  'readv', 'writev', 'access', 'faccessat', 'faccessat2', 'pipe', 'pipe2', 'select', 'pselect6',
  'sched_yield', 'mremap', 'madvise', 'dup', 'dup2', 'dup3', 'nanosleep', 'clock_nanosleep',
  'getpid', 'getppid', 'getuid', 'geteuid', 'getgid', 'getegid', 'gettid', 'futex',
  'set_tid_address', 'set_robust_list', 'rseq', 'prlimit64', 'getrandom', 'clock_gettime',
  'clock_getres', 'gettimeofday', 'exit', 'exit_group', 'wait4', 'waitid', 'kill', 'tgkill',
  'sigaltstack', 'uname', 'sysinfo', 'getcwd', 'chdir', 'fchdir', 'mkdir', 'mkdirat', 'rmdir',
  'unlink', 'unlinkat', 'rename', 'renameat', 'renameat2', 'fchmod', 'fchmodat', 'fchown',
  'fchownat', 'umask', 'getdents64', 'openat', 'openat2', 'getrlimit', 'setrlimit', 'getrusage',
  'getgroups', 'arch_prctl', 'fcntl',
];

export const HIGH_RISK = [
  'ptrace', 'mount', 'umount2', 'unshare', 'setns', 'bpf', 'keyctl', 'add_key', 'request_key',
  'kexec_load', 'kexec_file_load', 'init_module', 'finit_module', 'delete_module',
  'open_by_handle_at', 'name_to_handle_at', 'process_vm_readv', 'process_vm_writev',
  'pivot_root', 'chroot', 'userfaultfd', 'perf_event_open', 'reboot', 'swapon', 'swapoff',
  'acct', 'syslog', 'settimeofday', 'clock_settime', 'sethostname', 'setdomainname',
];

export const EXPLICIT_DENY = ['ptrace', 'unshare', 'bpf', 'mount'];

export const IO_URING = ['io_uring_setup', 'io_uring_enter', 'io_uring_register'];

export const PROBE_DEFAULT = 'kcmp';
export const PROBE_HIGH_RISK = 'keyctl';
export const PROBE_IO_URING = 'io_uring_setup';

export function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function isNonEmptyString(v) {
  return typeof v === 'string' && v.length > 0;
}

export function isUint32(v) {
  return Number.isInteger(v) && v >= 0 && v <= MAX_UINT32;
}

export function isArch(v) {
  return ARCHES.includes(v);
}

export function isOciArch(v) {
  return OCI_ARCHES.includes(v);
}

export function isAction(v) {
  return ACTIONS.includes(v);
}

export function isOp(v) {
  return OPS.includes(v);
}

export function isAllowingAction(action) {
  return ALLOWING_ACTIONS.includes(action);
}

export function argAt(args, index) {
  return args[index] ?? 0;
}

export function argMatches(spec, args) {
  const actual = argAt(args, spec.index);
  switch (spec.op) {
    case 'SCMP_CMP_EQ': return actual === spec.value;
    case 'SCMP_CMP_NE': return actual !== spec.value;
    case 'SCMP_CMP_LT': return actual < spec.value;
    case 'SCMP_CMP_LE': return actual <= spec.value;
    case 'SCMP_CMP_GT': return actual > spec.value;
    case 'SCMP_CMP_GE': return actual >= spec.value;
    case 'SCMP_CMP_MASKED_EQ': return ((actual & spec.value) >>> 0) === spec.valueTwo;
    default: return false;
  }
}

export function ruleLabel(rule) {
  if (rule.names.length <= 3) return rule.names.join(', ');
  return `${rule.names.slice(0, 2).join(', ')} 等 ${rule.names.length} 个`;
}

export function describeSyscall(req) {
  const argsText = req.args.length === 0
    ? `${req.name}（无参数）`
    : `${req.name}(${req.args.map((n) => `0x${n.toString(16)}`).join(', ')})`;
  return `架构 ${req.arch} 调用 ${argsText}`;
}
