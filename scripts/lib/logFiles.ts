/**
 * Crash-safe, one-writer-at-a-time file handling for the log and witness CLIs.
 *
 * - `withLock(lockPath, fn)`: an exclusive lock FILE (created with O_EXCL) naming its
 *   owner's pid and host. A lock left by a process that died ON THIS HOST is broken; any
 *   other lock is waited for (`WAICT_LOCK_TIMEOUT_MS`, default 30 s) and never broken on
 *   age alone — so a lock held from another host (a shared directory) is never stolen.
 * - `writeAtomic(file, data)`: a temp file in the same directory, fsync, rename over the
 *   target, fsync the directory. A reader, or a crash, sees the old file or the new one,
 *   never a torn one.
 * - `failpoint(name)`: TEST-ONLY crash simulation. When `FADELINK_TEST_FAILPOINT` names
 *   this point the process exits at once (code 86), as if it had crashed there. The tests
 *   use it to prove the ORDER of writes (tests/logCrashSafety.test.ts); it does nothing
 *   unless that variable is set.
 */
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { hostname } from 'node:os';
import { basename, dirname, join } from 'node:path';

/** A refusal the CLI reports and exits with; thrown (not `process.exit`) so locks are released. */
export class CliFailure extends Error {
  constructor(
    message: string,
    readonly code = 1,
  ) {
    super(message);
  }
}

const sleepSync = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM'; // exists, but not ours to signal
  }
}

function lockTimeoutMs(): number {
  const v = Number(process.env.WAICT_LOCK_TIMEOUT_MS ?? 30_000);
  return Number.isFinite(v) && v >= 0 ? v : 30_000;
}

export function withLock<T>(lockPath: string, fn: () => T): T {
  const me = JSON.stringify({ pid: process.pid, host: hostname() });
  const timeout = lockTimeoutMs();
  const t0 = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, 'wx', 0o600);
      try {
        writeSync(fd, me);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    }
    let raw = '';
    let holder: { pid?: unknown; host?: unknown } = {};
    try {
      raw = readFileSync(lockPath, 'utf8');
      holder = JSON.parse(raw) as typeof holder;
    } catch {
      /* just removed, or still being written: look again */
    }
    if (holder.host === hostname() && typeof holder.pid === 'number' && !alive(holder.pid)) {
      // Left by a process that died here. Break it only if it is still that same lock.
      try {
        if (readFileSync(lockPath, 'utf8') === raw) unlinkSync(lockPath);
      } catch {
        /* already gone */
      }
      continue;
    }
    if (Date.now() - t0 >= timeout) {
      throw new CliFailure(
        `${lockPath} is held by ${raw || 'a writer that died while taking it (an empty lock file)'} — waited ${timeout} ms. ` +
          'If no log or witness command is running, remove the file by hand.',
      );
    }
    sleepSync(50);
  }
  try {
    return fn();
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {
      /* already gone */
    }
  }
}

export function writeAtomic(file: string, data: string | Uint8Array, mode = 0o644): void {
  const dir = dirname(file);
  const tmp = join(dir, `.${basename(file)}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`);
  const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
  const fd = openSync(tmp, 'wx', mode);
  try {
    let off = 0;
    while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {
      /* best effort */
    }
    throw e;
  }
  closeSync(fd);
  renameSync(tmp, file);
  try {
    const d = openSync(dir, 'r');
    try {
      fsyncSync(d);
    } finally {
      closeSync(d);
    }
  } catch {
    /* directory fsync is not supported on every platform */
  }
}

export function failpoint(name: string): void {
  if (process.env.FADELINK_TEST_FAILPOINT === name) process.exit(86);
}
