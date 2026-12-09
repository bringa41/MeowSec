import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const EXIT_CODE_META = {
  0: { name: 'Success', description: 'Command completed cleanly' },
  1: { name: 'InternalError', description: 'Unexpected internal error inside the backend' },
  2: { name: 'UsageError', description: 'Invalid arguments or missing required flag' },
  3: { name: 'TargetError', description: 'Target file/folder is missing or could not be analysed' },
  4: { name: 'PartialSuccess', description: 'Result is usable but incomplete (limits, skipped entries, collision, or history write failure)' },
  5: { name: 'OutputError', description: 'Report file, output directory, or database could not be written' },
  6: { name: 'VerificationFailed', description: 'Verification detected a forensic discrepancy (valid result, not a crash)' },
};

export function classifyOutcome(exitCode, stdoutText, parsedJson, parseError) {
  if (exitCode !== null && (exitCode < 0 || exitCode > 6)) {
    return {
      outcome: 'deployment-failure',
      hasReport: false,
      label: `Deployment failure (exit ${exitCode})`,
    };
  }
  const hasOutput = stdoutText.trim().length > 0;
  if (hasOutput && parseError) {
    return {
      outcome: 'invalid-json',
      hasReport: false,
      label: 'Invalid JSON on stdout',
    };
  }
  const meta = EXIT_CODE_META[exitCode] || { name: 'Unknown', description: 'Unknown exit status' };
  return {
    outcome: meta.name,
    hasReport: Boolean(parsedJson),
    label: `${meta.name} (exit ${exitCode})`,
  };
}

export function detectNativeExecutable(repoRoot, customExe) {
  const candidates = [
    customExe,
    process.env.MEOWSEC_EXE,
    repoRoot ? path.join(repoRoot, 'dist', 'MeowSec-Release', 'meowsec.exe') : '',
    repoRoot ? path.join(repoRoot, 'build', 'Release', 'meowsec.exe') : '',
    repoRoot ? path.join(repoRoot, 'meowsec.exe') : '',
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      const resolved = path.resolve(candidate);
      if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        return resolved;
      }
    } catch {
      // ignore invalid path
    }
  }
  return null;
}

export function runNativeMeowSec({ exePath, args, onProgress, signal, timeoutMs = 120000 }) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const cwd = path.dirname(exePath);
    const stdoutChunks = [];
    let stderrBuffer = '';
    const stderrLines = [];
    let settled = false;
    let killedBySignal = false;
    let timedOut = false;

    const child = spawn(exePath, args, {
      cwd,
      shell: false,
      windowsHide: true,
    });

    const finish = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve({
        ...payload,
        durationMs: Date.now() - startedAt,
        commandLine: `"${exePath}" ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`,
        args,
        mode: 'native',
      });
    };

    const terminateChild = () => {
      try {
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            if (!child.killed) child.kill('SIGKILL');
          } catch {}
        }, 2000);
      } catch {}
    };

    const onAbort = () => {
      killedBySignal = true;
      terminateChild();
    };

    if (signal) {
      if (signal.aborted) {
        onAbort();
      } else {
        signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    const timer = setTimeout(() => {
      timedOut = true;
      terminateChild();
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stderrBuffer += text;
      const parts = stderrBuffer.split(/\r?\n/);
      stderrBuffer = parts.pop() || '';
      for (const line of parts) {
        if (!line.trim()) continue;
        stderrLines.push(line);
        if (onProgress) onProgress(line);
      }
    });

    child.on('error', (err) => {
      finish({
        exitCode: -1,
        outcome: 'failed-to-start',
        hasReport: false,
        data: null,
        stderr: stderrLines.concat([`Failed to start meowsec.exe: ${err.message}`]),
        error: err.message,
      });
    });

    child.on('close', (code) => {
      if (stderrBuffer.trim()) {
        stderrLines.push(stderrBuffer.trim());
        if (onProgress) onProgress(stderrBuffer.trim());
      }
      if (killedBySignal) {
        return finish({
          exitCode: -1,
          outcome: 'cancelled',
          hasReport: false,
          data: null,
          stderr: stderrLines.concat(['meowsec: operation cancelled by examiner']),
          error: 'Operation cancelled by examiner',
        });
      }
      if (timedOut) {
        return finish({
          exitCode: -1,
          outcome: 'timeout',
          hasReport: false,
          data: null,
          stderr: stderrLines.concat(['meowsec: operation terminated after timeout']),
          error: 'Operation terminated after timeout',
        });
      }

      const stdoutText = Buffer.concat(stdoutChunks).toString('utf8');
      let parsed = null;
      let parseError = null;
      if (stdoutText.trim().length > 0) {
        try {
          parsed = JSON.parse(stdoutText);
        } catch (err) {
          parseError = err.message;
        }
      }
      const classified = classifyOutcome(code ?? 1, stdoutText, parsed, parseError);
      finish({
        exitCode: code ?? 1,
        outcome: classified.outcome,
        hasReport: classified.hasReport,
        data: parsed,
        stderr: stderrLines,
        error: parseError || (!parsed && stderrLines.length ? stderrLines[stderrLines.length - 1] : null),
      });
    });
  });
}
