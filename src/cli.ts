import { readFile } from 'node:fs/promises';
import { compareSeverity, evaluatePolicy } from './evaluate.js';
import { mergePolicies } from './merge.js';
import { parsePolicy, serializePolicy } from './parse.js';
import type { Severity } from './types.js';
import { VERSION } from './version.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: () => Promise<string>;
}

export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_USAGE = 2;

const USAGE = `Usage:
  csp-kit check [options] POLICY|@FILE|-   evaluate a policy
  csp-kit format POLICY|@FILE|-             print one directive per line
  csp-kit merge [--intersect] A B           merge two policies

POLICY is a header value (a leading "Content-Security-Policy:" is accepted),
@FILE reads it from a file and - from stdin.

Options for check:
  --json                 JSON output
  --fail-on LEVEL        exit 1 at or above high|medium|low|info (default: high)
  --meta                 the policy is delivered in a <meta> element

Exit status: 0 ok, 1 findings at or above --fail-on, 2 usage or I/O error.
`;

const LEVELS: Severity[] = ['info', 'low', 'medium', 'high'];

async function load(arg: string, io: CliIo): Promise<string> {
  if (arg === '-') return io.readStdin();
  if (arg.startsWith('@')) return readFile(arg.slice(1), 'utf8');
  return arg;
}

/** Run the CLI and return the exit status. */
export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const args = [...argv];
  if (args.includes('--version') || args.includes('-V')) {
    io.stdout(`${VERSION}\n`);
    return EXIT_OK;
  }
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    (args.length === 0 ? io.stderr : io.stdout)(USAGE);
    return args.length === 0 ? EXIT_USAGE : EXIT_OK;
  }
  const command = args.shift() as string;
  let json = false;
  let meta = false;
  let intersect = false;
  let failOn: Severity = 'high';
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === '--json') json = true;
    else if (a === '--meta') meta = true;
    else if (a === '--intersect') intersect = true;
    else if (a === '--fail-on') {
      const v = args[++i] as Severity | undefined;
      if (!v || !LEVELS.includes(v)) {
        io.stderr(`csp-kit: --fail-on needs one of ${LEVELS.join(', ')}\n`);
        return EXIT_USAGE;
      }
      failOn = v;
    } else if (a.startsWith('--')) {
      io.stderr(`csp-kit: unknown option ${a}\n${USAGE}`);
      return EXIT_USAGE;
    } else rest.push(a);
  }
  try {
    switch (command) {
      case 'check': {
        if (rest.length !== 1) break;
        const policy = parsePolicy(await load(rest[0] as string, io));
        const findings = evaluatePolicy(policy, { meta });
        if (json) {
          io.stdout(`${JSON.stringify({ policy: serializePolicy(policy), findings }, null, 2)}\n`);
        } else if (findings.length === 0) {
          io.stdout('No findings.\n');
        } else {
          for (const f of findings) {
            io.stdout(`${f.severity.padEnd(6)} ${f.id}  ${f.message}\n`);
          }
        }
        return findings.some((f) => compareSeverity(f.severity, failOn) >= 0)
          ? EXIT_FINDINGS
          : EXIT_OK;
      }
      case 'format': {
        if (rest.length !== 1) break;
        const policy = parsePolicy(await load(rest[0] as string, io));
        io.stdout(`${serializePolicy(policy, ';\n')}\n`);
        return EXIT_OK;
      }
      case 'merge': {
        if (rest.length !== 2) break;
        const a = parsePolicy(await load(rest[0] as string, io));
        const b = parsePolicy(await load(rest[1] as string, io));
        io.stdout(`${serializePolicy(mergePolicies(a, b, intersect ? 'intersect' : 'union'))}\n`);
        return EXIT_OK;
      }
      default:
        io.stderr(`csp-kit: unknown command ${command}\n${USAGE}`);
        return EXIT_USAGE;
    }
  } catch (err) {
    io.stderr(`csp-kit: ${err instanceof Error ? err.message : String(err)}\n`);
    return EXIT_USAGE;
  }
  io.stderr(`csp-kit: wrong number of arguments for ${command}\n${USAGE}`);
  return EXIT_USAGE;
}
