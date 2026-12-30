// Command line (the task statement v5, section 2):
//   yuce-verify journal <file> [--docs <folder>] [--expect-seal <hex>] [--expect-head <hex>]
//                              [--quittance <file>]... [--dump-projections <file>]
//                              [--max-line-bytes <n>] [--max-depth <n>] [--json] [--quiet]
//   yuce-verify cut <folder> [--json] [--quiet]
//   yuce-verify report <journal> --seal-frame <n> [--docs <folder>] [--check <report>] [--json] [--quiet]
//   yuce-verify report <cut folder> [--check <report>] [--json] [--quiet]
//   yuce-verify vectors <file.json> [--json] [--quiet]
//   yuce-verify consistency <proof.json> [--first-checkpoint <file>] [--second-checkpoint <file>]
//                                        [--wal <file>] [--json] [--quiet]
//   yuce-verify witness <checkpoint.txt> [--witness-key <vkey>]... [--witness-keys <file>]
//                                        [--quorum <k>] [--expect-origin <origin>] [--expect-size <n>]
//                                        [--expect-root <hex>] [--now <unix_sec>] [--max-skew <sec>]
//                                        [--json] [--quiet]
// (consistency and witness: SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1, section 7.2)

import { verifyReceipt } from "./inclusion.ts";
import { readTape, TapeJournal } from "./tape.ts";
import { consistencyHumanLine, verifyConsistency } from "./consistency.ts";
import type { CutBundle } from "./cut.ts";
import { checkManifest, cutHumanLine, parseManifest, verifyCut } from "./cut.ts";
import type { Ed25519Adapter } from "./ed25519.ts";
import { defaultEd25519Adapter } from "./ed25519.ts";
import type { HashAdapter } from "./hash.ts";
import { fromPlain, jcs, parseJson } from "./json.ts";
import type { Plain } from "./json.ts";
import type { ObsOutcome } from "./obs.ts";
import { checkReportText, observationReportForCut, observationReportForJournal } from "./obs.ts";
import { EXIT, exitCodeFor, humanLine, reportToJcs, type Report } from "./report.ts";
import { checkVectors } from "./vectors.ts";
import type { ByteSource, ProjectionPoint } from "./verify.ts";
import { ReadError, verifyJournal } from "./verify.ts";
import { verifyWitness, witnessHumanLine } from "./witness.ts";

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  /** Whole file (the vectors file, a quittance, a cut's files, a report). */
  readFile(path: string): Promise<Uint8Array>;
  quarantineNames?(folder: string): Promise<string[]>;
  /** Streaming read of a journal. May throw; errors become exit code 2. */
  openJournal(path: string): Promise<ByteSource>;
  /** Every regular file of a folder and its subfolders (`--docs`). May throw; errors become exit code 2. */
  readDocs(path: string): Promise<Uint8Array[]>;
  /** Writes a file (`--dump-projections`). May throw; errors become exit code 2. */
  writeFile?(path: string, text: string): Promise<void>;
}

export const USAGE = [
  "usage:",
  "  yuce-verify journal <file> [--docs <folder>] [--expect-seal <hex>] [--expect-head <hex>]",
  "                             [--quittance <file>]... [--dump-projections <file>]",
  "                             [--max-line-bytes <n>] [--max-depth <n>] [--json] [--quiet]",
  "  yuce-verify tape <folder> [--blobs <dir>] [--wal <journal> [--expect-checkpoint <file> --key <vkey>]] [--json] [--quiet]",
  "  yuce-verify cut <folder> [--json] [--quiet]",
  "  yuce-verify report <journal> --seal-frame <n> [--docs <folder>] [--check <report>] [--json] [--quiet]",
  "  yuce-verify report <cut folder> [--check <report>] [--json] [--quiet]",
  "  yuce-verify vectors <file.json> [--json] [--quiet]",
  "  yuce-verify consistency <proof.json> [--first-checkpoint <file>] [--second-checkpoint <file>]",
  "                                       [--wal <file>] [--json] [--quiet]",
  "  yuce-verify proof <receipt.json> --key <verifier-key> [--json] [--quiet]",
  "  yuce-verify witness <checkpoint.txt> [--witness-key <vkey>]... [--witness-keys <file>]",
  "                                       [--quorum <k>] [--expect-origin <origin>] [--expect-size <n>]",
  "                                       [--expect-root <hex>] [--now <unix_sec>] [--max-skew <sec>]",
  "                                       [--json] [--quiet]",
].join("\n");

class UsageError extends Error {}

type Command = "proof" | "tape" | "journal" | "vectors" | "cut" | "report" | "consistency" | "witness";
const COMMANDS: readonly string[] = ["proof", "tape", "journal", "vectors", "cut", "report", "consistency", "witness"];

interface ParsedArgs {
  command: Command;
  file: string;
  docs?: string;
  tapeDir?: string;
  tapeId?: string;
  blobs?: string;
  checkpoint?: string;
  key?: string;
  expectSeal?: string;
  expectHead?: string;
  maxLineBytes?: number;
  maxDepth?: number;
  quittances: string[];
  dumpProjections?: string;
  sealFrame?: number;
  check?: string;
  firstCheckpoint?: string;
  secondCheckpoint?: string;
  wal?: string;
  witnessKeys: string[];
  witnessKeysFile?: string;
  quorum?: number;
  expectOrigin?: string;
  expectSize?: number;
  expectRoot?: string;
  now?: number;
  maxSkew?: number;
  json: boolean;
  quiet: boolean;
}

/** The options that take a value, per command; `--quittance` may be repeated. */
const VALUE_FLAGS: Record<Command, ReadonlySet<string>> = {
  proof: new Set(["--key"]),
  tape: new Set(["--wal", "--expect-checkpoint", "--key", "--blobs"]),
  journal: new Set(["--tape", "--checkpoint", "--witness-key", "--tape-dir", "--docs", "--expect-seal", "--expect-head", "--max-line-bytes", "--max-depth", "--quittance", "--dump-projections"]),
  vectors: new Set(),
  cut: new Set(),
  report: new Set(["--docs", "--seal-frame", "--check"]),
  consistency: new Set(["--first-checkpoint", "--second-checkpoint", "--wal"]),
  witness: new Set(["--witness-key", "--witness-keys", "--quorum", "--expect-origin", "--expect-size", "--expect-root", "--now", "--max-skew"]),
};
const REPEATABLE = new Set(["--quittance", "--witness-key"]);

function parseArgs(argv: readonly string[]): ParsedArgs {
  const [command, ...rest] = argv;
  if (command === undefined || !COMMANDS.includes(command)) {
    throw new UsageError(command === undefined ? "missing command" : `unknown command ${JSON.stringify(command)}`);
  }
  const values = new Map<string, string[]>();
  const switches = new Set<string>();
  const positional: string[] = [];
  for (let k = 0; k < rest.length; k++) {
    const arg = rest[k]!;
    if (arg === "--") {
      positional.push(...rest.slice(k + 1));
      break;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eqAt = arg.indexOf("=");
    const name = eqAt < 0 ? arg : arg.slice(0, eqAt);
    if (VALUE_FLAGS[command as Command].has(name)) {
      let value: string | undefined;
      if (eqAt >= 0) value = arg.slice(eqAt + 1);
      else value = rest[++k];
      if (value === undefined) throw new UsageError(`${name} needs a value`);
      const list = values.get(name) ?? [];
      if (list.length > 0 && !REPEATABLE.has(name)) throw new UsageError(`${name} given twice`);
      list.push(value);
      values.set(name, list);
    } else if ((name === "--json" || name === "--quiet") && eqAt < 0) {
      switches.add(name);
    } else throw new UsageError(`unknown option ${JSON.stringify(arg)}`);
  }
  if (positional.length !== 1) throw new UsageError(`expected exactly one ${command === "cut" ? "folder" : "file"}, got ${positional.length}`);

  const one = (name: string): string | undefined => values.get(name)?.[0];
  const parsed: ParsedArgs = {
    command: command as Command,
    file: positional[0]!,
    quittances: values.get("--quittance") ?? [],
    witnessKeys: values.get("--witness-key") ?? [],
    json: switches.has("--json"),
    quiet: switches.has("--quiet"),
  };
  const docs = one("--docs");
  if (docs !== undefined) {
    if (docs === "") throw new UsageError("--docs needs a folder");
    parsed.docs = docs;
  }
  const seal = one("--expect-seal");
  if (seal !== undefined) parsed.expectSeal = hashArg("--expect-seal", seal);
  const head = one("--expect-head");
  if (head !== undefined) parsed.expectHead = hashArg("--expect-head", head);
  const mlb = one("--max-line-bytes");
  if (mlb !== undefined) parsed.maxLineBytes = positiveInt("--max-line-bytes", mlb);
  const md = one("--max-depth");
  if (md !== undefined) parsed.maxDepth = positiveInt("--max-depth", md);
  for (const q of parsed.quittances) if (q === "") throw new UsageError("--quittance needs a file");
  const dump = one("--dump-projections");
  if (dump !== undefined) {
    if (dump === "") throw new UsageError("--dump-projections needs a file");
    parsed.dumpProjections = dump;
  }
  const sf = one("--seal-frame");
  if (sf !== undefined) parsed.sealFrame = positiveInt("--seal-frame", sf);
  const check = one("--check");
  if (check !== undefined) {
    if (check === "") throw new UsageError("--check needs a file");
    parsed.check = check;
  }
  for (const [flag, key] of [
    ["--first-checkpoint", "firstCheckpoint"],
    ["--second-checkpoint", "secondCheckpoint"],
    ["--wal", "wal"],
    ["--tape-dir", "tapeDir"],
    ["--blobs", "blobs"],
    ["--expect-checkpoint", "checkpoint"],
    ["--key", "key"],
    ["--witness-keys", "witnessKeysFile"],
  ] as const) {
    const v = one(flag);
    if (v === undefined) continue;
    if (v === "") throw new UsageError(`${flag} needs a file`);
    parsed[key] = v;
  }
  if (command === "journal") {
    const tape = one("--tape"), cp = one("--checkpoint");
    if (tape !== undefined) {
      const sep = tape.indexOf("=");
      if (sep < 1 || sep === tape.length - 1 || parsed.tapeDir) throw new UsageError("give --tape <id>=<file> or --tape-dir <folder>");
      parsed.tapeId = tape.slice(0, sep);
      parsed.tapeDir = tape.slice(sep + 1);
    }
    if (cp !== undefined || parsed.witnessKeys.length) {
      if (!cp || parsed.witnessKeys.length !== 1) throw new UsageError("give --checkpoint and one --witness-key");
      parsed.checkpoint = cp;
      parsed.key = parsed.witnessKeys[0]!;
    }
  }
  const quorum = one("--quorum");
  if (quorum !== undefined) parsed.quorum = nonNegativeInt("--quorum", quorum);
  const origin = one("--expect-origin");
  if (origin !== undefined) parsed.expectOrigin = origin;
  const size = one("--expect-size");
  if (size !== undefined) parsed.expectSize = nonNegativeInt("--expect-size", size);
  const root = one("--expect-root");
  if (root !== undefined) parsed.expectRoot = hashArg("--expect-root", root);
  const now = one("--now");
  if (now !== undefined) parsed.now = nonNegativeInt("--now", now);
  const skew = one("--max-skew");
  if (skew !== undefined) parsed.maxSkew = nonNegativeInt("--max-skew", skew);
  return parsed;
}

/** An integer from 0 to 2^53 - 1 in plain digits (section 4.3: now, max_skew). */
function nonNegativeInt(name: string, value: string): number {
  if (!/^(0|[1-9][0-9]*)$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new UsageError(`${name} must be an integer from 0 to 2^53-1`);
  }
  return Number(value);
}

/** SPEC section 3: lowercased, then it must be [0-9a-f]{64}. */
function hashArg(name: string, value: string): string {
  const v = value.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(v)) throw new UsageError(`${name} must be 64 hex characters`);
  return v;
}

function positiveInt(name: string, value: string): number {
  if (!/^[1-9][0-9]*$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new UsageError(`${name} must be a positive integer`);
  }
  return Number(value);
}

/** A failure to read the input: exit code 2. */
class InputError extends Error {}

/** Runs one command and returns the exit code. */
export async function runCli(argv: readonly string[], io: CliIo, adapter: HashAdapter, ed?: Ed25519Adapter): Promise<number> {
  const quiet = argv.includes("--quiet");
  const say = (text: string): void => {
    if (!quiet) io.stdout(text + "\n");
  };
  const complain = (text: string): void => {
    if (!quiet) io.stderr(`yuce-verify: ${text}\n`);
  };

  if (argv.length === 1 && (argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help")) {
    io.stdout(USAGE + "\n");
    return EXIT.pass;
  }

  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (e) {
    if (!(e instanceof UsageError)) throw e;
    complain(`${e.message}\n${USAGE}`);
    return EXIT.usage;
  }

  try {
    if (args.command === "proof") {
      if (!args.key) throw new InputError("proof requires an independent --key");
      const bytes = await read(io, args.file);
      try {
        const result = await verifyReceipt(adapter, bytes, args.key);
        say(args.json ? jcs(fromPlain(result)) : result.verdict);
        return EXIT.pass;
      } catch {
        say(args.json ? '{"verdict":"PROOF_INVALID"}' : "PROOF_INVALID");
        return 1;
      }
    }
    if (args.command === "tape") return await runTape(args, io, adapter, say);
    if (args.command === "vectors") return await runVectors(args, io, adapter, say, complain);
    if (args.command === "cut") return await runCut(args, io, adapter, say);
    if (args.command === "report") return await runReport(args, io, adapter, say, complain, quiet);
    if (args.command === "consistency") return await runConsistency(args, io, adapter, say);
    if (args.command === "witness") return await runWitness(args, io, adapter, ed ?? (await defaultEd25519Adapter()), say, complain);
    return await runJournal(args, io, adapter, say);
  } catch (e) {
    if (e instanceof InputError) {
      complain(e.message);
      return EXIT.usage;
    }
    throw e;
  }
}

const read = async (io: CliIo, path: string, what = path): Promise<Uint8Array> => {
  try {
    return await io.readFile(path);
  } catch (e) {
    throw new InputError(`cannot read ${what}: ${(e as Error).message}`);
  }
};

const readDocs = async (io: CliIo, path: string): Promise<Uint8Array[]> => {
  try {
    return await io.readDocs(path);
  } catch (e) {
    throw new InputError(`cannot read the documents folder ${path}: ${(e as Error).message}`);
  }
};

async function runJournal(args: ParsedArgs, io: CliIo, adapter: HashAdapter, say: (t: string) => void): Promise<number> {
  const documents = args.docs === undefined ? undefined : await readDocs(io, args.docs);
  const quittances: { file: string; bytes: Uint8Array }[] = [];
  for (const q of args.quittances) quittances.push({ file: q, bytes: await read(io, q) });
  const failTape = (level: string, error: unknown, prior?: Report) => {
    const code = (error as Error).message;
    const failure = { ...prior, verdict: "FAIL", first_failure: { level, code } };
    say(args.json ? jcs(fromPlain(failure as unknown as Plain)) : `FAIL at ${level}: ${code}.`);
    return EXIT.fail;
  };
  const points: ProjectionPoint[] = [];
  let report;
  try {
    const source = await io.openJournal(args.file);
    let tapeJournal: TapeJournal | undefined;
    if (args.tapeDir) {
      try {
        const tape = await readTape(adapter, args.tapeDir, p => io.readFile(p));
        if (args.tapeId !== undefined && tape.run !== args.tapeId) throw new Error("TAPE_WRONG_RUN");
        tapeJournal = new TapeJournal(adapter, tape);
      } catch (e) {
        return failTape("L1", e);
      }
    }
    if (args.checkpoint && !tapeJournal) tapeJournal = new TapeJournal(adapter);
    report = await verifyJournal(
      source,
      {
        ...(tapeJournal ? {tapeJournal} : {}),
        expectSeal: args.expectSeal,
        expectHead: args.expectHead,
        maxLineBytes: args.maxLineBytes,
        maxDepth: args.maxDepth,
        documents,
        quittances,
        onProjections: args.dumpProjections === undefined ? undefined : (p) => void points.push(p),
      },
      adapter,
    );
    if (tapeJournal && report.verdict === "PASS") {
      try {
        await tapeJournal.finish(args.checkpoint ? await io.readFile(args.checkpoint) : undefined, args.key);
      } catch (e) {
        return failTape(tapeJournal.level, e, report);
      }
      Object.assign(report, { excerpts: tapeJournal.excerpts, checkpoint_verified: !!args.key });
      if (!args.key) report.not_verified.push("external_checkpoint");
    }
  } catch (e) {
    if (e instanceof ReadError || isNodeFsError(e)) throw new InputError(`cannot read ${args.file}: ${(e as Error).message}`);
    throw e;
  }
  if (args.dumpProjections !== undefined) {
    // Amendment 6, P6-1: the rows and pairs of every seal, in the form of the vectors' rows files.
    const dump = {
      journal: args.file.split(/[\\/]/).pop() ?? args.file,
      mismatches: points.filter((p) => !p.equals_seal).length,
      pair_form: "[record, ground]",
      points: points as unknown as Plain,
      row_form: "[id, kind, grounded, established, fallen_by]",
      seals: points.length,
    };
    if (io.writeFile === undefined) throw new InputError("--dump-projections: this environment cannot write files");
    try {
      await io.writeFile(args.dumpProjections, jcs(fromPlain(dump)) + "\n");
    } catch (e) {
      throw new InputError(`cannot write ${args.dumpProjections}: ${(e as Error).message}`);
    }
  }
  say(args.json ? reportToJcs(report) : humanLine(report));
  return exitCodeFor(report.verdict);
}

/** The files of a cut in the layout of the vectors: cut.json, <journal>/run.wal, <journal>/docs/, <export>.txt. */
async function readCut(io: CliIo, folder: string): Promise<CutBundle> {
  const manifest = await read(io, `${folder}/cut.json`);
  const journals = new Map<string, { journal: Uint8Array; documents: Uint8Array[] }>();
  const exports = new Map<string, Uint8Array>();
  // Files are read only for a manifest that passes B0: its names are [A-Za-z0-9._-]{1,64}, never "." or "..".
  const parsed = parseManifest(manifest);
  const m = parsed !== null && !parsed.badNumber && !parsed.duplicateKey ? checkManifest(parsed.value) : null;
  if (m === null) return { manifest, journals, exports };
  for (const j of m.journals) {
    const journal = await read(io, `${folder}/${j.name}/run.wal`);
    let documents: Uint8Array[] = [];
    try {
      documents = await io.readDocs(`${folder}/${j.name}/docs`);
    } catch {
      documents = [];
    }
    journals.set(j.name, { journal, documents });
  }
  for (const e of m.exports) exports.set(e.name, await read(io, `${folder}/${e.name}.txt`));
  return { manifest, journals, exports };
}

async function runCut(args: ParsedArgs, io: CliIo, adapter: HashAdapter, say: (t: string) => void): Promise<number> {
  const bundle = await readCut(io, args.file);
  const { report } = await verifyCut(bundle, adapter);
  say(args.json ? jcs(fromPlain(report as unknown as Plain)) : cutHumanLine(report));
  return report.verdict === "PASS" ? EXIT.pass : EXIT.fail;
}

async function runReport(
  args: ParsedArgs,
  io: CliIo,
  adapter: HashAdapter,
  say: (t: string) => void,
  complain: (t: string) => void,
  quiet: boolean,
): Promise<number> {
  let out: ObsOutcome;
  if (args.sealFrame !== undefined) {
    const documents = args.docs === undefined ? [] : await readDocs(io, args.docs);
    out = await observationReportForJournal(await read(io, args.file), documents, args.sealFrame, adapter);
  } else {
    if (args.docs !== undefined) throw new InputError("--docs is for a journal (with --seal-frame); a cut has its documents in <journal>/docs");
    out = await observationReportForCut(await readCut(io, args.file), adapter);
  }
  const given = args.check === undefined ? null : await read(io, args.check);
  if (!out.ok) {
    complain(`cannot compute the report: ${out.reason}`);
    return EXIT.fail;
  }
  if (given === null) {
    // Section 7: the canonical bytes, without a trailing newline.
    if (!quiet) io.stdout(out.text);
    return EXIT.pass;
  }
  const computed = out;
  const check = await checkReportText(given, computed.text, () => computed.value, adapter);
  if (args.json) say(jcs(fromPlain(check as unknown as Plain)));
  else if (check.verdict === "PASS") say("Report PASS: the given report equals the report recomputed from the journals.");
  else say(`Report FAIL: ${check.code}${check.path === null ? "" : ` at ${check.path}`}.`);
  return check.verdict === "PASS" ? EXIT.pass : EXIT.fail;
}

async function runConsistency(args: ParsedArgs, io: CliIo, adapter: HashAdapter, say: (t: string) => void): Promise<number> {
  const proof = await read(io, args.file);
  const firstCheckpoint = args.firstCheckpoint === undefined ? undefined : await read(io, args.firstCheckpoint);
  const secondCheckpoint = args.secondCheckpoint === undefined ? undefined : await read(io, args.secondCheckpoint);
  const wal = args.wal === undefined ? undefined : await read(io, args.wal);
  const report = await verifyConsistency({ proof, firstCheckpoint, secondCheckpoint, wal }, adapter);
  say(args.json ? jcs(fromPlain(report as unknown as Plain)) : consistencyHumanLine(report));
  return report.verdict === "PASS" ? EXIT.pass : EXIT.fail;
}

/**
 * The file of --witness-keys: one verifier key per line; blank lines and lines
 * starting with '#' are skipped, spaces, tabs and CR at either end trimmed (section 7.2).
 */
export function witnessKeysOf(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.replace(/^[ \t\r]+|[ \t\r]+$/g, ""))
    .filter((l) => l !== "" && !l.startsWith("#"));
}

async function runWitness(
  args: ParsedArgs,
  io: CliIo,
  adapter: HashAdapter,
  ed: Ed25519Adapter,
  say: (t: string) => void,
  complain: (t: string) => void,
): Promise<number> {
  const note = await read(io, args.file);
  const witnesses = [...args.witnessKeys];
  if (args.witnessKeysFile !== undefined) {
    const bytes = await read(io, args.witnessKeysFile);
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      throw new InputError(`${args.witnessKeysFile} is not UTF-8`);
    }
    witnesses.push(...witnessKeysOf(text));
  }
  const expect = { origin: args.expectOrigin, size: args.expectSize, root: args.expectRoot };
  const out = await verifyWitness({ note, witnesses, quorum: args.quorum, expect, now: args.now, maxSkew: args.maxSkew }, adapter, ed);
  if ("usage" in out) {
    complain(`${out.usage}\n${USAGE}`);
    return EXIT.usage;
  }
  say(args.json ? jcs(fromPlain(out.report as unknown as Plain)) : witnessHumanLine(out.report));
  return out.report.verdict === "PASS" ? EXIT.pass : EXIT.fail;
}

async function runVectors(
  args: ParsedArgs,
  io: CliIo,
  adapter: HashAdapter,
  say: (t: string) => void,
  complain: (t: string) => void,
): Promise<number> {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(await io.readFile(args.file));
  } catch (e) {
    complain(`cannot read ${args.file}: ${(e as Error).message}`);
    return EXIT.usage;
  }
  const parsed = parseJson(text);
  if (!parsed.ok) {
    complain(`${args.file} is not JSON: ${parsed.error}`);
    return EXIT.usage;
  }
  let outcomes;
  try {
    outcomes = await checkVectors(parsed.value, adapter);
  } catch (e) {
    complain(`${args.file}: ${(e as Error).message}`);
    return EXIT.usage;
  }
  const count = (s: string): number => outcomes.filter((o) => o.status === s).length;
  const passed = count("PASS");
  const failed = count("FAIL");
  const skipped = count("SKIP");
  if (args.json) {
    say(
      jcs(
        fromPlain({
          vectors: outcomes.map((o) => ({ name: o.name, status: o.status, detail: o.detail })),
          passed,
          failed,
          skipped,
        }),
      ),
    );
  } else {
    for (const o of outcomes) say(o.detail === "" ? `${o.status} ${o.name}` : `${o.status} ${o.name}: ${o.detail}`);
    say(`Vectors: ${passed} passed, ${failed} failed, ${skipped} skipped.`);
  }
  return failed === 0 ? EXIT.pass : EXIT.fail;
}

function isNodeFsError(e: unknown): boolean {
  return e instanceof Error && typeof (e as { code?: unknown }).code === "string" && "syscall" in e;
}

async function runTape(args: ParsedArgs, io: CliIo, adapter: HashAdapter, say: (line: string) => void): Promise<number> {
  if (!!args.key !== !!args.checkpoint || (args.key && !args.wal)) {
    throw new InputError("--expect-checkpoint and --key require one another and --wal");
  }
  const levels: Record<string, Plain> = { L1: {result:"NOT_CHECKED"}, L2: {result:"NOT_CHECKED"}, L3: {result:"NOT_CHECKED"} };
  const not_verified = ["host_storage_erasure"];
  let level = "L1";
  let journal: TapeJournal | undefined;
  try {
    const tape = await readTape(adapter, args.file, path => io.readFile(path), args.blobs);
    const folder = /(^|[\\/])tape\.jsonl$/.test(args.file) ? args.file.slice(0,-10) || "." : args.file;
    const names = await io.quarantineNames?.(folder);
    levels.L1 = {result:"PASS", events:tape.events.length, tape_root:tape.roots.at(-1)!, scrubbed_blobs:tape.missing,
      absent_blob_events:tape.missing, ...(names ? {quarantined_uncommitted_blobs:names} : {})};
    if (args.wal) {
      level = "L2";
      journal = new TapeJournal(adapter, tape);
      const report = await verifyJournal(await io.openJournal(args.wal), { tapeJournal: journal }, adapter);
      if (report.verdict !== "PASS") throw new Error(report.first_failure?.code ?? "TAPE_WAL_FAILED");
      await journal.finish(args.checkpoint ? await io.readFile(args.checkpoint) : undefined, args.key);
      levels.L2 = {result:"PASS", checkpoint_verified: !!args.key};
      levels.L3 = {result:"PASS", excerpts: journal.excerpts};
      if (journal.excerpts.some(e => e.bundle_bytes === "absent_from_bundle")) not_verified.push("absent_excerpt_payloads");
    } else not_verified.push("journal_anchors", "excerpt_proofs");
    if (!args.key) not_verified.push("external_checkpoint");
    say(args.json ? jcs(fromPlain({verdict:"PASS", levels, not_verified})) : "PASS. Tape events checked: " + tape.events.length);
    return EXIT.pass;
  } catch (e) {
    if (journal?.failure) {
      level = journal.level;
      if (level === "L3") levels.L2 = {result:"NOT_CHECKED"};
    }
    const code = (e as Error).message;
    levels[level] = {result:"FAIL", code};
    say(args.json ? jcs(fromPlain({verdict:"FAIL", levels, not_verified, first_failure:{level,code}})) : "FAIL " + level + " " + code);
    return EXIT.fail;
  }
}
