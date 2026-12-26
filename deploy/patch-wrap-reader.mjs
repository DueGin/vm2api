import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

// Keep the Bun bundle offsets intact. Refuse changes to upstream spans
// until their bindings and wire semantics have been reviewed.
const file = process.argv[2];
const image = readFileSync(file);

function patchSpan(name, marker, expectedSha256, replacement) {
  const start = image.indexOf(marker);
  const end = start >= 0 ? image.indexOf("\n}", start) + 2 : -1;
  if (start < 0 || start !== image.lastIndexOf(marker) || end <= start) {
    throw new Error(`Unexpected wrap CLI ${name}: marker missing or non-unique.`);
  }
  const original = image.subarray(start, end);
  const digest = createHash("sha256").update(original).digest("hex");
  if (digest !== expectedSha256) {
    throw new Error(
      `Unexpected wrap CLI ${name} (${digest}). Review the new payload before patching.`
    );
  }
  const next = Buffer.isBuffer(replacement)
    ? replacement
    : Buffer.from(replacement, "utf8");
  if (next.length > original.length) {
    throw new Error(
      `Patch for ${name} exceeds embedded source span (${next.length} > ${original.length}).`
    );
  }
  original.fill(0x20);
  next.copy(original);
}

// 1. Existing NDJSON reader framing fix.
patchSpan(
  "reader",
  "async function* readNdjsonLines(input) {",
  "2e1b02d298eb282ce88f4bb614ea39f030da17a657a97ef03c20987a03a16c9c",
  readFileSync(new URL("./read-ndjson.js", import.meta.url))
);

// 2. Fix `querySource: "agent:kin"` being misclassified as `subagent` on every turn
// (which emitted `x-claude-code-request-class: subagent` and `x-claude-1p-request-class: subagent`
// even for normal main-thread turns).
patchSpan(
  "deriveClaudeCodeRequestClass",
  "function deriveClaudeCodeRequestClass(source, context, explicit) {",
  "39ef66981a6e9dfd0cdf455525eecc288bb08ffd62da92e77063c1156aa09819",
  [
    "function deriveClaudeCodeRequestClass(source, context, explicit) {",
    "  if (source === undefined) return;",
    "  if (explicit !== undefined) return explicit;",
    '  if (source === "compact") return "compaction";',
    '  if (source === "side_reply") return "side_reply";',
    '  let mapped = "auxiliary";',
    '  if (source.startsWith("repl_main_thread") || source === "sdk" || source === "agent:kin") {',
    '    mapped = "main";',
    '  } else if (source.startsWith("agent:") || source === "hook_agent") {',
    '    mapped = "subagent";',
    "  }",
    '  if (mapped === "subagent" && context?.agentType === "subagent" && context.workflowRunId) return "workflow";',
    "  return mapped;",
    "}",
  ].join("\n")
);

// 3. Fix legacy Haiku models (e.g. claude-haiku-4-5 / claude-3-5-haiku) inheriting
// the 15-token `haiku_5_5` beta list instead of `haiku_legacy`.
patchSpan(
  "mergeOfficialExtraBetas",
  'function mergeOfficialExtraBetas(betas, model = "") {',
  "e155190b7bed59b6d7e456162f19d1a313b2427b5a6ba05bde6bbae210dea52d",
  [
    'function mergeOfficialExtraBetas(betas, model = "") {',
    "  const h = betas.filter(Boolean), c = String(model).toLowerCase();",
    '  const a = c === "auto" || c.endsWith("/auto");',
    '  const p = c.split("[")[0].split("/").pop() || "";',
    '  const lh = p.includes("haiku") && !/^claude-haiku-5[-.]5(?=-|$)/.test(p);',
    "  const d = getOfficialClaudeCodeSpec().wire_defaults.default_betas;",
    '  const o = a ? d.auto : lh ? (d.haiku_legacy || d.haiku_5_5) : c.includes("haiku") ? d.haiku_5_5 : d.default;',
    "  const r = [];",
    "  for (const b of o) if ((h.includes(b) || !CONDITIONAL_BETAS.has(b)) && !r.includes(b)) r.push(b);",
    "  for (const b of h) if (!r.includes(b)) r.push(b);",
    "  return r;",
    "}",
  ].join("\n")
);

writeFileSync(file, image);
