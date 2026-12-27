import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

// Keep the Bun bundle offsets intact. Refuse changes to upstream spans
// until their bindings and wire semantics have been reviewed.
const file = process.argv[2];
const image = readFileSync(file);

function patchSpan(name, marker, expectedSha256, replacement, endMarker = "\n}") {
  const start = image.indexOf(marker);
  const end = start >= 0 ? image.indexOf(endMarker, start) + endMarker.length : -1;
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

// 3. Align Haiku beta tiers with `config/claude-code-spec.json` and `cc_native/headers.rs`:
// legacy 3.x Haiku -> `haiku_legacy` (2), Haiku 4.5 -> `haiku_4_5` (11), Haiku 5.x -> `haiku_5_5` (15).
patchSpan(
  "mergeOfficialExtraBetas",
  'function mergeOfficialExtraBetas(betas, model = "") {',
  "e155190b7bed59b6d7e456162f19d1a313b2427b5a6ba05bde6bbae210dea52d",
  [
    'function mergeOfficialExtraBetas(betas, model = "") {',
    "  const h = betas.filter(Boolean), c = String(model).toLowerCase();",
    '  const p = c.split("[")[0].split("/").pop() || "";',
    "  const d = getOfficialClaudeCodeSpec().wire_defaults.default_betas;",
    '  const o = c === "auto" || c.endsWith("/auto") ? d.auto',
    '    : !p.includes("haiku") ? d.default',
    "    : /(?:3-5|3)-haiku|haiku-3-5/.test(p) ? (d.haiku_legacy || d.haiku_5_5)",
    "    : /haiku-5|5-haiku/.test(p) ? d.haiku_5_5",
    "    : (d.haiku_4_5 || d.haiku_5_5);",
    "  const r = [];",
    "  for (const b of o) if ((h.includes(b) || !CONDITIONAL_BETAS.has(b)) && !r.includes(b)) r.push(b);",
    "  for (const b of h) if (!r.includes(b)) r.push(b);",
    "  return r;",
    "}",
  ].join("\n")
);

// 4. Fix `billingIndexesFromMessages` discarding its counted prompts and hardcoding `{ promptIndex: 1/0, turnIndex: 1 }`.
// Count real human user prompts (`promptIndex`) and tool-result continuation turns (`turnIndex`) since the latest human prompt.
patchSpan(
  "billingIndexesFromMessages",
  "function billingIndexesFromMessages(messages) {",
  "7b03f6a5feaab5a44c42dabdc33742b375b0b1922c3379ad02e8fda288c2e5ae",
  [
    "function billingIndexesFromMessages(messages) {",
    "  if (!Array.isArray(messages)) return null;",
    "  let p = 0, t = 0;",
    "  for (const m of messages) {",
    '    if (messageRole(m) !== "user") continue;',
    "    if (toolResultOnly(m)) { if (p > 0) t += 1; } else { p += 1; t = 1; }",
    "  }",
    "  if (p < 1) return null;",
    '  return { promptIndex: readPanelCcEntrypoint() === "cli" ? p : p - 1, turnIndex: t };',
    "}",
  ].join("\n")
);

// 5. Fix `getStableBillingPromptId` freezing ONE module-global UUIDv4 forever across all sessions and prompts.
// Cache a genuine random UUIDv4 per `(sessionId, promptIndex)` in a FIFO-bounded Map (max 512 entries)
// so tool-use turns of the same human prompt share `cc_prompt_id` & `x-claude-code-prompt-id`,
// while every new human prompt and every distinct session receives a fresh UUIDv4.
patchSpan(
  "getStableBillingPromptId+ensureBillingPrefix",
  "function getStableBillingPromptId() {",
  "0bf67c0dbb283eb9c1445c94d91b0a59f8b13f47929a2f0ec71ecbf23a2fbb95",
  [
    'function getStableBillingPromptId(i){let s="";try{s=getSessionId()||""}catch{}const k=s+":"+(i??0),m=stablePromptId||=new Map;let v=m.get(k);return v||(m.size>511&&m.delete(m.keys().next().value),m.set(k,v=randomUUID39()),v)}',
    'function ensureBillingPrefix(r){const t=(r||"").trim(),p="x-anthropic-billing-header:";return/^x-anthropic-billing-header:/i.test(t)?t:t?p+" "+t:p}',
  ].join("\n"),
  'return `x-anthropic-billing-header: ${trimmed}`;\n}'
);

// 6. Compute `billingIndexes` before `promptId` in `queryModel` and pass `billingIndexes.promptIndex`
// to `getStableBillingPromptId(...)` so `cc_prompt_id` rotates per human prompt within each session.
patchSpan(
  "queryModel.promptId",
  "const kinQuery = isKinQuerySource(options2.querySource);",
  "08d7ce745faf0fe8ea38471ac810d7b3b38b96153d93e11393bc83d004b46605",
  "const billingIndexes=billingIndexesFromMessages(kinWire?options2.wireMessages:messagesForAPI)||{},kinQuery=isKinQuerySource(options2.querySource),promptId=kinQuery?getStableBillingPromptId(billingIndexes.promptIndex):randomUUID40();",
  "billingIndexesFromMessages(kinWire ? options2.wireMessages : messagesForAPI) || {};"
);

writeFileSync(file, image);
