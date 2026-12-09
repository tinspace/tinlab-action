#!/usr/bin/env node
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PR_COMMENT_MARKER = "<!-- tinlab-pr-comment -->";
const MAX_TOP_FINDINGS = 5;
const MAX_CELL_CHARS = 240;
const MAX_COMMENT_PAGES = 5;

/**
 * Redacts credentials, bearer tokens, JWTs, API keys, PEM blocks, and long
 * secret-like header values so PR comments never leak sensitive strings.
 */
export function redactText(input) {
  let text = String(input ?? "");
  text = text.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    "[REDACTED_PRIVATE_KEY]",
  );
  text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]");
  text = text.replace(
    /\b(Authorization|Proxy-Authorization|X-TinLab-Key|X-TinLab-Admin-Token|X-TinLab-Internal-Secret|X-TinLab-Attest-Secret|X-API-Key|PAYMENT-SIGNATURE|Cookie|Set-Cookie)\s*:\s*[^\r\n,;]+/gi,
    "$1: [REDACTED]",
  );
  text = text.replace(
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    "[REDACTED_JWT]",
  );
  text = text.replace(/\b(gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b/g, "[REDACTED_GH_TOKEN]");
  text = text.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");
  text = text.replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]");
  text = text.replace(/\b(?:whsec|tl_(?:live|test))_[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_TOKEN]");
  text = text.replace(/\bTINLAB_CANARY_[A-Za-z0-9_-]+\b/g, "[REDACTED_CANARY]");
  text = text.replace(
    /((?:secret|token|signature|apikey|api_key|password)\s*[=:]\s*)([A-Za-z0-9._~+/=-]{20,})/gi,
    "$1[REDACTED]",
  );
  return text;
}

/**
 * Redacts secrets and neutralizes HTML/Markdown injection inside table cells.
 */
export function sanitizeMarkdownCell(input, maxChars = MAX_CELL_CHARS) {
  let text = redactText(input);
  text = text.replace(/<!--[\s\S]*?-->/g, " ");
  text = text.replace(/<[^>]*>/g, "");
  text = text.replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ").trim();
  text = text
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
  if (text.length > maxChars) {
    return `${text.slice(0, Math.max(0, maxChars - 3))}...`;
  }
  return text;
}

function sanitizeSafeUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.toString().replace(/[)\s<>]/g, encodeURIComponent);
  } catch {
    return null;
  }
}

function asFiniteNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

function normalizeFindings(report) {
  const out = [];
  if (Array.isArray(report?.findings)) {
    for (const f of report.findings) {
      if (!f || typeof f !== "object") continue;
      out.push({
        ruleId: String(f.ruleId ?? f.code ?? f.id ?? "tinlab"),
        level: String(f.level ?? f.severity ?? "warning").toLowerCase(),
        message: String(f.message ?? f.detail ?? ""),
      });
    }
  }
  if (out.length === 0 && Array.isArray(report?.cases)) {
    for (const c of report.cases) {
      if (!c || typeof c !== "object" || c.passed !== false) continue;
      out.push({
        ruleId: String(c.scenario ?? c.id ?? c.name ?? "chaos-case"),
        level: "error",
        message: String(c.detail ?? c.error ?? c.reason ?? "Assertion failed"),
      });
    }
  }
  if (out.length === 0 && Array.isArray(report?.results)) {
    for (const r of report.results) {
      if (!r || typeof r !== "object" || r.passed !== false) continue;
      out.push({
        ruleId: String(r.scenarioId ?? r.conformanceId ?? r.id ?? "tinlab"),
        level: "error",
        message: String(r.detail ?? r.message ?? "Check failed"),
      });
    }
  }
  const rank = (lvl) => (lvl === "error" ? 0 : lvl === "warning" ? 1 : 2);
  out.sort((a, b) => rank(a.level) - rank(b.level));
  return out;
}

export function extractReportMetrics(report) {
  const safe = report && typeof report === "object" ? report : {};
  const score = asFiniteNumber(safe.score ?? safe.readinessScore ?? safe.readiness?.readinessScore);
  const maxScore = asFiniteNumber(safe.maxScore ?? safe.readiness?.maxScore) ?? 100;
  const passedCount = asFiniteNumber(safe.passedCount);
  const failedCount = asFiniteNumber(safe.failedCount);
  const totalTokens = asFiniteNumber(safe.totalTokens ?? safe.tokenCount ?? safe.mcp?.totalTokens);
  const manifestSha256 =
    typeof safe.manifestSha256 === "string" && safe.manifestSha256.trim()
      ? safe.manifestSha256.trim()
      : typeof safe.readiness?.manifestSha256 === "string" && safe.readiness.manifestSha256.trim()
        ? safe.readiness.manifestSha256.trim()
        : null;
  const findings = normalizeFindings(safe);
  const kind = String(safe.kind ?? (passedCount !== null ? "test" : "check"));
  const target = String(safe.target ?? safe.targetOrigin ?? safe.origin ?? safe.suite ?? "unknown");

  return {
    kind,
    target,
    score,
    maxScore,
    passedCount,
    failedCount,
    totalTokens,
    manifestSha256,
    findings,
  };
}

export function computeDeltas(currentMetrics, baselineMetrics) {
  if (!baselineMetrics) {
    return { scoreDelta: null, tokenDelta: null, failedDelta: null };
  }
  const scoreDelta =
    currentMetrics.score !== null && baselineMetrics.score !== null
      ? currentMetrics.score - baselineMetrics.score
      : null;
  const tokenDelta =
    currentMetrics.totalTokens !== null && baselineMetrics.totalTokens !== null
      ? currentMetrics.totalTokens - baselineMetrics.totalTokens
      : null;
  const failedDelta =
    currentMetrics.failedCount !== null && baselineMetrics.failedCount !== null
      ? currentMetrics.failedCount - baselineMetrics.failedCount
      : null;
  return { scoreDelta, tokenDelta, failedDelta };
}

function formatSignedDelta(delta, suffix = "") {
  if (delta === null || delta === undefined) return "";
  if (delta === 0) return ` (±0${suffix})`;
  const sign = delta > 0 ? "+" : "";
  return ` (${sign}${delta}${suffix})`;
}

export function formatPrComment(currentReport, options = {}) {
  const current = extractReportMetrics(currentReport);
  const baseline = options.baselineReport ? extractReportMetrics(options.baselineReport) : null;
  const deltas = computeDeltas(current, baseline);

  const exitCode = options.exitCode !== undefined && options.exitCode !== null ? String(options.exitCode) : null;
  const statusLabel =
    options.status ||
    (exitCode !== null
      ? exitCode === "0"
        ? "passed"
        : "failed"
      : current.failedCount !== null && current.failedCount > 0
        ? "failed"
        : "passed");

  const lines = [
    PR_COMMENT_MARKER,
    `### TinLab \`${sanitizeMarkdownCell(current.kind, 40)}\` Report — ${statusLabel === "passed" ? "Passed" : "Failed"}`,
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| Target | \`${sanitizeMarkdownCell(current.target, 160)}\` |`,
  ];

  if (current.score !== null) {
    lines.push(
      `| Readiness / Protocol Score | **${current.score} / ${current.maxScore}**${formatSignedDelta(deltas.scoreDelta)} |`,
    );
  }
  if (current.passedCount !== null || current.failedCount !== null) {
    const passed = current.passedCount ?? 0;
    const failed = current.failedCount ?? 0;
    lines.push(
      `| Cases | ${passed} passed, ${failed} failed${formatSignedDelta(deltas.failedDelta, " failed")} |`,
    );
  }
  if (current.totalTokens !== null) {
    lines.push(
      `| Schema Tokens | ${current.totalTokens}${formatSignedDelta(deltas.tokenDelta, " tokens")} |`,
    );
  }
  if (current.manifestSha256) {
    lines.push(`| Manifest Hash (JCS SHA-256) | \`${sanitizeMarkdownCell(current.manifestSha256, 80)}\` |`);
  }
  lines.push(`| Findings Recorded | ${current.findings.length} |`);

  if (current.findings.length === 0) {
    lines.push("", "No objective protocol findings recorded.");
  } else {
    const top = current.findings.slice(0, MAX_TOP_FINDINGS);
    lines.push("", `#### Top ${top.length} Objective Findings`, "");
    lines.push("| Level | Rule | Measurement |");
    lines.push("| --- | --- | --- |");
    for (const f of top) {
      lines.push(
        `| ${sanitizeMarkdownCell(f.level, 20)} | \`${sanitizeMarkdownCell(f.ruleId, 80)}\` | ${sanitizeMarkdownCell(f.message)} |`,
      );
    }
    if (current.findings.length > MAX_TOP_FINDINGS) {
      lines.push(
        "",
        `_Showing top ${MAX_TOP_FINDINGS} of ${current.findings.length} findings. See full artifact/SARIF for complete details._`,
      );
    }
  }

  const links = [];
  const safeReportUrl = sanitizeSafeUrl(options.reportUrl);
  const safeRunUrl = sanitizeSafeUrl(options.runUrl);
  if (safeReportUrl) links.push(`[TinLab Report](${safeReportUrl})`);
  if (safeRunUrl) links.push(`[CI Run](${safeRunUrl})`);
  if (links.length > 0) {
    lines.push("", `Links: ${links.join(" · ")}`);
  }

  lines.push("", "_Objective protocol measurements by TinLab._");
  return `${lines.join("\n")}\n`;
}

export async function upsertPrComment({
  repository,
  prNumber,
  token,
  body,
  apiBaseUrl = "https://api.github.com",
  fetchImpl = globalThis.fetch,
}) {
  if (!repository || !/^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(repository)) {
    return { ok: false, skipped: true, status: 0, reason: "Invalid or missing repository slug." };
  }
  if (!Number.isInteger(Number(prNumber)) || Number(prNumber) <= 0) {
    return { ok: false, skipped: true, status: 0, reason: "Not a pull request context." };
  }
  if (!token || !String(token).trim()) {
    return { ok: false, skipped: true, status: 0, reason: "Missing github_token." };
  }

  const base = apiBaseUrl.replace(/\/+$/, "");
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "TinLab-PR-Bot/1.0",
    "Content-Type": "application/json",
  };

  let existingCommentId = null;
  for (let page = 1; page <= MAX_COMMENT_PAGES; page += 1) {
    const listUrl = `${base}/repos/${repository}/issues/${prNumber}/comments?per_page=100&page=${page}`;
    const listRes = await fetchImpl(listUrl, { method: "GET", headers });
    if (listRes.status === 403 || listRes.status === 404) {
      return {
        ok: false,
        skipped: true,
        status: listRes.status,
        reason: `GitHub API returned HTTP ${listRes.status} (read-only/fork PR token or missing pull-requests: write permission).`,
      };
    }
    if (!listRes.ok) {
      return {
        ok: false,
        skipped: true,
        status: listRes.status,
        reason: `Failed to list PR comments (HTTP ${listRes.status}).`,
      };
    }
    const comments = await listRes.json();
    if (!Array.isArray(comments) || comments.length === 0) {
      break;
    }
    const match = comments.find(
      (c) => c && typeof c.body === "string" && c.body.includes(PR_COMMENT_MARKER),
    );
    if (match && match.id) {
      existingCommentId = match.id;
      break;
    }
    if (comments.length < 100) {
      break;
    }
  }

  const method = existingCommentId ? "PATCH" : "POST";
  const targetUrl = existingCommentId
    ? `${base}/repos/${repository}/issues/comments/${existingCommentId}`
    : `${base}/repos/${repository}/issues/${prNumber}/comments`;

  const writeRes = await fetchImpl(targetUrl, {
    method,
    headers,
    body: JSON.stringify({ body }),
  });

  if (writeRes.status === 403 || writeRes.status === 404) {
    return {
      ok: false,
      skipped: true,
      status: writeRes.status,
      reason: `GitHub API returned HTTP ${writeRes.status} while posting PR comment (fork PR or missing pull-requests: write permission).`,
    };
  }
  if (!writeRes.ok) {
    return {
      ok: false,
      skipped: true,
      status: writeRes.status,
      reason: `GitHub API returned HTTP ${writeRes.status} while ${existingCommentId ? "updating" : "creating"} PR comment.`,
    };
  }

  const saved = await writeRes.json();
  return {
    ok: true,
    skipped: false,
    action: existingCommentId ? "updated" : "created",
    commentId: saved?.id ?? existingCommentId,
    htmlUrl: typeof saved?.html_url === "string" ? saved.html_url : "",
  };
}

function readJsonFile(filePath) {
  if (!filePath || !existsSync(filePath)) return null;
  const raw = readFileSync(filePath, "utf8");
  return JSON.parse(raw);
}

function resolvePrNumber(env) {
  if (env.TINLAB_PR_NUMBER && /^\d+$/.test(env.TINLAB_PR_NUMBER.trim())) {
    return Number(env.TINLAB_PR_NUMBER.trim());
  }
  const eventPath = env.GITHUB_EVENT_PATH;
  if (eventPath && existsSync(eventPath)) {
    try {
      const eventData = JSON.parse(readFileSync(eventPath, "utf8"));
      const num = eventData?.pull_request?.number ?? eventData?.number;
      if (Number.isInteger(num) && num > 0) {
        return num;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export async function runFromEnv(env = process.env, fetchImpl = globalThis.fetch) {
  const eventName = String(env.GITHUB_EVENT_NAME ?? "");
  if (eventName !== "pull_request" && eventName !== "pull_request_target") {
    console.log(`::notice::Skipping TinLab PR comment because event is '${eventName || "unknown"}'.`);
    return { ok: false, skipped: true, reason: "Non-PR event." };
  }

  const jsonFile = env.TINLAB_JSON_FILE;
  const report = readJsonFile(jsonFile);
  if (!report) {
    console.log(`::notice::Skipping TinLab PR comment because report file '${jsonFile || ""}' is missing.`);
    return { ok: false, skipped: true, reason: "Report JSON missing." };
  }

  let baselineReport = null;
  if (env.INPUT_BASELINE_JSON) {
    try {
      baselineReport = readJsonFile(env.INPUT_BASELINE_JSON);
    } catch {
      console.log(`::notice::Ignoring unreadable baseline_json at '${env.INPUT_BASELINE_JSON}'.`);
    }
  }

  const prNumber = resolvePrNumber(env);
  if (!prNumber) {
    console.log("::notice::Skipping TinLab PR comment because no pull request number was found in event payload.");
    return { ok: false, skipped: true, reason: "Missing PR number." };
  }

  const serverUrl = (env.GITHUB_SERVER_URL || "https://github.com").replace(/\/+$/, "");
  const repository = env.GITHUB_REPOSITORY || "";
  const runId = env.GITHUB_RUN_ID || "";
  const runUrl = repository && runId ? `${serverUrl}/${repository}/actions/runs/${runId}` : undefined;

  const body = formatPrComment(report, {
    baselineReport,
    status: env.TINLAB_RUN_STATUS,
    exitCode: env.TINLAB_EXIT_CODE,
    reportUrl: env.TINLAB_REPORT_URL,
    runUrl,
  });

  const result = await upsertPrComment({
    repository,
    prNumber,
    token: env.GITHUB_TOKEN || "",
    body,
    apiBaseUrl: env.GITHUB_API_URL || "https://api.github.com",
    fetchImpl,
  });

  if (result.skipped) {
    console.log(`::notice::TinLab PR comment skipped cleanly: ${result.reason}`);
    return result;
  }

  if (env.GITHUB_OUTPUT && result.htmlUrl) {
    appendFileSync(env.GITHUB_OUTPUT, `pr_comment_url=${result.htmlUrl}\n`, "utf8");
  }
  console.log(`TinLab PR comment ${result.action}: ${result.htmlUrl || result.commentId}`);
  return result;
}

const isMain =
  typeof process !== "undefined" &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  runFromEnv().catch((err) => {
    console.log(
      `::notice::TinLab PR comment encountered a non-fatal error and was skipped: ${redactText(err instanceof Error ? err.message : String(err))}`,
    );
    process.exit(0);
  });
}
