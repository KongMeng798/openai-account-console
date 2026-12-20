import { execFile } from "node:child_process";
import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { promisify } from "node:util";

const execute = promisify(execFile);
const binary = process.platform === "win32" ? "magpie.com" : "magpie";
const key = (s) => s.trim().toLowerCase();
const emailOf = (user) => key(user.split(" · ")[0]);
const knownPlans = new Set(["free", "go", "plus", "pro", "team", "business", "enterprise", "edu"]);
const planOf = (s) => knownPlans.has(s) ? s : null;

async function cli(args) {
  const { stdout } = await execute(binary, args, { windowsHide: true, timeout: args[1] === "import" ? 190_000 : 45_000 });
  return stdout;
}

async function list(run, command) {
  const rows = JSON.parse(await run([command, "codex", "--json"]));
  const field = command === "accounts" ? "agent" : "provider";
  if (!Array.isArray(rows) || rows.some((r) => r[field] !== "codex" || !r.user?.trim())) throw new Error("Magpie 账号格式不符");
  return rows;
}

// Only interpret explicit account attempts. Group fallbacks and unlabelled Codex calls are not evidence about a specific user.
export function astraOutcome(attempt) {
  if (attempt.status === 200 && !attempt.fail) return "成功";
  if (attempt.status === 401) return "授权失败";
  if (attempt.status === 429) return "额度或限流";
  if (attempt.status === 504 || attempt.fail === "slow") return "超时";
  if (attempt.status === 529 || attempt.fail === "overloaded") return "服务过载";
  if (/workspace.*(deactivated|disabled|not found|no longer)|not a member/i.test(attempt.error)) return "工作区不可用";
  if (/not supported.*(plan|account)|model_not_found|no access to (this|the) model|not available.*(plan|account)/i.test(attempt.error)) return "模型权限受限";
  if (attempt.status === 403) return "访问被拒";
  if (attempt.status === 502) return "上游响应异常";
  return null;
}

async function todayAstra() {
  const now = new Date();
  const date = new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 10);
  const file = path.join(os.homedir(), ".config", "magpie", "routing", `${date}.jsonl`);
  const results = new Map();
  const input = createReadStream(file, { encoding: "utf8" });
  try {
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      if (!line.includes("gpt-6.3-astra")) continue;
      let event;
      try { event = JSON.parse(line); } catch { continue; } // The final line can still be in progress.
      for (const t of event.tries || []) {
        if (t.model !== "gpt-6.3-astra" || !t.id?.startsWith("codex@") || !t.done) continue;
        const user = key(t.id.slice(6));
        const at = Date.parse(t.start);
        const outcome = astraOutcome(t);
        if (outcome && at > (results.get(user)?.at || 0)) results.set(user, { at, outcome });
      }
    }
  } catch {
    return null; // Routing history is optional; its absence says nothing about the subscription.
  } finally {
    input.destroy();
  }
  return results;
}

export function planFromExport(data, email) {
  try {
    if (data.type !== "sub2api-data" || data.accounts.length !== 1) return null;
    const c = data.accounts[0].credentials;
    const claims = JSON.parse(Buffer.from(c.id_token.split(".")[1], "base64url").toString());
    if (key(c.email) !== key(email) || key(claims.email) !== key(email)) return null;
    return planOf(key(claims["https://api.openai.com/auth"]?.chatgpt_plan_type));
  } catch {
    return null;
  }
}

export async function localPlan(job) {
  if (!job.resultSaved) return null;
  try {
    return planFromExport(JSON.parse(await readFile(job.outputPath, "utf8")), job.email);
  } catch {
    return null;
  }
}

export function diagnose(account, quota, previous, astra, now = Date.now()) {
  const readAt = Date.parse(quota?.readAt);
  const fresh = !account.error && !account.asOf && !quota?.error && !quota?.asOf && readAt <= now && now - readAt < 15 * 60_000;
  const plan = fresh ? planOf(quota.plan) : null;
  const team = (p) => p === "team" || p === "business";
  const until = Date.parse(quota?.until);
  // lapsed is a status, not proof of a ban. Never expose raw Magpie errors.
  const offline = Boolean(account.lapsed);
  const detail = [account.lapsed, account.error, quota?.error].filter((v) => typeof v === "string").join(" ");
  let state = "ok";
  if (/workspace[_ -]?(deactivated|disabled|not found)|not a member/i.test(detail)) state = "workspace";
  else if (/timed? ?out|ECONN|EAI_AGAIN|ENOTFOUND|network error|fetch failed|超时|网络异常/i.test(detail)) state = "network";
  else if (/insufficient_quota|quota[_ ](exceeded|exhausted)|额度已用尽/i.test(detail)) state = "quota";
  else if (offline) state = /\bexpired\b|(?:token|session)[_ -](?:expired|revoked|invalidated)|invalid_grant|授权已失效/i.test(detail) ? "offline" : "unconfirmed";
  else if (!plan) state = "unknown";
  else if (team(previous) && !team(plan)) state = "workspace";
  else if (plan === "free") state = previous && previous !== "free" ? "downgraded" : "free";
  else if (until <= now || (previous && previous !== plan && !(team(previous) && team(plan)))) state = "review";
  else if (quota.windows?.some((w) => w.used >= 100 && !(Date.parse(w.resetsAt) <= now))) state = "quota";
  return {
    user: account.user, email: emailOf(account.user), on: account.on, state, previous, offline,
    confirmedOnline: !offline && !account.asOf && !account.error && Boolean(account.readAt || plan),
    plan: account.lapsed ? null : plan, until: fresh && !account.lapsed && until > now ? until : null,
    readAt: readAt || null, astra,
  };
}

export async function magpieStatus(jobs, run = cli, history = todayAstra) {
  const accounts = await list(run, "accounts");
  const quotas = await list(run, "quota").catch(() => []);
  const byUser = new Map(quotas.map((q) => [key(q.user), q]));
  const attempts = await history();
  const local = new Map(jobs.map((j) => [key(j.email), j]));
  const rows = [];
  for (const account of accounts) {
    const job = local.get(emailOf(account.user));
    const user = key(account.user);
    const previous = job ? await localPlan(job) : null;
    const multiple = accounts.some((other) => other !== account && emailOf(other.user) === emailOf(account.user));
    const row = diagnose(account, byUser.get(user), multiple ? null : previous, attempts?.get(user));
    rows.push({ ...row, multiple, matched: Boolean(job), blocked: Boolean(job?.autoRepairBlocked) });
  }
  return { rows, checkedAt: Date.now(), hasHistory: Boolean(attempts), hasQuota: quotas.length > 0 };
}

// Hand the existing per-job file directly to Magpie. Never return CLI diagnostics (which can include credentials).
export async function sendToMagpie(selected, withEmailJobLock, run = cli, onResult = async () => {}) {
  const accounts = await list(run, "accounts");
  const failed = [];
  let skippedFree = 0;
  const sent = [];
  for (const job of selected) {
    await withEmailJobLock(job.email, async () => {
      const peers = accounts.filter((r) => emailOf(r.user) === key(job.email));
      const plan = await localPlan(job);
      if (plan === "free" || (peers.length === 1 && peers[0].plan === "free")) {
        skippedFree++;
      } else if (job.status !== "completed" || !plan || job.autoRepairBlocked || job.autoRepairOperation) {
        failed.push(`${job.email}：请先重新登录并授权`);
      } else if (peers.length > 1 || (peers[0]?.plan && peers[0].plan !== plan)) {
        failed.push(`${job.email}：请在 Magpie 核对工作区或套餐`);
      } else if (peers.length && !peers[0].lapsed) {
        failed.push(`${job.email}：已有账号未标记掉线，未覆盖`);
      } else {
        try {
          await run(["accounts", "import", "codex", job.outputPath, "--yes"]);
          sent.push({ job, completedAt: job.completedAt });
        } catch {
          await onResult(job, false);
          failed.push(`${job.email}：导入未确认，请先同步状态，不要重复提交旧授权`);
        }
      }
    });
  }
  if (!sent.length) return { verified: 0, failed, skippedFree };
  const after = await list(run, "accounts").catch(() => []);
  let verified = 0;
  for (const { job, completedAt } of sent) {
    const peers = after.filter((r) => emailOf(r.user) === key(job.email));
    const before = accounts.find((r) => emailOf(r.user) === key(job.email));
    const restored = Boolean(peers.length === 1 && (!before || peers[0].user === before.user)
      && !peers[0].lapsed && !peers[0].error && peers[0].readAt && !peers[0].asOf);
    if (restored) verified++;
    else failed.push(`${job.email}：未确认恢复，请同步状态并核对授权`);
    await withEmailJobLock(job.email, async () => {
      if (!job.deleted && job.completedAt === completedAt) await onResult(job, restored);
    });
  }
  return { verified, failed, skippedFree };
}
