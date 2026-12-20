import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import path from "node:path";
import { auditLog, observeMagpie, pendingImport, recordEvent, recordFailure } from "../src/job-audit.mjs";
import { astraOutcome, diagnose, magpieStatus, sendToMagpie } from "../src/magpie.mjs";

const email = "example@example.com";
const account = { agent: "codex", user: email, plan: "plus", on: true, active: false };
const live = { provider: "codex", user: email, plan: "plus", readAt: new Date().toISOString() };
const quota = { ...live, windows: [{ used: 100 }] };
assert.equal(diagnose(account, live, "plus").state, "ok");
assert.equal(diagnose({ ...account, lapsed: "expired" }, live, "plus").state, "offline");
assert.equal(diagnose(account, { ...live, plan: "free" }, "plus").state, "downgraded");
assert.equal(diagnose(account, { ...live, plan: "free" }, "team").state, "workspace");
assert.equal(diagnose(account, { ...live, plan: "business" }, "team").state, "ok");
assert.equal(diagnose(account, quota, "plus").state, "quota");
assert.equal(diagnose(account, { ...live, error: "timeout" }, "plus").state, "network");
for (const [lapsed, reason] of [[true, "unconfirmed"], ["private-error", "unconfirmed"], ["workspace_deactivated", "workspace"], ["ECONNRESET", "network"], ["insufficient_quota", "quota"], ["refresh_token_expired", "offline"]]) {
  const row = diagnose({ ...account, lapsed }, live, "plus");
  assert.equal(row.state, reason);
  assert.equal(row.offline, true);
  assert.equal(row.confirmedOnline, false);
}
const historyJob = { status: "completed", resultSaved: true, localPlan: "plus" };
assert.equal(observeMagpie(historyJob, { offline: true }, Date.now()), true);
assert.equal(observeMagpie(historyJob, { offline: true }, Date.now()), false, "重复同步不应重置掉线时间");
const first = historyJob.audit.firstOfflineAt;
recordEvent(historyJob, "manual");
recordEvent(historyJob, "login");
assert.equal(pendingImport(historyJob), true);
recordEvent(historyJob, "unverified");
assert.equal(pendingImport(historyJob), true);
assert.equal(observeMagpie(historyJob, { confirmedOnline: false }, Date.now()), false);
recordEvent(historyJob, "imported");
assert.equal(pendingImport(historyJob), false);
assert.equal(observeMagpie(historyJob, { offline: true }, 0), false, "导入前的快照不能覆盖恢复状态");
assert.equal(observeMagpie(historyJob, { offline: true }, Date.now() + 1), true);
assert.equal(historyJob.audit.firstOfflineAt, first);
recordEvent(historyJob, "login");
assert.equal(observeMagpie(historyJob, { confirmedOnline: true }, Date.now() + 1), true);
assert.equal(pendingImport(historyJob), false);
recordFailure(historyJob, "ECONNRESET private-error");
for (let i = 0; i < 50; i++) recordEvent(historyJob, "manual");
assert.equal(historyJob.audit.history.length, 40);
assert.match(auditLog(historyJob), /网络异常/);
assert.doesNotMatch(JSON.stringify(historyJob.audit), /private-error/);
for (const patch of [{ asOf: live.readAt }, { readAt: "2001-01-01" }, { plan: "other" }]) {
  assert.equal(diagnose(account, { ...live, ...patch }, "plus").state, "unknown");
}
assert.equal(astraOutcome({ status: 504 }), "超时");
assert.equal(astraOutcome({ status: 401 }), "授权失败");
assert.equal(astraOutcome({ status: 529 }), "服务过载");
assert.equal(astraOutcome({ status: 403, error: "workspace_deactivated" }), "工作区不可用");
assert.equal(astraOutcome({ status: 400, error: "model is not supported for this account" }), "模型权限受限");

const dir = await mkdtemp(path.resolve("magpie-test-"));
try {
  const job = { email, status: "completed", resultSaved: true, outputPath: path.join(dir, "one account.json") };
  const payload = Buffer.from(JSON.stringify({ email, "https://api.openai.com/auth": { chatgpt_plan_type: "plus" } })).toString("base64url");
  await writeFile(job.outputPath, JSON.stringify({ type: "sub2api-data", accounts: [{ credentials: { email, id_token: `e30.${payload}.test` } }] }));
  const lock = (_, operation) => operation();
  const lapsed = { ...account, lapsed: "private-error" };
  const team = { ...account, user: `${email} · Workspace`, plan: "team" };
  const mock = async ([cmd]) => JSON.stringify(cmd === "accounts" ? [lapsed, team] : [live]);
  const result = await magpieStatus([{ ...job, autoRepairBlocked: true }], mock, async () => new Map());
  assert.equal(result.rows[0].blocked, true);
  assert.equal(result.rows[1].matched, true);
  assert.equal(result.rows[1].previous, null);
  assert.equal(result.rows[1].state, "unknown");
  assert.doesNotMatch(JSON.stringify(result), /private-error|id_token/);
  for (const prior of [[account], [lapsed, team], [team]]) {
    let calls = 0;
    const skipped = await sendToMagpie([job], lock, async () => { calls++; return JSON.stringify(prior); });
    assert.equal(skipped.failed.length, 1);
    assert.equal(calls, 1);
  }
  const free = { ...job, email: "free@example.com", outputPath: path.join(dir, "free.json") };
  const freeClaims = Buffer.from(JSON.stringify({ email: free.email, "https://api.openai.com/auth": { chatgpt_plan_type: "Free" } })).toString("base64url");
  await writeFile(free.outputPath, JSON.stringify({ type: "sub2api-data", accounts: [{ credentials: { email: free.email, id_token: `e30.${freeClaims}.test` } }] }));
  const paths = [];
  const mixed = await sendToMagpie([free, job], lock, async (args) => {
    if (args[1] === "import") return paths.push(args[3]);
    return JSON.stringify(paths.length ? [{ ...account, readAt: live.readAt }] : []);
  });
  assert.deepEqual(paths, [job.outputPath], "Free 账号即使未导入过，也不能传给 Magpie");
  assert.deepEqual(mixed, { verified: 1, skippedFree: 1, failed: [] });
  const downgraded = await sendToMagpie([job], lock, async (args) => {
    assert.notEqual(args[1], "import", "Magpie 已报告 Free 时不得重新导入");
    return JSON.stringify([{ ...lapsed, plan: "free" }]);
  });
  assert.equal(downgraded.skippedFree, 1);
  for (const outcome of ["restored", "still-offline", "import-error"]) {
    let imported = false;
    const observed = [];
    const sent = await sendToMagpie([job], lock, async (args) => {
      if (args[1] === "import") {
        assert.deepEqual(args, ["accounts", "import", "codex", job.outputPath, "--yes"]);
        imported = true;
        if (outcome === "import-error") throw new Error("private-error");
        return "";
      }
      return JSON.stringify([imported && outcome === "restored" ? { ...account, readAt: live.readAt } : lapsed]);
    }, (target, verified) => observed.push([target.email, verified]));
    assert.deepEqual(observed, [[email, outcome === "restored"]]);
    assert.ok(imported);
    assert.equal(sent.verified, outcome === "restored" ? 1 : 0);
    assert.equal(sent.failed.length, 1 - sent.verified);
    assert.doesNotMatch(JSON.stringify(sent), /private-error/);
  }
} finally {
  await rm(dir, { recursive: true });
}
console.log("Magpie diagnosis and transfer checks passed");
