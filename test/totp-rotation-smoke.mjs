import assert from "node:assert/strict";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  buildPublicRotation,
  buildSupportRequestTemplate,
  createInitialRotationState,
  createSecretFingerprint,
  isOldSecretBlocked,
  isRotationComplete,
  maskEmail,
  matchesSecretFingerprint,
  normalizeBase32Secret,
  sanitizeRotationText,
} from "../src/totp-rotation.mjs";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OLD_SECRET = "JBSWY3DPEHPK3PXP";
const NEW_SECRET = "MFRGGZDFMZTWQ2LK";
const ALT_NEW_SECRET = "KRSXG5CTMVRXEZLU";
const TEST_PASSWORD = "MockOnlyPassword!99";

// 1. Pure module invariant tests
assert.equal(maskEmail("alice.smith@example.com"), "al***@example.com");
assert.equal(maskEmail("ab@example.com"), "a*@example.com");
assert.equal(normalizeBase32Secret("jbsw y3dp-ehpk=3pxp"), OLD_SECRET);
assert.equal(normalizeBase32Secret("invalid-key"), "");

const fp = createSecretFingerprint(OLD_SECRET);
assert.equal(matchesSecretFingerprint(OLD_SECRET, fp), true);
assert.equal(matchesSecretFingerprint(NEW_SECRET, fp), false);
assert.equal(JSON.stringify(fp).includes(OLD_SECRET), false, "fingerprint must not contain raw secret");

const baseState = createInitialRotationState({
  email: "alice@example.com",
  oldSecret: OLD_SECRET,
  hasBackupAccess: true,
  backupAccessMethod: "Windows Hello",
});
assert.equal(isRotationComplete(baseState), false);
assert.equal(isRotationComplete({
  ...baseState,
  officialStatus: "confirmed",
  oldBindingInvalidated: true,
  newMethodVerified: true,
  localStatus: "updated",
}), true);
assert.equal(isRotationComplete({
  ...baseState,
  officialStatus: "confirmed",
  oldBindingInvalidated: false,
  newMethodVerified: true,
  localStatus: "updated",
}), false, "must not be complete when old binding is not invalidated");
assert.equal(isRotationComplete({
  ...baseState,
  officialStatus: "confirmed",
  oldBindingInvalidated: true,
  newMethodVerified: true,
  localStatus: "pending",
}), false, "must not be complete when local update is pending");
assert.equal(isOldSecretBlocked({ ...baseState, phase: "official_changed_local_pending", officialStatus: "confirmed", localStatus: "pending" }), true);
assert.equal(isOldSecretBlocked({ ...baseState, phase: "official_unknown", officialStatus: "unknown", localStatus: "unchanged" }), true);

const sanitized = sanitizeRotationText(`otpauth://totp/OpenAI:a@b.com?secret=${OLD_SECRET} {"secret":"${NEW_SECRET}","otpauth_uri":"otpauth://totp/x"} code=123456 password=${TEST_PASSWORD} 654321`);
assert.equal(sanitized.includes(OLD_SECRET), false);
assert.equal(sanitized.includes(NEW_SECRET), false);
assert.equal(sanitized.includes(TEST_PASSWORD), false);
assert.equal(sanitized.includes("otpauth://"), false);
assert.equal(sanitized.includes("654321"), false);

const template = buildSupportRequestTemplate({
  maskedEmail: "al***@example.com",
  jobId: "12345678-abcd-ef01-2345-6789abcdef01",
  phase: "needs_owner_verification",
  errorCategory: "verification_method_unavailable",
});
assert.match(template, /无障碍协助/);
assert.match(template, /al\*\*\*@example\.com/);
assert.equal(template.includes("alice@example.com"), false);
assert.equal(template.includes(OLD_SECRET), false);
assert.equal(buildPublicRotation(baseState, { email: "alice@example.com" }).oldSecretFingerprint, undefined);

// 2. End-to-end console-server mock tests (including server restarts and DPAPI failure)
const outputRoot = await fs.mkdtemp(path.join(os.tmpdir(), "tosub2-rotate-"));
const localAppData = path.join(outputRoot, "local-app-data");
const macCredRoot = path.join(outputRoot, "mac-creds");
const port = await findAvailablePort();
const baseUrl = `http://127.0.0.1:${port}`;
const failingShellScript = path.join(outputRoot, "fail-ps.cmd");
await fs.writeFile(failingShellScript, "@echo off\r\nexit /b 1\r\n", "utf8");

let serverProc = null;
try {
  serverProc = await startConsoleServer({ port, outputRoot, localAppData, macCredRoot });
  const bootstrap = await waitForJson(`${baseUrl}/api/bootstrap`);
  assert.equal(bootstrap.features.totpRotation, true);
  let headers = { "content-type": "application/json", "x-console-token": bootstrap.token };

  // Create 3 simulated accounts: target (with 2FA), no2fa (first-time setup), bystander (untouched)
  const batchRes = await fetch(`${baseUrl}/api/jobs/batch`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      text: [
        `alice@example.com----${TEST_PASSWORD}----${OLD_SECRET}`,
        `no2fa@example.com----${TEST_PASSWORD}`,
        `bystander@example.com----${TEST_PASSWORD}----${ALT_NEW_SECRET}`,
      ].join("\n"),
    }),
  });
  assert.equal(batchRes.status, 201);
  const { jobs } = await batchRes.json();
  const alice = jobs.find((j) => j.email === "alice@example.com");
  const no2fa = jobs.find((j) => j.email === "no2fa@example.com");
  const bystander = jobs.find((j) => j.email === "bystander@example.com");
  assert.ok(alice && no2fa && bystander);
  assert.equal(alice.canRotateTotp, true);
  assert.equal(alice.canSetupTotp, false, "account with existing 2FA must not offer first-time setup");
  assert.equal(no2fa.canRotateTotp, false, "account without 2FA must not offer rotate existing 2FA");

  // Identity mismatch must not alter account or local state
  const mismatch = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "bystander@example.com",
    confirmIntent: true,
    hasBackupAccess: true,
  });
  assert.equal(mismatch.status, 400);
  assert.equal(mismatch.data.error.includes("不匹配"), true);

  // Missing backup access triggers safety_blocked (does not remove sole factor)
  const blocked = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "alice@example.com",
    confirmIntent: true,
    hasBackupAccess: false,
  });
  assert.equal(blocked.status, 200);
  assert.equal(blocked.data.rotation.phase, "safety_blocked");
  assert.equal(blocked.data.rotation.complete, false);

  // Cancel before official submission leaves local credentials unchanged
  const canceled = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/cancel`, headers, {});
  assert.equal(canceled.status, 200);
  assert.equal(canceled.data.rotation.phase, "canceled");
  assert.equal(canceled.data.rotation.localStatus, "unchanged");

  // Simplified 1-click confirmation (no checkboxes / no manual email typing required in UI)
  const simplified = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "alice@example.com",
    confirmIntent: true,
    simplifiedConfirm: true,
  });
  assert.equal(simplified.status, 200);
  assert.equal(simplified.data.started, true);
  assert.equal(simplified.data.rotation.phase, "in_progress");
  assert.equal(simplified.data.rotation.hasBackupAccess, false, "simplified confirm must not falsely claim backup access was verified");

  // Cancel before official submission leaves local credentials unchanged
  const canceledSimplified = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/cancel`, headers, {});
  assert.equal(canceledSimplified.status, 200);
  assert.equal(canceledSimplified.data.rotation.phase, "canceled");

  // Start rotation with explicit backup access confirmed
  const started = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "alice@example.com",
    confirmIntent: true,
    hasBackupAccess: true,
    backupAccessMethod: "通行密钥 / Windows Hello",
  });
  assert.equal(started.status, 200);
  assert.equal(started.data.rotation.phase, "in_progress");

  // Duplicate click while in_progress must NOT start a second rotation
  const dup = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "alice@example.com",
    confirmIntent: true,
    hasBackupAccess: true,
  });
  assert.equal(dup.status, 409);
  assert.equal(dup.data.duplicatePrevented, true);

  // Pause for owner verification
  const paused = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/pause`, headers, {
    reason: "owner_verification",
  });
  assert.equal(paused.status, 200);
  assert.equal(paused.data.rotation.phase, "needs_owner_verification");
  assert.equal(paused.data.rotation.officialLinks.length, 3);

  // Restart server to verify persistence across restarts
  await stopServer(serverProc);
  serverProc = await startConsoleServer({ port, outputRoot, localAppData, macCredRoot });
  headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${baseUrl}/api/bootstrap`)).token };

  const afterRestart = await fetch(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa`, { headers }).then((r) => r.json());
  assert.equal(afterRestart.rotation.phase, "needs_owner_verification", "rotation progress must survive restart");

  // Resume from owner verification
  const resumed = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/resume`, headers, {});
  assert.equal(resumed.status, 200);
  assert.equal(resumed.data.rotation.phase, "in_progress");

  // Unconfirmed official outcome -> official_unknown, must not complete or overwrite local data
  const unknown = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/complete`, headers, {
    officialConfirmed: false,
    oldBindingInvalidated: false,
    newMethodVerified: false,
    newTotpSecret: NEW_SECRET,
  });
  assert.equal(unknown.status, 200);
  assert.equal(unknown.data.rotation.phase, "official_unknown");
  assert.equal(unknown.data.rotation.phaseLabel, "官方结果待核实");
  assert.equal(unknown.data.rotation.complete, false);
  assert.equal(unknown.data.rotation.oldSecretBlocked, true);

  // Stale old-secret export, credential overwrite, and proxy overwrite must be blocked while official outcome is unknown
  const blockedExport = await postJson(`${baseUrl}/api/jobs/export-source`, headers, { ids: [alice.id] });
  assert.equal(blockedExport.status, 409);
  const blockedOverwrite = await postJson(`${baseUrl}/api/jobs`, headers, {
    email: "alice@example.com",
    password: TEST_PASSWORD,
    totpSecret: ALT_NEW_SECRET,
  });
  assert.equal(blockedOverwrite.status, 409);

  // Reject reusing the leaked old secret
  const reused = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/complete`, headers, {
    officialConfirmed: true,
    oldBindingInvalidated: true,
    newMethodVerified: true,
    newTotpSecret: OLD_SECRET,
  });
  assert.equal(reused.status, 400);
  assert.match(reused.data.error, /旧密钥/);

  // Simulate DPAPI local save failure (only on win32 via failing PowerShell stub)
  if (process.platform === "win32") {
    await stopServer(serverProc);
    serverProc = await startConsoleServer({
      port,
      outputRoot,
      localAppData,
      macCredRoot,
      extraEnv: { TOSUB2_POWERSHELL: failingShellScript },
    });
    headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${baseUrl}/api/bootstrap`)).token };

    const localFail = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/complete`, headers, {
      officialConfirmed: true,
      oldBindingInvalidated: true,
      newMethodVerified: false,
      newTotpSecret: NEW_SECRET,
    });
    assert.equal(localFail.status, 200);
    assert.equal(localFail.data.localPending, true);
    assert.equal(localFail.data.rotation.phase, "official_changed_local_pending");
    assert.equal(localFail.data.rotation.phaseLabel, "官方已更换，本地待更新");
    assert.equal(localFail.data.rotation.oldSecretBlocked, true);
    assert.equal(localFail.data.rotation.retryLocalSaveAvailable, true);
    assert.equal(localFail.data.rotation.complete, false);

    // Retry local save while DPAPI is restored
    await stopServer(serverProc);
    serverProc = await startConsoleServer({ port, outputRoot, localAppData, macCredRoot });
    headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${baseUrl}/api/bootstrap`)).token };

    const stillPending = await fetch(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa`, { headers }).then((r) => r.json());
    assert.equal(stillPending.rotation.phase, "official_changed_local_pending");
    assert.equal(stillPending.rotation.oldSecretBlocked, true);
    assert.equal(stillPending.rotation.retryLocalSaveAvailable, false, "transient secret must never be persisted to disk");
  }

  // Partial confirmation (local saved, but newMethodVerified still false) -> must show 待核实, NOT 更换完成
  const partial = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/complete`, headers, {
    officialConfirmed: true,
    oldBindingInvalidated: true,
    newMethodVerified: false,
    newTotpSecret: NEW_SECRET,
  });
  assert.equal(partial.status, 200);
  assert.equal(partial.data.rotation.localStatus, "updated");
  assert.equal(partial.data.rotation.phase, "pending_verification");
  assert.equal(partial.data.rotation.phaseLabel, "待核实");
  assert.equal(partial.data.rotation.complete, false);

  // Duplicate start while in pending_verification must be blocked
  const dupPending = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/start`, headers, {
    confirmEmail: "alice@example.com",
    confirmIntent: true,
    simplifiedConfirm: true,
  });
  assert.equal(dupPending.status, 409);
  assert.equal(dupPending.data.duplicatePrevented, true);

  // Final verification -> ALL 4 invariants satisfied -> 更换完成
  const done = await postJson(`${baseUrl}/api/jobs/${alice.id}/rotate-2fa/complete`, headers, {
    officialConfirmed: true,
    oldBindingInvalidated: true,
    newMethodVerified: true,
  });
  assert.equal(done.status, 200);
  assert.equal(done.data.completed, true);
  assert.equal(done.data.rotation.phase, "completed");
  assert.equal(done.data.rotation.phaseLabel, "更换完成");
  assert.equal(done.data.rotation.complete, true);
  assert.equal(done.data.rotation.oldSecretBlocked, false);

  // Exporting source after completion must return the NEW secret, never the old leaked secret
  const exportedAfterDone = await fetch(`${baseUrl}/api/jobs/export-source`, {
    method: "POST",
    headers,
    body: JSON.stringify({ ids: [alice.id] }),
  });
  assert.equal(exportedAfterDone.status, 200);
  const exportedText = await exportedAfterDone.text();
  assert.equal(exportedText.includes(NEW_SECRET), true, "export-source must return the updated new 2FA secret");
  assert.equal(exportedText.includes(OLD_SECRET), false, "export-source must not return the old leaked 2FA secret");

  // Bystander account must remain completely untouched by alice's rotation
  const bystanderBefore = await fetch(`${baseUrl}/api/jobs/${bystander.id}/rotate-2fa`, { headers }).then((r) => r.json());
  assert.equal(bystanderBefore.rotation.phase, "idle");

  // Pre-disable failure must NOT lock out the existing valid 2FA secret
  const preFailBatch = await postJson(`${baseUrl}/api/jobs/batch`, headers, {
    text: `rotate-pre-fail@example.com----${TEST_PASSWORD}----${OLD_SECRET}`,
  });
  const preFailJob = preFailBatch.data.jobs[0];
  await waitForJobTerminal(baseUrl, headers, preFailJob.id);
  const preFailStart = await postJson(`${baseUrl}/api/jobs/${preFailJob.id}/rotate-2fa/start`, headers, {
    confirmEmail: preFailJob.email,
    confirmIntent: true,
    simplifiedConfirm: true,
    autoExecute: true,
  });
  assert.equal(preFailStart.status, 200);
  let preFailDone = null;
  for (let i = 0; i < 60; i += 1) {
    const check = await fetch(`${baseUrl}/api/jobs/${preFailJob.id}/rotate-2fa`, { headers }).then((r) => r.json());
    if (check.rotation.phase === "canceled" || check.rotation.phase === "official_unknown") {
      preFailDone = check;
      break;
    }
    await delay(150);
  }
  assert.equal(preFailDone?.rotation?.phase, "canceled", "failure before disable_in_house must not falsely mark official_unknown");
  assert.equal(preFailDone?.rotation?.oldSecretBlocked, false, "valid old secret must remain usable when disable was never attempted");
  assert.equal(preFailDone?.rotation?.lastErrorCategory, "failed_before_disable");

  // Crash recovery: un-saved totp-rotate-result.json on disk must auto-recover to DPAPI on restart
  const recoverSecret = "GEZDGNBVGY3TQOJQ";
  const recoverBatch = await postJson(`${baseUrl}/api/jobs/batch`, headers, {
    text: `recover-rotate@example.com----${TEST_PASSWORD}----${OLD_SECRET}`,
  });
  const recoverJob = recoverBatch.data.jobs[0];
  await waitForJobTerminal(baseUrl, headers, recoverJob.id);
  await postJson(`${baseUrl}/api/jobs/${recoverJob.id}/rotate-2fa/start`, headers, {
    confirmEmail: recoverJob.email,
    confirmIntent: true,
    simplifiedConfirm: true,
  });
  const recoverResultPath = path.join(outputRoot, recoverJob.id, "totp-rotate-result.json");
  await fs.writeFile(recoverResultPath, JSON.stringify({
    version: 1,
    mode: "rotate",
    email: recoverJob.email,
    disable_attempted: true,
    old_binding_invalidated: true,
    new_method_verified: true,
    activation_succeeded: true,
    official_confirmed: true,
    activated_at: new Date().toISOString(),
    secret: recoverSecret,
  }), { mode: 0o600 });
  await stopServer(serverProc);
  serverProc = await startConsoleServer({ port, outputRoot, localAppData, macCredRoot });
  headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${baseUrl}/api/bootstrap`)).token };
  const recovered = await fetch(`${baseUrl}/api/jobs/${recoverJob.id}/rotate-2fa`, { headers }).then((r) => r.json());
  assert.equal(recovered.rotation.phase, "completed", "crash recovery must complete rotation from recovery file");
  assert.equal(recovered.rotation.localStatus, "updated");
  assert.equal(await fs.access(recoverResultPath).then(() => true, () => false), false, "recovery file must be deleted after DPAPI save");
  const recoveredExport = await fetch(`${baseUrl}/api/jobs/export-source`, {
    method: "POST",
    headers,
    body: JSON.stringify({ ids: [recoverJob.id] }),
  }).then((r) => r.text());
  assert.equal(recoveredExport.includes(recoverSecret), true, "recovered secret must be exported");
  assert.equal(recoveredExport.includes(OLD_SECRET), false, "old secret must be gone after crash recovery");

  // Full 1-click autoExecute rotation end-to-end on bystander account
  const autoStart = await postJson(`${baseUrl}/api/jobs/${bystander.id}/rotate-2fa/start`, headers, {
    confirmEmail: "bystander@example.com",
    confirmIntent: true,
    simplifiedConfirm: true,
    autoExecute: true,
  });
  assert.equal(autoStart.status, 200);
  assert.equal(autoStart.data.autoExecuting, true);
  let autoDone = null;
  let lastAutoCheck = null;
  for (let i = 0; i < 60; i += 1) {
    const check = await fetch(`${baseUrl}/api/jobs/${bystander.id}/rotate-2fa`, { headers }).then((r) => r.json());
    lastAutoCheck = check;
    if (check.rotation.phase === "completed") {
      autoDone = check;
      break;
    }
    await delay(150);
  }
  assert.ok(autoDone, `autoExecute rotation must reach completed automatically, got: ${JSON.stringify({ status: lastAutoCheck?.job?.status, phase: lastAutoCheck?.rotation?.phase, err: lastAutoCheck?.rotation?.lastErrorCategory, msg: lastAutoCheck?.rotation?.lastErrorMessage, prompt: lastAutoCheck?.job?.prompt })}`);
  assert.equal(autoDone.rotation.phaseLabel, "更换完成");
  assert.equal(autoDone.rotation.officialStatus, "confirmed");
  assert.equal(autoDone.rotation.oldBindingInvalidated, true);
  assert.equal(autoDone.rotation.newMethodVerified, true);
  assert.equal(autoDone.rotation.localStatus, "updated");
  const autoExportRes = await fetch(`${baseUrl}/api/jobs/export-source`, {
    method: "POST",
    headers,
    body: JSON.stringify({ ids: [bystander.id] }),
  });
  assert.equal(autoExportRes.status, 200);
  const autoExportText = await autoExportRes.text();
  assert.equal(autoExportText.includes("ONSWG4TFOQQG64TZ"), true, "auto-rotated secret must be exported");
  assert.equal(autoExportText.includes(ALT_NEW_SECRET), false, "old secret must no longer be exported after auto-rotate");

  // Zero sensitive data leak check across job-meta.json, logs, and API output
  const metaText = await fs.readFile(path.join(outputRoot, alice.id, "job-meta.json"), "utf8");
  const logsData = await fetch(`${baseUrl}/api/jobs/${alice.id}/logs`, { headers }).then((r) => r.json());
  const finalApiText = JSON.stringify(done.data);
  for (const [label, haystack] of [
    ["job-meta.json", metaText],
    ["logs", logsData.logs],
    ["rotate-api", finalApiText],
  ]) {
    assert.equal(haystack.includes(OLD_SECRET), false, `${label} must not contain old secret`);
    assert.equal(haystack.includes(NEW_SECRET), false, `${label} must not contain new secret`);
    assert.equal(haystack.includes(TEST_PASSWORD), false, `${label} must not contain password`);
    assert.equal(haystack.includes("otpauth://"), false, `${label} must not contain otpauth URI`);
  }

  // Accessibility static assertions on UI source
  const uiSource = await fs.readFile(path.join(projectRoot, "web", "src", "TotpRotation.jsx"), "utf8");
  const mainSource = await fs.readFile(path.join(projectRoot, "web", "src", "main.jsx"), "utf8");
  for (const pattern of [
    /role="dialog"/,
    /aria-modal="true"/,
    /aria-labelledby=/,
    /aria-describedby=/,
    /role="status"/,
    /role="alert"/,
    /event\.key === "Escape"/,
    /event\.key !== "Tab"/,
    /type="password"/,
  ]) {
    assert.match(uiSource, pattern, `TotpRotation.jsx missing accessibility pattern ${pattern}`);
  }
  assert.match(mainSource, /首次设置 2FA/);
  assert.match(mainSource, /更换已有 2FA/);

  console.log("totp-rotation smoke tests passed (all scenarios + zero secret leak + a11y checks)");
} finally {
  if (serverProc) await stopServer(serverProc);
  await fs.rm(outputRoot, { recursive: true, force: true });
}

async function startConsoleServer({ port, outputRoot, localAppData, macCredRoot, extraEnv = {} }) {
  const proc = spawn(process.execPath, [
    path.join(projectRoot, "src", "console-server.mjs"),
    "--host", "127.0.0.1",
    "--port", String(port),
  ], {
    cwd: projectRoot,
    env: {
      ...process.env,
      LOCALAPPDATA: localAppData,
      ONBOARDING_OUTPUT_ROOT: outputRoot,
      ONBOARDING_PROTOCOL_SCRIPT: path.join(projectRoot, "test", "mock-protocol-login.mjs"),
      TOSUB2_MAC_CREDENTIAL_ROOT: macCredRoot,
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  let logs = "";
  proc.stdout.setEncoding("utf8");
  proc.stderr.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => { logs = `${logs}${chunk}`.slice(-10_000); });
  proc.stderr.on("data", (chunk) => { logs = `${logs}${chunk}`.slice(-10_000); });
  proc.__logs = () => logs;
  await waitForJson(`http://127.0.0.1:${port}/api/bootstrap`);
  return proc;
}

async function stopServer(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((resolve) => proc.once("exit", resolve));
  proc.kill("SIGTERM");
  await Promise.race([exited, delay(5_000)]);
  if (proc.exitCode === null && proc.signalCode === null) {
    proc.kill("SIGKILL");
    await Promise.race([exited, delay(2_000)]);
  }
}

async function postJson(url, headers, body) {
  const response = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  const text = await response.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { status: response.status, data };
}

async function waitForJson(url) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) return response.json();
    } catch {}
    await delay(100);
  }
  throw new Error(`server did not start at ${url}`);
}

function findAvailablePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close((error) => (error ? reject(error) : resolve(address.port)));
    });
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForJobTerminal(baseUrl, headers, jobId) {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const data = await fetch(`${baseUrl}/api/jobs/${jobId}/rotate-2fa`, { headers }).then((r) => r.json());
    if (["completed", "failed", "canceled", "reauth_required", "resume_available", "email_required"].includes(data?.job?.status)) {
      return data.job;
    }
    await delay(100);
  }
  throw new Error(`job ${jobId} did not reach terminal status in time`);
}
