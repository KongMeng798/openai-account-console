import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TEST_PASSWORD = "local-test-password";
const TEST_TOTP = "JBSWY3DPEHPK3PXP";
const MOCK_ACCESS_TOKEN = "mock-chatgpt-access-token-logout-all-123456";
const FACTOR_ID = "0123456789abcdef0123456789abcdef";

const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "tosub2-logout-all-"));
const mockServerState = {
  mode: "ok_json", // ok_json | ok_empty | session_fallback | reauth_401 | rejected_json
  logoutRequests: [],
};

const mockPort = await findAvailablePort();
const mockBase = `http://127.0.0.1:${mockPort}`;
const mockServer = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", mockBase);
  const body = await readBody(req);

  if (req.method === "GET" && url.pathname === "/") {
    res.setHeader("set-cookie", [
      "__Host-next-auth.csrf-token=mock-csrf; Path=/",
      "__Secure-next-auth.session-token=mock-session; Path=/",
    ]);
    return sendText(res, 200, "ok");
  }
  if (req.method === "GET" && url.pathname === "/api/auth/providers") return sendJson(res, 200, {});
  if (req.method === "GET" && url.pathname === "/api/auth/csrf") return sendJson(res, 200, { csrfToken: "mock-csrf" });
  if (req.method === "POST" && url.pathname === "/api/auth/signin/openai") {
    return sendJson(res, 200, { url: `${mockBase}/api/accounts/authorize` });
  }
  if (req.method === "GET" && url.pathname === "/api/accounts/authorize") {
    return redirect(res, `${mockBase}/log-in/password`);
  }
  if (req.method === "GET" && url.pathname === "/log-in/password") {
    return sendText(res, 200, "<html><title>Enter password</title></html>", "text/html");
  }
  if (req.method === "POST" && url.pathname === "/backend-api/sentinel/req") {
    return sendJson(res, 200, {
      token: "mock-password-verify-challenge",
      proofofwork: { required: false },
      turnstile: { required: false },
    });
  }
  if (req.method === "POST" && url.pathname === "/api/accounts/password/verify") {
    const payload = parseJson(body);
    if (payload.password !== TEST_PASSWORD) return sendJson(res, 401, { error: { message: "invalid password" } });
    return sendJson(res, 200, {
      continue_url: `${mockBase}/mfa-challenge/${FACTOR_ID}`,
      page: { type: "mfa_challenge" },
      "oai-client-auth-session": {
        mfa_factors: [{ factor_type: "totp", id: FACTOR_ID, metadata: {} }],
        mfa_challenge_factors: [{ factor_type: "totp", id: FACTOR_ID, metadata: {} }],
      },
    });
  }
  if (req.method === "POST" && url.pathname === "/api/accounts/mfa/issue_challenge") {
    return sendJson(res, 200, {
      "oai-client-auth-session": {
        mfa_factors: [{ factor_type: "totp", id: FACTOR_ID, metadata: {} }],
        mfa_challenge_factors: [{ factor_type: "totp", id: FACTOR_ID, metadata: {} }],
      },
    });
  }
  if (req.method === "POST" && url.pathname === "/api/accounts/mfa/verify") {
    return sendJson(res, 200, {
      continue_url: `${mockBase}/web-callback`,
      page: { type: "external_url" },
    });
  }
  if (req.method === "GET" && url.pathname === "/web-callback") {
    res.setHeader("set-cookie", ["__Secure-next-auth.session-token=mock-session; Path=/"]);
    return redirect(res, `${mockBase}/`);
  }
  if (req.method === "GET" && url.pathname === "/settings/security") {
    if (mockServerState.mode === "session_fallback") {
      return sendText(res, 200, "<html><body>security page without embedded token</body></html>", "text/html");
    }
    return sendText(
      res,
      200,
      `<html><script>window.__INITIAL_STATE__={"accessToken":"${MOCK_ACCESS_TOKEN}"}</script></html>`,
      "text/html",
    );
  }
  if (req.method === "GET" && url.pathname === "/api/auth/session") {
    return sendJson(res, 200, { accessToken: MOCK_ACCESS_TOKEN });
  }
  if (req.method === "POST" && url.pathname === "/backend-api/accounts/logout_all") {
    mockServerState.logoutRequests.push({
      authorization: req.headers.authorization || "",
      deviceId: req.headers["oai-device-id"] || "",
      targetPath: req.headers["x-openai-target-path"] || "",
      targetRoute: req.headers["x-openai-target-route"] || "",
      origin: req.headers.origin || "",
      body: parseJson(body),
    });
    if (mockServerState.mode === "reauth_401") {
      return sendJson(res, 401, { detail: "recent_auth_required" });
    }
    if (mockServerState.mode === "rejected_json") {
      return sendJson(res, 200, { success: false });
    }
    if (mockServerState.mode === "ok_empty") {
      res.writeHead(204);
      res.end();
      return;
    }
    return sendJson(res, 200, { success: true });
  }

  return sendJson(res, 404, { error: `Unhandled ${req.method} ${url.pathname}` });
});

let consoleProc = null;
try {
  await new Promise((resolve) => mockServer.listen(mockPort, "127.0.0.1", resolve));

  // 1. Direct protocol-login.mjs --logout-all tests against mock HTTP server
  for (const mode of ["ok_json", "ok_empty", "session_fallback"]) {
    mockServerState.mode = mode;
    mockServerState.logoutRequests = [];
    const resultPath = path.join(tempDir, `logout-${mode}.json`);
    const runResult = await runNode(
      [
        path.join(projectRoot, "src", "protocol-login.mjs"),
        "--email", "logout-test@example.com",
        "--logout-all",
        "--logout-all-result", resultPath,
        "--chatgpt-base", mockBase,
        "--auth-base", mockBase,
        "--verbose",
      ],
      { CHATGPT_LOGIN_PASSWORD: TEST_PASSWORD, CHATGPT_TOTP_SECRET: TEST_TOTP },
    );
    assert.equal(runResult.code, 0, `${mode} should succeed:\n${runResult.output}`);
    assert.match(runResult.output, /\[logout-all-succeeded\]/);
    assert.equal(mockServerState.logoutRequests.length, 1);
    const captured = mockServerState.logoutRequests[0];
    assert.equal(captured.authorization, `Bearer ${MOCK_ACCESS_TOKEN}`);
    assert.ok(captured.deviceId, "oai-device-id header should be sent");
    assert.equal(captured.targetPath, "/backend-api/accounts/logout_all");
    assert.equal(captured.targetRoute, "/backend-api/accounts/logout_all");
    assert.equal(captured.origin, mockBase);
    assert.deepEqual(captured.body, {});
    const saved = JSON.parse(await fs.readFile(resultPath, "utf8"));
    assert.equal(saved.ok, true);
    assert.equal(saved.mode, "logout_all");
    assert.equal(saved.email, "logout-test@example.com");
    assert.ok(saved.logged_out_at);
  }

  for (const failMode of ["reauth_401", "rejected_json"]) {
    mockServerState.mode = failMode;
    mockServerState.logoutRequests = [];
    const resultPath = path.join(tempDir, `logout-${failMode}.json`);
    const runResult = await runNode(
      [
        path.join(projectRoot, "src", "protocol-login.mjs"),
        "--email", "logout-test@example.com",
        "--logout-all",
        "--logout-all-result", resultPath,
        "--chatgpt-base", mockBase,
        "--auth-base", mockBase,
      ],
      { CHATGPT_LOGIN_PASSWORD: TEST_PASSWORD, CHATGPT_TOTP_SECRET: TEST_TOTP },
    );
    assert.notEqual(runResult.code, 0, `${failMode} should fail`);
    if (failMode === "reauth_401") {
      assert.match(runResult.output, /\[logout-all-reauth-required\]/);
    }
    await assert.rejects(() => fs.access(resultPath), "failed logout must not write success result file");
  }

  // 2. End-to-end console-server.mjs API, cooldown, auto-repair pause, and restart persistence
  const outputRoot = path.join(tempDir, "console-output");
  const localAppData = path.join(tempDir, "local-app-data");
  const macCredRoot = path.join(tempDir, "mac-creds");
  const consolePort = await findAvailablePort();
  const consoleBase = `http://127.0.0.1:${consolePort}`;
  mockServerState.mode = "ok_json";
  mockServerState.logoutRequests = [];

  consoleProc = await startConsoleServer({
    port: consolePort,
    outputRoot,
    localAppData,
    macCredRoot,
    extraEnv: {
      ONBOARDING_PROTOCOL_SCRIPT: path.join(projectRoot, "src", "protocol-login.mjs"),
      CHATGPT_BASE: mockBase,
      AUTH_BASE: mockBase,
    },
  });
  const bootstrap = await waitForJson(`${consoleBase}/api/bootstrap`);
  assert.equal(bootstrap.features.logoutAll, true);
  let headers = { "content-type": "application/json", "x-console-token": bootstrap.token };

  // Seed a completed job with DPAPI-or-mac-fallback credentials via batch + completed output file
  const batchRes = await postJson(`${consoleBase}/api/jobs/batch`, headers, {
    text: `cool@example.com----${TEST_PASSWORD}----${TEST_TOTP}`,
  });
  assert.equal(batchRes.status, 201);
  const seeded = batchRes.data.jobs[0];
  await waitForJobTerminal(consoleBase, headers, seeded.id);

  const jobDir = path.join(outputRoot, seeded.id);
  const fakeExport = {
    type: "sub2api-data",
    version: 1,
    exported_at: new Date().toISOString(),
    accounts: [{
      name: "oauth---cool@example.com",
      platform: "openai",
      type: "oauth",
      credentials: { email: "cool@example.com", access_token: "old", refresh_token: "old-rt" },
    }],
  };
  await fs.writeFile(path.join(jobDir, "sub2api-import-oauth.json"), `${JSON.stringify(fakeExport, null, 2)}\n`, "utf8");
  const metaPath = path.join(jobDir, "job-meta.json");
  const meta = JSON.parse(await fs.readFile(metaPath, "utf8"));
  meta.status = "completed";
  meta.result_saved = true;
  meta.last_auth_automated = true;
  meta.last_auth_requirements = { password: true, emailOtp: false, mfa: true };
  await fs.writeFile(metaPath, `${JSON.stringify(meta, null, 2)}\n`, "utf8");

  // Restart to load the completed job cleanly
  await stopServer(consoleProc);
  consoleProc = await startConsoleServer({
    port: consolePort,
    outputRoot,
    localAppData,
    macCredRoot,
    extraEnv: {
      ONBOARDING_PROTOCOL_SCRIPT: path.join(projectRoot, "src", "protocol-login.mjs"),
      CHATGPT_BASE: mockBase,
      AUTH_BASE: mockBase,
    },
  });
  headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${consoleBase}/api/bootstrap`)).token };

  // Seeded account is eligible for logoutAll & autoRepair before logout
  const beforeJobs = await fetch(`${consoleBase}/api/jobs?page=1`, { headers }).then((r) => r.json());
  const target = beforeJobs.jobs.find((j) => j.id === seeded.id);
  assert.ok(target);
  assert.equal(target.canLogoutAll, true);
  assert.equal(target.logoutAll.active, false);

  // Trigger logout-all via console API (use failing 401 first to confirm no false cooldown)
  mockServerState.mode = "reauth_401";
  const failTrigger = await postJson(`${consoleBase}/api/jobs/${seeded.id}/logout-all`, headers, {});
  assert.equal(failTrigger.status, 200);
  const afterFail = await waitForJobTerminal(consoleBase, headers, seeded.id);
  assert.equal(afterFail.logoutAll.active, false);
  assert.equal(afterFail.logoutAll.status, "failed");
  assert.ok(afterFail.logoutAll.lastError);
  assert.equal(afterFail.canRegenerate, true, "failed logout must not block regenerate");

  // Trigger logout-all with 200 success
  mockServerState.mode = "ok_json";
  const okTrigger = await postJson(`${consoleBase}/api/jobs/${seeded.id}/logout-all`, headers, {});
  assert.equal(okTrigger.status, 200);
  const afterOk = await waitForJobTerminal(consoleBase, headers, seeded.id);
  assert.equal(afterOk.status, "completed");
  assert.equal(afterOk.logoutAll.active, true);
  assert.equal(afterOk.logoutAll.status, "succeeded");
  assert.ok(afterOk.logoutAll.loggedOutAt);
  assert.equal(afterOk.autoRepairEligible, false, "cooldown must pause Sub2API auto-repair");
  assert.match(afterOk.autoRepairEligibilityReason, /静默/);
  assert.equal(afterOk.canRegenerate, false, "cooldown must hide refresh-token regenerate");
  assert.equal(afterOk.canForceRelogin, true, "manual force relogin must remain available to exit cooldown");
  assert.equal(afterOk.lastOperationType, "logout_all");

  // Verify restart persistence
  await stopServer(consoleProc);
  consoleProc = await startConsoleServer({
    port: consolePort,
    outputRoot,
    localAppData,
    macCredRoot,
    extraEnv: {
      ONBOARDING_PROTOCOL_SCRIPT: path.join(projectRoot, "src", "protocol-login.mjs"),
      CHATGPT_BASE: mockBase,
      AUTH_BASE: mockBase,
    },
  });
  headers = { "content-type": "application/json", "x-console-token": (await waitForJson(`${consoleBase}/api/bootstrap`)).token };
  const afterRestartList = await fetch(`${consoleBase}/api/jobs?page=1`, { headers }).then((r) => r.json());
  const persisted = afterRestartList.jobs.find((j) => j.id === seeded.id);
  assert.equal(persisted.logoutAll.active, true, "cooldown state must survive restart");
  assert.equal(persisted.autoRepairEligible, false);
  assert.equal(persisted.canForceRelogin, true);

  // Confirm failed retry keeps existing succeeded cooldown record
  mockServerState.mode = "reauth_401";
  const retryFail = await postJson(`${consoleBase}/api/jobs/${seeded.id}/logout-all`, headers, {});
  assert.equal(retryFail.status, 200);
  const afterRetryFail = await waitForJobTerminal(consoleBase, headers, seeded.id);
  assert.equal(afterRetryFail.logoutAll.active, true, "failed retry must preserve prior succeeded cooldown");
  assert.equal(afterRetryFail.logoutAll.loggedOutAt, afterOk.logoutAll.loggedOutAt);
  assert.ok(afterRetryFail.logoutAll.lastError);

  console.log("[ok] logout-all smoke test passed");
} finally {
  await stopServer(consoleProc);
  await new Promise((resolve) => mockServer.close(resolve));
  await fs.rm(tempDir, { recursive: true, force: true });
}

function runNode(args, extraEnv = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, {
      cwd: projectRoot,
      env: {
        ...process.env,
        NODE_ENV: "test",
        TOSUB2_TEST_SENTINEL_TOKEN: "mock-password-verify-challenge",
        TOSUB2_TEST_SENTINEL_SO_TOKEN: "mock-so-token",
        ...extraEnv,
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let output = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c) => { output += c; });
    child.stderr.on("data", (c) => { output += c; });
    child.once("exit", (code) => resolve({ code, output }));
  });
}

async function startConsoleServer({ port, outputRoot, localAppData, macCredRoot, extraEnv = {} }) {
  const proc = spawn(process.execPath, ["src/console-server.mjs", "--port", String(port)], {
    cwd: projectRoot,
    env: {
      ...process.env,
      NODE_ENV: "test",
      TOSUB2_TEST_SENTINEL_TOKEN: "mock-password-verify-challenge",
      TOSUB2_TEST_SENTINEL_SO_TOKEN: "mock-so-token",
      LOCALAPPDATA: localAppData,
      ONBOARDING_OUTPUT_ROOT: outputRoot,
      TOSUB2_MAC_CREDENTIAL_ROOT: macCredRoot,
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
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

async function waitForJobTerminal(baseUrl, headers, jobId) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const data = await fetch(`${baseUrl}/api/jobs?page=1`, { headers }).then((r) => r.json());
    const job = data?.jobs?.find((item) => item.id === jobId);
    if (job && ["completed", "failed", "canceled", "reauth_required", "resume_available", "email_required"].includes(job.status)) {
      return job;
    }
    await delay(100);
  }
  throw new Error(`job ${jobId} did not reach terminal status in time`);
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

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

function parseJson(text) {
  try { return text ? JSON.parse(text) : {}; } catch { return {}; }
}

function sendJson(res, status, data) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(data));
}

function sendText(res, status, text, type = "text/plain") {
  res.writeHead(status, { "content-type": type });
  res.end(text);
}

function redirect(res, location) {
  res.writeHead(302, { location });
  res.end();
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
