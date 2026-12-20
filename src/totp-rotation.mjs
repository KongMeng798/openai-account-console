import crypto from "node:crypto";

export const OFFICIAL_MFA_LINKS = Object.freeze([
  Object.freeze({
    id: "security",
    label: "ChatGPT 安全设置",
    url: "https://chatgpt.com/#settings/Security",
    description: "在已登录会话中前往 设置 → 安全和登录 → 多因素认证（MFA）。",
  }),
  Object.freeze({
    id: "mfa_help",
    label: "OpenAI：管理多因素认证（MFA）",
    url: "https://help.openai.com/en/articles/7967234",
    description: "查看官方支持的 MFA 类型与管理说明。",
  }),
  Object.freeze({
    id: "support",
    label: "联系 OpenAI 支持",
    url: "https://help.openai.com/en/articles/6614161",
    description: "当本人验证或现有验证方式不可用时，联系官方申请人工与无障碍协助。",
  }),
]);

export const MINIMAL_OWNER_ACTIONS = Object.freeze([
  Object.freeze({
    step: 1,
    action: "点击下方「ChatGPT 安全设置」打开官方安全页",
    alternative: "支持键盘 Enter 或系统语音控制直接激活，无需手动输入网址。",
  }),
  Object.freeze({
    step: 2,
    action: "如官方要求身份复核，完成本人验证",
    alternative: "优先点击「尝试其他方式」，改用已绑定的通行密钥（Windows Hello / 设备锁 / 生物识别）或密码管理器自动填充，避免限时读取手机验证码。",
  }),
  Object.freeze({
    step: 3,
    action: "确认存在备用访问方式后，停用或移除已泄露的旧验证器绑定",
    alternative: "请勿在没有备用登录或恢复方式时移除唯一验证方式；更换验证器不等同于退出全部设备。",
  }),
  Object.freeze({
    step: 4,
    action: "添加新的验证器绑定并激活",
    alternative: "免扫码替代：在官方二维码页面选择「无法扫码 / 手动输入密钥」（具体文案以官方页面实际显示为准），使用桌面密码管理器或桌面验证器导入并自动填写 6 位验证码。",
  }),
  Object.freeze({
    step: 5,
    action: "回到本页勾选已核实项，并在掩码输入框填入新密钥一次后保存",
    alternative: "新密钥仅通过 Windows DPAPI 加密保存，不写入日志、剪贴板或任务元数据；若本地保存失败，不会要求重复更换官方密钥。",
  }),
]);

export const ACTIVE_ROTATION_PHASES = new Set([
  "safety_blocked",
  "needs_owner_verification",
  "in_progress",
  "official_unknown",
  "official_changed_local_pending",
  "pending_verification",
]);

export const DUPLICATE_BLOCKED_PHASES = new Set([
  "safety_blocked",
  "needs_owner_verification",
  "in_progress",
  "official_unknown",
  "official_changed_local_pending",
  "pending_verification",
]);

export const CANCELABLE_ROTATION_PHASES = new Set([
  "safety_blocked",
  "needs_owner_verification",
  "in_progress",
]);

const PHASE_LABELS = Object.freeze({
  idle: "未开始",
  safety_blocked: "已暂停：需确认可用验证方式",
  needs_owner_verification: "等待本人验证",
  in_progress: "进行中：等待官方更换与核实",
  official_unknown: "官方结果待核实",
  official_changed_local_pending: "官方已更换，本地待更新",
  pending_verification: "待核实",
  canceled: "已取消",
  completed: "更换完成",
});

const OFFICIAL_STATUS_LABELS = Object.freeze({
  not_started: "尚未变更",
  pending: "进行中，待官方确认",
  owner_verification_required: "需本人验证",
  unknown: "官方结果待核实",
  confirmed: "官方已确认更换",
});

const LOCAL_STATUS_LABELS = Object.freeze({
  unchanged: "本地未修改",
  pending: "本地待更新",
  updated: "本地加密存储已更新",
});

const MAX_HISTORY_ENTRIES = 20;

export function maskEmail(email) {
  const text = String(email || "").trim();
  const at = text.lastIndexOf("@");
  if (at <= 0) return "***";
  const local = text.slice(0, at);
  const domain = text.slice(at + 1);
  if (local.length <= 1) return `*@${domain}`;
  if (local.length === 2) return `${local[0]}*@${domain}`;
  return `${local.slice(0, 2)}***@${domain}`;
}

export function normalizeBase32Secret(value) {
  const normalized = String(value || "").toUpperCase().replace(/[\s=-]/g, "");
  return /^[A-Z2-7]{16,128}$/.test(normalized) ? normalized : "";
}

export function createSecretFingerprint(secret) {
  const normalized = normalizeBase32Secret(secret);
  if (!normalized) return null;
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.createHash("sha256").update(`${salt}:${normalized}`).digest("hex");
  return { salt, hash };
}

export function matchesSecretFingerprint(secret, fingerprint) {
  const normalized = normalizeBase32Secret(secret);
  if (!normalized || !fingerprint?.salt || !fingerprint?.hash) return false;
  const computed = crypto.createHash("sha256").update(`${fingerprint.salt}:${normalized}`).digest("hex");
  const a = Buffer.from(computed, "hex");
  const b = Buffer.from(String(fingerprint.hash), "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function isRotationComplete(state) {
  return Boolean(
    state
    && state.officialStatus === "confirmed"
    && state.oldBindingInvalidated === true
    && state.newMethodVerified === true
    && state.localStatus === "updated"
  );
}

export function isOldSecretBlocked(state) {
  if (!state || typeof state !== "object") return false;
  if (isRotationComplete(state)) return false;
  if (state.phase === "official_changed_local_pending") return true;
  if (state.phase === "official_unknown") return true;
  if (state.officialStatus === "confirmed" && state.localStatus !== "updated") return true;
  if (state.oldBindingInvalidated === true && state.localStatus !== "updated") return true;
  return false;
}

export function rotationBlockMessage(state) {
  if (!isOldSecretBlocked(state)) return null;
  if (state.phase === "official_changed_local_pending" || (state.officialStatus === "confirmed" && state.localStatus !== "updated")) {
    return "官方 2FA 已更换，但本地待更新；已停用旧资料自动登录，请重试本地保存，不要重复更换官方密钥";
  }
  return "该账号 2FA 官方结果待核实；已暂停使用旧资料自动登录，请先核实官方状态";
}

export function appendRotationEvent(state, { phase, result, errorCategory = null, note = "" }, at = new Date().toISOString()) {
  const safeNote = sanitizeRotationText(note).slice(0, 160);
  const safeCategory = errorCategory ? String(errorCategory).replace(/[^a-z0-9_-]/gi, "_").slice(0, 48) : null;
  const entry = {
    at,
    phase: String(phase || state.phase || "unknown"),
    result: String(result || "updated").slice(0, 48),
    ...(safeCategory ? { errorCategory: safeCategory } : {}),
    ...(safeNote ? { note: safeNote } : {}),
  };
  state.history = [...(Array.isArray(state.history) ? state.history : []), entry].slice(-MAX_HISTORY_ENTRIES);
  state.updatedAt = at;
}

export function sanitizeRotationText(text) {
  return String(text || "")
    .replace(/otpauth:\/\/\S+/gi, "<已隐藏验证器地址>")
    .replace(/("(?:secret|otpauth_uri|access_token|refresh_token|id_token|password|totp_secret|session_id)"\s*:\s*")[^"]*"/gi, '$1<redacted>"')
    .replace(/\b[A-Z2-7]{16,128}\b/gi, "<已隐藏密钥>")
    .replace(/([?&](?:code|token|state|csrf|nonce|otp|secret)=)[^&\s]+/gi, "$1<redacted>")
    .replace(/(access_token|refresh_token|id_token|password|totp_secret|2fa_key|cookie)\s*[=:]\s*[^\s,}]+/gi, "$1=<redacted>")
    .replace(/\b\d{6}\b/g, "<验证码>")
    .replace(/[\r\n]+/g, " ")
    .trim();
}

export function buildSupportRequestTemplate({ maskedEmail, jobId, phase, errorCategory, updatedAt }) {
  const shortId = String(jobId || "").slice(0, 8) || "未提供";
  const phaseLabel = PHASE_LABELS[phase] || "待核实";
  const dateText = updatedAt ? new Date(updatedAt).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);
  const lines = [
    "主题：请求协助更换已泄露的 MFA 验证器密钥（无障碍协助申请）",
    "",
    "您好，我是账号本人，由于之前的验证器密钥可能已泄露，需要更换该账号已绑定的 TOTP 验证器并确认旧绑定已失效。",
    `账号（脱敏）：${maskedEmail || "***"}`,
    `本地记录编号：${shortId}`,
    `日期：${dateText}`,
    `当前状态：${phaseLabel}${errorCategory ? `（原因类别：${errorCategory}）` : ""}`,
    "",
    "无障碍协助需求：",
    "我存在肢体操作障碍，难以独立完成反复点击、切换窗口、手机扫码、抄写长字符串或在短时间内输入动态验证码。",
    "请协助提供无需手机扫码、可由桌面密码管理器/屏幕阅读器或通行密钥配合完成的验证器更换或人工核验流程。",
    "",
    "安全说明：本申请不包含任何密码、验证器密钥、二维码、动态验证码、恢复码、Cookie 或令牌。",
  ];
  return lines.join("\n");
}

export function createInitialRotationState({ email, oldSecret = "", backupAccessMethod = "", hasBackupAccess = false, simplifiedConfirm = false, idempotencyKey = null, now = new Date().toISOString() }) {
  const blocked = !simplifiedConfirm && !hasBackupAccess;
  const state = {
    version: 1,
    maskedEmail: maskEmail(email),
    idempotencyKey: String(idempotencyKey || crypto.randomUUID()),
    phase: blocked ? "safety_blocked" : "in_progress",
    officialStatus: blocked ? "not_started" : "pending",
    oldBindingInvalidated: null,
    newMethodVerified: null,
    localStatus: "unchanged",
    hasBackupAccess: Boolean(hasBackupAccess),
    disableAttempted: false,
    backupAccessMethod: sanitizeRotationText(
      backupAccessMethod || (simplifiedConfirm ? "本人已通过简化确认发起" : ""),
    ).slice(0, 64),
    ownerActionRequired: true,
    lastErrorCategory: blocked ? "missing_backup_access" : null,
    lastErrorMessage: blocked ? "尚未确认存在备用验证或恢复方式，已暂停，避免移除唯一验证方式导致无法登录。" : null,
    localSaveError: null,
    oldSecretFingerprint: createSecretFingerprint(oldSecret),
    startedAt: now,
    updatedAt: now,
    completedAt: null,
    history: [],
  };
  appendRotationEvent(state, {
    phase: state.phase,
    result: blocked ? "paused" : "started",
    errorCategory: state.lastErrorCategory,
    note: blocked
      ? "未确认备用验证或恢复方式，已阻断移除唯一验证方式"
      : "本人已确认更换意图，进入官方安全设置更换阶段",
  }, now);
  return state;
}

export function serializeRotationForDisk(state) {
  if (!state || typeof state !== "object") return null;
  return {
    version: 1,
    masked_email: state.maskedEmail || "***",
    idempotency_key: state.idempotencyKey || null,
    phase: state.phase || "idle",
    official_status: state.officialStatus || "not_started",
    old_binding_invalidated: state.oldBindingInvalidated === true ? true : state.oldBindingInvalidated === false ? false : null,
    new_method_verified: state.newMethodVerified === true ? true : state.newMethodVerified === false ? false : null,
    local_status: state.localStatus || "unchanged",
    has_backup_access: Boolean(state.hasBackupAccess),
    disable_attempted: Boolean(state.disableAttempted),
    backup_access_method: sanitizeRotationText(state.backupAccessMethod || "").slice(0, 64),
    owner_action_required: Boolean(state.ownerActionRequired),
    last_error_category: state.lastErrorCategory || null,
    last_error_message: state.lastErrorMessage ? sanitizeRotationText(state.lastErrorMessage).slice(0, 240) : null,
    local_save_error: state.localSaveError ? sanitizeRotationText(state.localSaveError).slice(0, 240) : null,
    old_secret_fingerprint: state.oldSecretFingerprint?.salt && state.oldSecretFingerprint?.hash
      ? { salt: String(state.oldSecretFingerprint.salt), hash: String(state.oldSecretFingerprint.hash) }
      : null,
    started_at: state.startedAt || null,
    updated_at: state.updatedAt || null,
    completed_at: state.completedAt || null,
    history: Array.isArray(state.history)
      ? state.history.slice(-MAX_HISTORY_ENTRIES).map((entry) => ({
          at: entry.at || null,
          phase: String(entry.phase || "unknown"),
          result: String(entry.result || "updated"),
          ...(entry.errorCategory ? { error_category: String(entry.errorCategory) } : {}),
          ...(entry.note ? { note: sanitizeRotationText(entry.note).slice(0, 160) } : {}),
        }))
      : [],
  };
}

export function restoreRotationFromDisk(raw, email = "") {
  if (!raw || typeof raw !== "object" || !raw.phase || raw.phase === "idle") return null;
  const restored = {
    version: 1,
    maskedEmail: raw.masked_email || maskEmail(email),
    idempotencyKey: raw.idempotency_key || null,
    phase: Object.hasOwn(PHASE_LABELS, raw.phase) ? raw.phase : "official_unknown",
    officialStatus: Object.hasOwn(OFFICIAL_STATUS_LABELS, raw.official_status) ? raw.official_status : "unknown",
    oldBindingInvalidated: raw.old_binding_invalidated === true ? true : raw.old_binding_invalidated === false ? false : null,
    newMethodVerified: raw.new_method_verified === true ? true : raw.new_method_verified === false ? false : null,
    localStatus: Object.hasOwn(LOCAL_STATUS_LABELS, raw.local_status) ? raw.local_status : "unchanged",
    hasBackupAccess: Boolean(raw.has_backup_access),
    disableAttempted: Boolean(raw.disable_attempted),
    backupAccessMethod: sanitizeRotationText(raw.backup_access_method || "").slice(0, 64),
    ownerActionRequired: Boolean(raw.owner_action_required),
    lastErrorCategory: raw.last_error_category || null,
    lastErrorMessage: raw.last_error_message ? sanitizeRotationText(raw.last_error_message).slice(0, 240) : null,
    localSaveError: raw.local_save_error ? sanitizeRotationText(raw.local_save_error).slice(0, 240) : null,
    oldSecretFingerprint: raw.old_secret_fingerprint?.salt && raw.old_secret_fingerprint?.hash
      ? { salt: String(raw.old_secret_fingerprint.salt), hash: String(raw.old_secret_fingerprint.hash) }
      : null,
    startedAt: raw.started_at || null,
    updatedAt: raw.updated_at || null,
    completedAt: raw.completed_at || null,
    history: Array.isArray(raw.history)
      ? raw.history.slice(-MAX_HISTORY_ENTRIES).map((entry) => ({
          at: entry.at || null,
          phase: String(entry.phase || "unknown"),
          result: String(entry.result || "updated"),
          ...(entry.error_category ? { errorCategory: String(entry.error_category) } : {}),
          ...(entry.note ? { note: sanitizeRotationText(entry.note).slice(0, 160) } : {}),
        }))
      : [],
  };
  if (restored.phase === "completed" && !isRotationComplete(restored)) {
    restored.phase = restored.officialStatus === "confirmed" && restored.localStatus !== "updated"
      ? "official_changed_local_pending"
      : restored.officialStatus === "unknown"
        ? "official_unknown"
        : "pending_verification";
    restored.completedAt = null;
    restored.ownerActionRequired = true;
  }
  return restored;
}

export function deriveRemainingSteps(state) {
  if (!state) return ["选择本人确认要更换 2FA 的账号，并完成更换意图与备用验证方式确认。"];
  if (isRotationComplete(state)) return [];
  const steps = [];
  if (state.phase === "canceled") return ["本次更换已取消，账号与本地资料均未更改。如需更换，可重新发起。"];
  if (state.phase === "safety_blocked") {
    steps.push("确认仍可通过通行密钥、其他已登录设备、恢复码等备用方式访问该账号。");
    return steps;
  }
  if (state.phase === "needs_owner_verification") {
    steps.push("前往 OpenAI 官方安全设置完成本人验证；若当前验证方式不可用，可联系 OpenAI 支持申请无障碍协助。");
  }
  if (state.officialStatus === "unknown") {
    steps.push("先前往官方安全设置核实是否已经完成更换，不要盲目重复提交。");
  } else if (state.officialStatus !== "confirmed") {
    steps.push("在 OpenAI 官方安全设置中完成验证器更换，并核实官方已确认变更。");
  }
  if (state.oldBindingInvalidated !== true) {
    steps.push("核实泄露的旧验证器绑定已在官方侧失效。");
  }
  if (state.newMethodVerified !== true) {
    steps.push("核实新的验证方式可正常通过验证。");
  }
  if (state.localStatus !== "updated") {
    steps.push(state.officialStatus === "confirmed"
      ? "重试将新密钥加密保存到 4399 的 Windows DPAPI 存储（无需重复更换官方密钥）。"
      : "在官方确认更换后，将新密钥加密保存到 4399 的 Windows DPAPI 存储。");
  }
  return steps;
}

export function buildPublicRotation(state, { email = "", jobId = "", hasTransientSecret = false } = {}) {
  const masked = state?.maskedEmail || maskEmail(email);
  if (!state || state.phase === "idle") {
    return {
      phase: "idle",
      phaseLabel: PHASE_LABELS.idle,
      maskedEmail: masked,
      complete: false,
      officialStatus: "not_started",
      officialStatusLabel: OFFICIAL_STATUS_LABELS.not_started,
      oldBindingInvalidated: null,
      newMethodVerified: null,
      localStatus: "unchanged",
      localStatusLabel: LOCAL_STATUS_LABELS.unchanged,
      hasBackupAccess: false,
      backupAccessMethod: "",
      ownerActionRequired: false,
      oldSecretBlocked: false,
      canCancel: false,
      canResume: false,
      retryLocalSaveAvailable: false,
      lastErrorCategory: null,
      lastErrorMessage: null,
      localSaveError: null,
      remainingSteps: deriveRemainingSteps(null),
      officialLinks: OFFICIAL_MFA_LINKS,
      minimalOwnerActions: MINIMAL_OWNER_ACTIONS,
      supportTemplate: buildSupportRequestTemplate({
        maskedEmail: masked,
        jobId,
        phase: "idle",
        errorCategory: null,
        updatedAt: null,
      }),
      startedAt: null,
      updatedAt: null,
      completedAt: null,
      history: [],
    };
  }

  const complete = isRotationComplete(state);
  const effectivePhase = complete
    ? "completed"
    : state.phase === "completed"
      ? (state.officialStatus === "confirmed" && state.localStatus !== "updated"
          ? "official_changed_local_pending"
          : state.officialStatus === "unknown"
            ? "official_unknown"
            : "pending_verification")
      : state.phase;

  return {
    phase: effectivePhase,
    phaseLabel: PHASE_LABELS[effectivePhase] || "待核实",
    maskedEmail: masked,
    complete,
    officialStatus: state.officialStatus,
    officialStatusLabel: OFFICIAL_STATUS_LABELS[state.officialStatus] || "待核实",
    oldBindingInvalidated: state.oldBindingInvalidated,
    newMethodVerified: state.newMethodVerified,
    localStatus: state.localStatus,
    localStatusLabel: LOCAL_STATUS_LABELS[state.localStatus] || "待核实",
    hasBackupAccess: Boolean(state.hasBackupAccess),
    backupAccessMethod: state.backupAccessMethod || "",
    ownerActionRequired: Boolean(!complete && effectivePhase !== "canceled" && state.ownerActionRequired),
    oldSecretBlocked: isOldSecretBlocked(state),
    canCancel: CANCELABLE_ROTATION_PHASES.has(effectivePhase) && state.officialStatus !== "confirmed",
    canResume: effectivePhase === "safety_blocked" || effectivePhase === "needs_owner_verification",
    retryLocalSaveAvailable: effectivePhase === "official_changed_local_pending" && Boolean(hasTransientSecret),
    lastErrorCategory: state.lastErrorCategory || null,
    lastErrorMessage: state.lastErrorMessage || null,
    localSaveError: state.localSaveError || null,
    remainingSteps: deriveRemainingSteps({ ...state, phase: effectivePhase }),
    officialLinks: OFFICIAL_MFA_LINKS,
    minimalOwnerActions: MINIMAL_OWNER_ACTIONS,
    supportTemplate: buildSupportRequestTemplate({
      maskedEmail: masked,
      jobId,
      phase: effectivePhase,
      errorCategory: state.lastErrorCategory,
      updatedAt: state.updatedAt,
    }),
    startedAt: state.startedAt || null,
    updatedAt: state.updatedAt || null,
    completedAt: complete ? state.completedAt : null,
    history: Array.isArray(state.history) ? state.history : [],
  };
}
