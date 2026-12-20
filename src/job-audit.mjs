// Store only event codes and timestamps. Provider messages may contain credentials.
const labels = {
  offline: "首次检测到本次 Magpie 掉线", online: "检测到 Magpie 恢复在线",
  imported: "导入 Magpie 已核实", unverified: "导入 Magpie 未核实",
  manual: "手动发起登录", automatic: "后台发起登录", refresh: "手动发起授权刷新",
  fallback: "授权刷新失效，转为登录", login: "登录并授权成功", renewed: "刷新授权成功",
  restricted: "授权失败：账号停用、暂停或删除", security: "需要人工安全校验",
  network: "授权失败：网络异常", workspace: "授权失败：工作区异常",
  expired: "授权失效", denied: "授权失败：访问被拒", failed: "授权失败：原因待核实",
  profile: "授权失败：账号资料未完成", canceled: "用户取消授权", interrupted: "登录中断",
};

export function recordEvent(job, event, at = new Date().toISOString()) {
  if (!Object.hasOwn(labels, event)) throw new Error("请先为历史事件定义脱敏文案");
  const audit = job.audit ??= {};
  if (event === "offline") {
    audit.firstOfflineAt ??= at;
    audit.offlineSince = at;
  }
  if (event === "online" || event === "imported") {
    audit.offlineSince = null;
    audit.pending = false;
  }
  if (event === "restricted") audit.firstRestrictedAt ??= at;
  if (event === "imported") audit.lastImportAt = at;
  if (event === "login") audit.lastLoginAt = at;
  if (event === "login" || event === "renewed") {
    audit.pending = Boolean(audit.offlineSince && !job.autoRepairOperation && job.localPlan !== "free");
  }
  const entry = { at, event };
  if (["failed", "restricted", "security", "network", "workspace", "expired", "denied", "profile"].includes(event)) audit.lastFailure = entry;
  audit.history = [...(audit.history || []), entry].slice(-40);
}

export function recordFailure(job, message) {
  const text = String(message || "");
  const event = job.autoRepairBlocked ? "restricted"
    : job.securityCheckRequired ? "security"
    : /workspace|工作区/i.test(text) ? "workspace"
    : /ETIMEDOUT|ECONN|ENOTFOUND|fetch failed|timeout|超时|网络异常/i.test(text) ? "network"
    : /\b401\b|token_expired|已失效/i.test(text) ? "expired"
    : /\b403\b|access_denied/i.test(text) ? "denied" : "failed";
  recordEvent(job, event);
}

export function observeMagpie(job, row, startedAt) {
  const audit = job.audit;
  // A status read can finish after a later, verified import.
  if (Date.parse(audit?.lastImportAt) >= startedAt) return false;
  if (row.offline && !audit?.offlineSince) recordEvent(job, "offline");
  else if (row.confirmedOnline && audit?.offlineSince) recordEvent(job, "online");
  else return false;
  return true;
}

export function pendingImport(job) {
  return Boolean(job.audit?.pending && job.status === "completed" && job.resultSaved && !job.autoRepairBlocked);
}

export function auditLog(job) {
  const audit = job.audit || {};
  const lines = [];
  const add = (label, at) => {
    if (Number.isFinite(Date.parse(at))) lines.push(`${new Date(at).toLocaleString("zh-CN", { hour12: false })}  ${label}`);
  };
  add("首次检测到 Magpie 掉线", audit.firstOfflineAt);
  add("首次记录账号受限", audit.firstRestrictedAt || job.autoRepairBlockedAt);
  add("上次登录成功", audit.lastLoginAt);
  add("上次核实导入 Magpie", audit.lastImportAt);
  if (audit.lastFailure) add(`最近异常：${labels[audit.lastFailure.event]}`, audit.lastFailure.at);
  if (audit.history?.length) {
    lines.push("", "最近事件（新到旧）");
    for (const { event, at } of [...audit.history].reverse()) if (Object.hasOwn(labels, event)) add(labels[event], at);
  }
  return lines.length ? `[账号历史]\n${lines.join("\n")}\n\n[本次运行日志]\n` : "";
}
