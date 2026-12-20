import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Filter, RefreshCw, Send } from "lucide-react";

const states = {
  offline: "授权已失效", unconfirmed: "掉线，原因待核实", network: "网络异常，暂勿重登",
  unknown: "套餐待核实", workspace: "原工作区待核实",
  downgraded: "当前为免费版", review: "套餐变化，待核实", quota: "额度已用尽",
};
const filters = [
  ["offline", "全部掉线", (row) => row.offline],
  ["relogin", "掉线可重登", (row) => row.state === "offline" && !row.blocked && !row.multiple],
  ["review", "异常或订阅待查", (row) => ["unknown", "unconfirmed", "network", "workspace", "downgraded", "review", "free"].includes(row.state) || row.astra?.outcome === "工作区不可用"],
  ["astra", "Astra 最近异常", (row) => row.astra && row.astra.outcome !== "成功"],
  ["quota", "额度已用尽", (row) => row.state === "quota"],
];
const plans = { plus: "Plus", team: "Team", pro: "Pro", free: "Free", business: "Business", go: "Go", enterprise: "Enterprise", edu: "Edu" };
const clock = (time) => new Date(time).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });

export function useMagpie(token, apiFetch, importing, heldKey) {
  const [snapshot, setSnapshot] = useState(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const sync = useCallback(async () => {
    setChecking(true);
    try {
      setSnapshot(await apiFetch(token, "/api/magpie/status", { method: "POST" }));
      setError("");
    } catch (err) {
      setError(err.message);
    } finally {
      setChecking(false);
    }
  }, [token, apiFetch]);
  useEffect(() => {
    if (!token || importing) return;
    void sync();
    const timer = window.setInterval(() => { if (!document.hidden) void sync(); }, 5 * 60_000);
    return () => window.clearInterval(timer);
  }, [token, importing, sync]);
  const index = useMemo(() => {
    const held = new Set(heldKey.split(","));
    const byEmail = new Map();
    const unmatched = [];
    for (const row of snapshot?.rows || []) {
      if (!row.matched) unmatched.push(row);
      if (!byEmail.has(row.email)) byEmail.set(row.email, []);
      byEmail.get(row.email).push(row);
    }
    const choices = filters.map(([id, label, test]) => ({
      id, label, emails: new Set(snapshot?.rows.filter((r) => r.matched && test(r) && (id !== "relogin" || !held.has(r.jobId))).map((r) => r.email)),
    }));
    const freeEmails = new Set([...byEmail].filter(([, rows]) => rows.length === 1 && rows[0].matched && rows[0].plan === "free").map(([email]) => email));
    return { byEmail, unmatched, choices, freeEmails };
  }, [snapshot, heldKey]);
  return { ...index, snapshot, checking, sync, error, filter, setFilter, emails: index.choices.find((c) => c.id === filter)?.emails };
}

export function MagpieRows({ rows, pending, restricted }) {
  return rows?.map(({ user, state, plan, previous, on, until, astra, readAt, blocked, offline, multiple }) => {
    const space = user.split(" · ").slice(1).join(" · ");
    const label = offline && (blocked || restricted || pending) ? "掉线"
      : offline && multiple ? "掉线，核对工作区" : states[state];
    const info = ["Magpie", space && space !== plans[plan] && `工作区 ${space}`, label, !on && "未启用", plans[plan],
      previous && previous !== plan && `登录时 ${plans[previous]}`,
      until && `本期至 ${new Date(until).toLocaleDateString("zh-CN")}`,
    ];
    return <div className="magpie-row" key={user} title={readAt ? `额度读取于 ${new Date(readAt).toLocaleString("zh-CN")}` : undefined}>
      <span className={states[state] ? "magpie-warning" : ""}>{info.filter(Boolean).join(" · ")}</span>
      {astra && <div>Astra {clock(astra.at)} · {astra.outcome}</div>}
    </div>;
  });
}

export function MagpieBar({ status, blockedCount, pendingCount, reset, send, canSend, busy, result, excludeFree, toggleFree }) {
  const { snapshot, choices, unmatched, filter, setFilter, checking, sync, error } = status;
  return <div className="provider-toolbar account-group-controls magpie-bar">
    <strong className="provider-heading">Magpie</strong>
    <select aria-label="Magpie 状态筛选" disabled={Boolean(busy)} value={filter} onChange={(e) => { setFilter(e.target.value); reset(); }}>
      <option value="">全部账号</option>
      <option value="blocked">停用、暂停或删除（{blockedCount ?? "…"}）</option>
      <option value="pending">待导入 Magpie（{pendingCount ?? "…"}）</option>
      {choices.map(({ id, label, emails }) => <option value={id} key={id} disabled={!snapshot}>{label}（{snapshot ? emails.size : "…"}）</option>)}
    </select>
    <button type="button" className="secondary-button bulk-button" onClick={sync} disabled={checking || busy}>
      <RefreshCw size={15} className={checking ? "spin" : ""} />{checking ? "同步中" : "同步状态"}
    </button>
    <button type="button" className={`secondary-button bulk-button${excludeFree ? " filter-active" : ""}`}
      aria-pressed={excludeFree} onClick={toggleFree} disabled={Boolean(busy)}>
      <Filter size={15} />排除 Free
    </button>
    <button type="button" className="secondary-button bulk-button" onClick={send} disabled={!canSend || busy || checking || !snapshot || Boolean(error)}>
      <Send size={15} />{busy === "magpie" ? "正在导入" : "导入 Magpie"}
    </button>
    {snapshot && <span>{error ? "上次结果" : "已同步"} {clock(snapshot.checkedAt)} · {choices[0].emails.size} 个本地账号掉线</span>}
    {unmatched.length > 0 && <details>
      <summary>仅在 Magpie（{unmatched.length}）</summary>
      {unmatched.map((row) => <div key={row.user}>{row.email}<MagpieRows rows={[row]} /></div>)}
    </details>}
    {error && <span className="magpie-warning" role="alert">{error}</span>}
    {snapshot && !snapshot.hasQuota && <span className="magpie-warning">套餐数据暂不可用</span>}
    {snapshot && !snapshot.hasHistory && <span>暂无今日路由记录</span>}
    <div role="status" className={result?.failed?.length || result?.error ? "magpie-warning" : ""}>
      {result && (result.error || `已核实 ${result.verified} 个账号导入后在线。${result.skippedFree ? `已跳过 ${result.skippedFree} 个 Free 账号。` : ""}${result.failed.join("；")}`)}
    </div>
  </div>;
}
