import React, { useState } from "react";

const STORAGE_KEY = "chatgpt-onboarding.local-account-groups-v1";
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VIEWS = [
  ["all", "总览"],
  ["grouped", "已分组"],
  ["ungrouped", "未分组"],
];

export function loadGroups() {
  try {
    const groups = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "[]");
    if (!Array.isArray(groups) || !groups.every((group) =>
      typeof group?.name === "string" && Array.isArray(group.emails) && group.emails.every((email) => typeof email === "string"),
    )) throw new Error();
    return { groups, error: "" };
  } catch {
    return { groups: [], error: "无法读取本地分组，请检查浏览器存储。" };
  }
}

export function storeGroups(groups) {
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(groups));
}

export function indexGroups(groups) {
  const result = new Map();
  for (const { name, emails } of groups) {
    for (const email of emails) result.set(email.toLowerCase(), name);
  }
  return result;
}

export function moveAccounts(groups, name, emails) {
  const requested = new Set(emails.map((email) => email.toLowerCase()));
  return groups.map((group) => {
    const remaining = group.emails.filter((email) => !requested.has(email.toLowerCase()));
    return { ...group, emails: group.name === name ? [...remaining, ...requested] : remaining };
  });
}

export default function AccountGroups({ emails, loadError, saved, groupByEmail, saveGroups, saveError }) {
  const [view, setView] = useState("all");
  const [action, setAction] = useState("");
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const { groups } = saved;
  const members = (emails ?? []).map((email) => ({ email, group: groupByEmail.get(email) }));
  const currentGroup = groups.find(({ name }) => `group:${name}` === view);
  const groupedCount = members.filter(({ group }) => group).length;
  const visible = members.filter(({ group }) => {
    if (view === "all") return true;
    if (view === "grouped") return Boolean(group);
    if (view === "ungrouped") return !group;
    return group === currentGroup?.name;
  });

  function showAction(next) {
    setAction(next);
    setDraft("");
    setError("");
  }

  function createGroup(event) {
    event.preventDefault();
    const name = draft.trim();
    if (!name) return setError("请输入分组名称。");
    if (VIEWS.some(([, label]) => label === name) || groups.some((group) => group.name === name)) {
      return setError("分组名称已存在，请换一个名称。");
    }
    if (saveGroups([...groups, { name, emails: [] }])) {
      setView(`group:${name}`);
      showAction("");
    }
  }

  function addMembers(event) {
    event.preventDefault();
    if (!currentGroup || !emails || loadError) return;
    const requested = new Set(draft.split(/\r?\n/).map((email) => email.trim().toLowerCase()).filter(Boolean));
    if (!requested.size || [...requested].some((email) => !EMAIL_PATTERN.test(email) || email.includes("----"))) {
      return setError("每行只填写一个完整邮箱地址。");
    }
    const known = new Set(emails);
    const unknownCount = [...requested].filter((email) => !known.has(email)).length;
    if (unknownCount) return setError(`有 ${unknownCount} 个邮箱不在现有账号列表中，请核对后重试。`);
    if (saveGroups(moveAccounts(groups, currentGroup.name, [...requested]))) showAction("");
  }

  function ungroup(email) {
    saveGroups(moveAccounts(groups, null, [email]));
  }

  return (
    <div className="account-groups">
      <div className="section-heading"><h2>账号分组</h2></div>
      <div className="account-group-bar">
        <search className="account-group-controls">
          <label htmlFor="account-group-view">查看</label>
          <select id="account-group-view" value={view} onChange={(event) => { setView(event.target.value); showAction(""); }}>
            {VIEWS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            {groups.map(({ name }) => <option key={name} value={`group:${name}`}>{name}</option>)}
          </select>
          <button type="button" className="secondary-button" disabled={Boolean(saved.error)} aria-expanded={action === "create"} aria-controls="account-group-create" onClick={() => showAction(action === "create" ? "" : "create")}>
            新建分组
          </button>
          {currentGroup && (
            <button type="button" className="secondary-button" disabled={!emails || Boolean(loadError)} aria-expanded={action === "add"} aria-controls="account-group-add" onClick={() => showAction(action === "add" ? "" : "add")}>
              添加现有账号
            </button>
          )}
        </search>
        {action === "create" && (
          <form id="account-group-create" className="account-group-controls" aria-label="新建分组" onSubmit={createGroup}>
            <label htmlFor="account-group-name">分组名称</label>
            <input id="account-group-name" name="name" autoFocus required maxLength={32} value={draft} onChange={(event) => { setDraft(event.target.value); setError(""); }} />
            <button className="primary-button" type="submit">创建</button>
          </form>
        )}
        {action === "add" && (
          <form id="account-group-add" className="account-group-add" aria-label="添加现有账号" onSubmit={addMembers}>
            <label htmlFor="account-group-emails">每行一个现有账号的邮箱，已分组的账号会移到当前组</label>
            <textarea id="account-group-emails" name="emails" rows={4} autoFocus required spellCheck={false} autoCapitalize="none" value={draft} onChange={(event) => { setDraft(event.target.value); setError(""); }} />
            <button className="primary-button" type="submit" disabled={Boolean(loadError)}>加入当前分组</button>
          </form>
        )}
        {(saved.error || loadError || error || saveError) && <p className="account-group-error" role="alert">{saved.error || loadError || error || saveError}</p>}
      </div>
      {!emails && !loadError && <p role="status">正在读取账号…</p>}
      {emails && (
        <>
          <p className="account-group-count" aria-live="polite">{view === "all" ? `共 ${members.length} 个账号 · 已分组 ${groupedCount} · 未分组 ${members.length - groupedCount}` : `${visible.length} 个账号`}</p>
          <div className="table-frame">
            <table className="account-group-table" aria-label="账号与分组">
              <thead><tr><th scope="col">邮箱</th><th scope="col">分组</th>{currentGroup && <th scope="col">操作</th>}</tr></thead>
              <tbody>
                {visible.length === 0 && <tr><td colSpan={currentGroup ? 3 : 2} className="account-group-count">当前视图没有账号</td></tr>}
                {visible.map(({ email, group }) => (
                  <tr key={email}>
                    <td>{email}</td><td>{group || "未分组"}</td>
                    {currentGroup && <td><button className="selection-text-button" type="button" aria-label={`将 ${email} 移至未分组`} onClick={() => ungroup(email)}>移至未分组</button></td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
