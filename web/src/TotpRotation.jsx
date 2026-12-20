import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  ClipboardCopy,
  Clock3,
  ExternalLink,
  KeyRound,
  LoaderCircle,
  PauseCircle,
  Play,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";

function phaseIcon(phase) {
  if (phase === "completed") return <CheckCircle2 size={15} aria-hidden="true" />;
  if (phase === "canceled") return <Ban size={15} aria-hidden="true" />;
  if (phase === "official_changed_local_pending" || phase === "official_unknown") {
    return <AlertTriangle size={15} aria-hidden="true" />;
  }
  if (phase === "safety_blocked" || phase === "needs_owner_verification") {
    return <PauseCircle size={15} aria-hidden="true" />;
  }
  if (phase === "in_progress" || phase === "pending_verification") {
    return <Clock3 size={15} aria-hidden="true" />;
  }
  return <KeyRound size={15} aria-hidden="true" />;
}

export function rotationButtonLabel(rotation) {
  const phase = rotation?.phase || "idle";
  if (phase === "official_changed_local_pending") return "2FA 本地待更新";
  if (phase === "official_unknown") return "2FA 结果待核实";
  if (phase === "pending_verification") return "2FA 待核实";
  if (phase === "needs_owner_verification") return "2FA 待本人验证";
  if (phase === "safety_blocked") return "2FA 需确认备用方式";
  if (phase === "in_progress") return "正在更换 2FA";
  return "更换已有 2FA";
}

export function TotpRotationInlineStatus({ rotation, onOpen }) {
  if (!rotation || rotation.phase === "idle") return null;
  const label = rotation.phaseLabel || "待核实";
  const needsAttention = rotation.ownerActionRequired || rotation.oldSecretBlocked;
  return (
    <div
      className={`rotation-inline-status phase-${rotation.phase}${needsAttention ? " needs-attention" : ""}`}
      role="status"
      aria-live="polite"
    >
      <span className="rotation-inline-text">
        {phaseIcon(rotation.phase)}
        <strong>更换已有 2FA：{label}</strong>
        <span>（官方：{rotation.officialStatusLabel}；本地：{rotation.localStatusLabel}）</span>
      </span>
      <button
        type="button"
        className="text-action rotation-inline-open"
        onClick={onOpen}
        aria-label={`查看 ${rotation.maskedEmail} 的 2FA 更换进度：${label}`}
      >
        查看进度
      </button>
    </div>
  );
}

export function TotpRotationDialog({ job, token, apiFetch, accountProxyUrl = "", onClose, onUpdated }) {
  const titleId = useId();
  const descId = useId();
  const dialogRef = useRef(null);
  const confirmButtonRef = useRef(null);
  const closeButtonRef = useRef(null);
  const supportRef = useRef(null);

  const [rotation, setRotation] = useState(() => job?.totpRotation || null);
  const [hasBackupAccess, setHasBackupAccess] = useState(() => Boolean(job?.totpRotation?.hasBackupAccess));
  const [officialConfirmed, setOfficialConfirmed] = useState(() => job?.totpRotation?.officialStatus === "confirmed");
  const [oldBindingInvalidated, setOldBindingInvalidated] = useState(() => job?.totpRotation?.oldBindingInvalidated === true);
  const [newMethodVerified, setNewMethodVerified] = useState(() => job?.totpRotation?.newMethodVerified === true);
  const [newTotpSecret, setNewTotpSecret] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [notice, setNotice] = useState("");
  const [errorMessage, setErrorMessage] = useState("");
  const [copyNotice, setCopyNotice] = useState("");
  const idempotencyKeyRef = useRef(
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `rot-${Date.now()}`,
  );

  // Sync live status from App's job polling while automatic rotation is running
  useEffect(() => {
    if (job?.totpRotation) {
      applyRotation(job.totpRotation);
      if (job.totpRotation.complete) {
        setErrorMessage("");
        setNewTotpSecret("");
      }
    }
  }, [job?.totpRotation?.updatedAt, job?.totpRotation?.phase, job?.totpRotation?.complete]);

  useEffect(() => {
    let active = true;
    const prevFocus = document.activeElement;
    window.setTimeout(() => (confirmButtonRef.current || closeButtonRef.current)?.focus(), 0);

    apiFetch(token, `/api/jobs/${job.id}/rotate-2fa`)
      .then((data) => {
        if (!active || !data?.rotation) return;
        applyRotation(data.rotation);
      })
      .catch((err) => {
        if (active) setErrorMessage(err.message);
      });

    function onKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) return;
      const focusables = dialogRef.current.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])',
      );
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => {
      active = false;
      window.removeEventListener("keydown", onKeyDown);
      if (prevFocus && typeof prevFocus.focus === "function") prevFocus.focus();
    };
  }, [job.id]);

  function applyRotation(next) {
    setRotation(next);
    if (!next) return;
    setHasBackupAccess(Boolean(next.hasBackupAccess));
    setOfficialConfirmed(next.officialStatus === "confirmed");
    setOldBindingInvalidated(next.oldBindingInvalidated === true);
    setNewMethodVerified(next.newMethodVerified === true);
  }

  const phase = rotation?.phase || "idle";
  const maskedEmail = rotation?.maskedEmail || job.email;
  const isStartMode = phase === "idle" || phase === "canceled" || phase === "completed";
  const isAutoRunning = phase === "in_progress" && ["queued", "starting", "totp_starting", "working"].includes(job.status);
  const waitingInteractiveInput = phase === "in_progress" && ["password", "email_otp", "mfa_otp"].includes(job.status);
  const isLocalPending = phase === "official_changed_local_pending";
  const showManualFallbackForm = [
    "needs_owner_verification",
    "official_unknown",
    "official_changed_local_pending",
    "pending_verification",
  ].includes(phase) || (phase === "in_progress" && !isAutoRunning && !waitingInteractiveInput);

  const headingSummary = useMemo(() => {
    if (!rotation) return "正在读取当前进度…";
    if (rotation.complete) {
      return "更换完成：旧绑定已失效、新 2FA 已激活并写入 Windows 加密存储。现在点击「导出原始信息」导出的是更新后的新密钥。";
    }
    if (isAutoRunning) {
      return job.prompt || "正在自动登录、停用旧绑定、绑定新 2FA 并加密保存，请稍候…";
    }
    if (phase === "official_changed_local_pending") {
      return "官方已更换，本地待更新。已停用旧资料自动登录与导出，请重试本地保存，不要重复更换官方密钥。";
    }
    if (phase === "official_unknown") {
      return "官方结果待核实。已暂停自动登录与导出，请先核实官方状态，不要盲目重复提交。";
    }
    if (phase === "safety_blocked") {
      return "尚未确认备用验证或恢复方式，已暂停移除唯一验证方式。";
    }
    if (phase === "needs_owner_verification") {
      return "官方要求本人验证或安全校验，已暂停且不会自动反复尝试。";
    }
    if (phase === "pending_verification") {
      return "新密钥已写入本地加密存储，但仍有官方侧核实项未确认，核实后才会显示「更换完成」。";
    }
    if (phase === "in_progress") {
      return "正在等待处理当前 2FA 更换进度。";
    }
    return "确认后，4399 会自动登录该账号、停用旧 2FA、绑定并激活新 2FA、复核旧绑定失效，并写入 Windows 加密存储。";
  }, [rotation, phase, isAutoRunning, job.prompt]);

  async function postAction(action, body = {}) {
    setSubmitting(true);
    setErrorMessage("");
    setNotice("");
    try {
      const response = await fetch(`/api/jobs/${job.id}/rotate-2fa/${action}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-console-token": token,
        },
        body: JSON.stringify(body),
      });
      const data = await response.json();
      if (data?.rotation) {
        applyRotation(data.rotation);
        onUpdated?.(data.job);
      }
      if (!response.ok) {
        setErrorMessage(data?.error || `请求失败：HTTP ${response.status}`);
        return null;
      }
      return data;
    } catch (err) {
      setErrorMessage(err.message);
      return null;
    } finally {
      setSubmitting(false);
    }
  }

  async function handleConfirmStart() {
    const freshKey = typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `rot-${Date.now()}`;
    idempotencyKeyRef.current = freshKey;
    const data = await postAction("start", {
      confirmEmail: job.email,
      confirmIntent: true,
      simplifiedConfirm: true,
      autoExecute: true,
      ...(typeof accountProxyUrl === "string" && accountProxyUrl.trim() ? { proxyUrl: accountProxyUrl.trim() } : {}),
      idempotencyKey: freshKey,
    });
    if (data?.autoExecuting) {
      setNotice("已开始自动更换 2FA，完成后会自动更新状态和本地加密存储。");
    }
  }

  async function handlePause(reason) {
    const data = await postAction("pause", { reason });
    if (data?.paused) {
      setNotice("已暂停并保留当前进度，不会自动反复尝试。");
    }
  }

  async function handleResume() {
    const data = await postAction("resume", { hasBackupAccess: true });
    if (data?.resumed) {
      setNotice("已恢复当前更换进度。");
    }
  }

  async function handleCancel() {
    const data = await postAction("cancel");
    if (data?.canceled) {
      setNewTotpSecret("");
      setNotice("已取消本次更换，账号和本地资料均未更改。");
    }
  }

  async function handleComplete(event) {
    event.preventDefault();
    const payload = isLocalPending
      ? {
          retryLocalSave: true,
          officialConfirmed: true,
          oldBindingInvalidated,
          newMethodVerified,
          newTotpSecret,
        }
      : {
          officialConfirmed,
          oldBindingInvalidated,
          newMethodVerified,
          newTotpSecret,
        };
    const data = await postAction("complete", payload);
    if (!data) return;
    if (data.localPending) {
      setNotice("官方已更换，本地待更新：已停用旧资料，请重试本地保存，不要重复更换官方密钥。");
    } else if (data.officialConfirmed === false) {
      setNotice("官方结果尚未确认，已标记「官方结果待核实」，未覆盖本地资料。");
    } else if (data.completed) {
      setNewTotpSecret("");
      setNotice("更换完成：已更新本地 Windows 加密存储，现在「导出原始信息」会导出新密钥。");
    } else if (data.saved) {
      setNewTotpSecret("");
      setNotice("本地加密存储已更新；仍有官方侧核实项未确认，暂不显示更换完成。");
    }
  }

  async function copySupportTemplate() {
    const text = rotation?.supportTemplate || "";
    try {
      await navigator.clipboard.writeText(text);
      setCopyNotice("已复制无障碍协助申请说明（不含敏感资料）。");
    } catch {
      supportRef.current?.select();
      setCopyNotice("请按 Ctrl+C 复制已选中的申请说明。");
    }
  }

  if (isStartMode && !rotation?.complete) {
    return (
      <div
        className="modal-backdrop"
        role="presentation"
        onMouseDown={(event) => {
          if (event.target === event.currentTarget) onClose();
        }}
      >
        <div
          ref={dialogRef}
          className="batch-dialog totp-rotation-dialog totp-rotation-confirm-compact"
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          aria-describedby={descId}
        >
          <div className="dialog-header">
            <div>
              <h2 id={titleId}>确认更换 2FA 密钥？</h2>
              <span>{maskedEmail} · 任务 {job.id.slice(0, 8)}</span>
            </div>
            <button
              ref={closeButtonRef}
              type="button"
              className="icon-button rotation-close-button"
              onClick={onClose}
              aria-label="关闭确认对话框"
            >
              <X size={18} aria-hidden="true" />
              <span>关闭</span>
            </button>
          </div>

          <p id={descId} className="rotation-summary">
            确定要更换 <strong>{maskedEmail}</strong> 已绑定的 2FA 密钥吗？点击确认后 4399 会自动登录、停用旧绑定、绑定并激活新密钥、复核并更新 Windows 加密存储。
          </p>
          <p className="rotation-note">
            不会登出其他设备，不影响 Magpie 或其他账号。完成后点「导出原始信息」即可拿到更新后的新密钥。
          </p>

          {errorMessage && (
            <div className="dialog-error rotation-feedback" role="alert">
              <ShieldAlert size={16} aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          <div className="rotation-actions rotation-confirm-actions">
            <button
              type="button"
              className="cancel-button rotation-btn"
              onClick={onClose}
              disabled={submitting}
            >
              取消
            </button>
            <button
              ref={confirmButtonRef}
              type="button"
              className="primary-button rotation-btn"
              onClick={handleConfirmStart}
              disabled={submitting}
            >
              {submitting ? <LoaderCircle className="spin" size={16} aria-hidden="true" /> : <ShieldCheck size={16} aria-hidden="true" />}
              确认更换
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="batch-dialog totp-rotation-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
      >
        <div className="dialog-header">
          <div>
            <h2 id={titleId}>更换已有 2FA（{isAutoRunning ? "正在自动更换" : rotation?.phaseLabel || "待核实"}）</h2>
            <span>{maskedEmail} · 任务 {job.id.slice(0, 8)}</span>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="icon-button rotation-close-button"
            onClick={onClose}
            aria-label="关闭更换已有 2FA 对话框"
          >
            <X size={18} aria-hidden="true" />
            <span>关闭</span>
          </button>
        </div>

        <p id={descId} className="rotation-summary" role="status" aria-live="polite">
          {isAutoRunning && <LoaderCircle className="spin" size={16} aria-hidden="true" style={{ verticalAlign: "text-bottom", marginRight: 6 }} />}
          {headingSummary}
        </p>

        <section className="rotation-status-grid" aria-label="官方与本地状态对照">
          <div className="rotation-status-card">
            <div className="rotation-card-label">1. 官方账号状态</div>
            <div className="rotation-card-value">
              {phaseIcon(rotation?.officialStatus === "confirmed" ? "completed" : phase)}
              <span>{rotation?.officialStatusLabel || "尚未变更"}</span>
            </div>
            <ul className="rotation-check-list">
              <li>旧绑定失效：{rotation?.oldBindingInvalidated === true ? "已确认失效" : rotation?.oldBindingInvalidated === false ? "尚未失效" : "待核实"}</li>
              <li>新验证方式：{rotation?.newMethodVerified === true ? "已确认可用" : rotation?.newMethodVerified === false ? "尚未验证" : "待核实"}</li>
            </ul>
          </div>
          <div className="rotation-status-card">
            <div className="rotation-card-label">2. 4399 本地加密资料</div>
            <div className="rotation-card-value">
              {rotation?.localStatus === "updated"
                ? <CheckCircle2 size={15} aria-hidden="true" />
                : rotation?.localStatus === "pending"
                  ? <AlertTriangle size={15} aria-hidden="true" />
                  : <ShieldCheck size={15} aria-hidden="true" />}
              <span>{rotation?.localStatusLabel || "本地未修改"}</span>
            </div>
            <ul className="rotation-check-list">
              <li>导出原始信息：{rotation?.oldSecretBlocked ? "已拦截（防导出旧密钥）" : rotation?.localStatus === "updated" ? "已更新为新密钥" : "仍为原密钥"}</li>
              <li>存储：Windows DPAPI 加密</li>
            </ul>
          </div>
        </section>

        {waitingInteractiveInput && (
          <div className="dialog-error rotation-feedback" role="alert">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>自动登录当前需要额外输入（{job.prompt}），请先关闭本框并在列表该行完成输入。</span>
          </div>
        )}
        {notice && (
          <div className="global-success rotation-feedback" role="status" aria-live="polite">
            <CheckCircle2 size={16} aria-hidden="true" />
            <span>{notice}</span>
          </div>
        )}
        {errorMessage && (
          <div className="dialog-error rotation-feedback" role="alert">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}
        {rotation?.localSaveError && (
          <div className="dialog-error rotation-feedback" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>本地加密保存失败：{rotation.localSaveError}</span>
          </div>
        )}

        {rotation?.complete && (
          <div className="rotation-actions rotation-confirm-actions">
            <button
              type="button"
              className="secondary-button rotation-btn"
              onClick={handleConfirmStart}
              disabled={submitting}
            >
              {submitting ? <LoaderCircle className="spin" size={16} aria-hidden="true" /> : <KeyRound size={16} aria-hidden="true" />}
              再次更换
            </button>
            <button
              type="button"
              className="primary-button rotation-btn"
              onClick={onClose}
            >
              完成并关闭
            </button>
          </div>
        )}

        {phase === "safety_blocked" && (
          <section className="rotation-section" aria-label="防锁死暂停处理">
            <h3>需先确认备用访问方式</h3>
            <label className="rotation-checkbox">
              <input
                type="checkbox"
                checked={hasBackupAccess}
                onChange={(event) => setHasBackupAccess(event.target.checked)}
              />
              <span>我已核实有其他可用验证或恢复方式。</span>
            </label>
            <div className="rotation-actions">
              <button type="button" className="primary-button rotation-btn" onClick={handleResume} disabled={submitting || !hasBackupAccess}>
                <Play size={16} aria-hidden="true" />
                继续更换
              </button>
              <button type="button" className="cancel-button rotation-btn" onClick={handleCancel} disabled={submitting}>
                <Ban size={16} aria-hidden="true" />
                取消更换
              </button>
            </div>
          </section>
        )}

        {phase === "needs_owner_verification" && (
          <div className="rotation-actions">
            <button type="button" className="primary-button rotation-btn" onClick={handleResume} disabled={submitting}>
              <Play size={16} aria-hidden="true" />
              已完成本人验证，继续
            </button>
            <button type="button" className="secondary-button rotation-btn" onClick={() => handlePause("official_unknown")} disabled={submitting}>
              <AlertTriangle size={16} aria-hidden="true" />
              结果待核实
            </button>
            <button type="button" className="cancel-button rotation-btn" onClick={handleCancel} disabled={submitting}>
              <Ban size={16} aria-hidden="true" />
              取消更换
            </button>
          </div>
        )}

        {showManualFallbackForm && (
          <form className="rotation-section rotation-form" onSubmit={handleComplete}>
            <h3>{isLocalPending ? "重试本地加密保存（勿重复更换官方密钥）" : "核实并保存结果"}</h3>
            {!isLocalPending && (
              <>
                <label className="rotation-checkbox">
                  <input
                    type="checkbox"
                    checked={officialConfirmed}
                    onChange={(event) => setOfficialConfirmed(event.target.checked)}
                  />
                  <span>官方侧已确认更换验证器</span>
                </label>
                <label className="rotation-checkbox">
                  <input
                    type="checkbox"
                    checked={oldBindingInvalidated}
                    onChange={(event) => setOldBindingInvalidated(event.target.checked)}
                  />
                  <span>泄露的旧绑定已失效</span>
                </label>
                <label className="rotation-checkbox">
                  <input
                    type="checkbox"
                    checked={newMethodVerified}
                    onChange={(event) => setNewMethodVerified(event.target.checked)}
                  />
                  <span>新的验证方式可用</span>
                </label>
              </>
            )}

            {rotation?.localStatus !== "updated" && (
              <label className="rotation-field">
                <span>新验证器 Base32 密钥（掩码输入，不写日志）</span>
                <input
                  type="password"
                  value={newTotpSecret}
                  onChange={(event) => setNewTotpSecret(event.target.value)}
                  placeholder={isLocalPending && rotation?.retryLocalSaveAvailable ? "可留空，直接重试保存已暂存密钥" : "输入官方新生成的 Base32 密钥"}
                  autoComplete="new-password"
                  spellCheck="false"
                />
              </label>
            )}

            <div className="rotation-actions">
              <button type="submit" className="primary-button rotation-btn" disabled={submitting}>
                {submitting ? <LoaderCircle className="spin" size={16} aria-hidden="true" /> : <CheckCircle2 size={16} aria-hidden="true" />}
                {isLocalPending ? "重试本地加密保存" : "保存并核实"}
              </button>
            </div>
          </form>
        )}

        <details className="rotation-details">
          <summary>官方安全设置入口与免扫码说明（仅自动步骤异常时使用）</summary>
          <div className="rotation-links" style={{ marginTop: 10 }}>
            {(rotation?.officialLinks || []).map((link) => (
              <a
                key={link.id}
                className="secondary-button rotation-link-btn"
                href={link.url}
                target="_blank"
                rel="noopener noreferrer"
              >
                <ExternalLink size={15} aria-hidden="true" />
                <span>{link.label}</span>
              </a>
            ))}
          </div>
          <ol className="rotation-steps rotation-owner-steps">
            {(rotation?.minimalOwnerActions || []).map((item) => (
              <li key={item.step}>
                <strong>{item.action}</strong>
                <span>{item.alternative}</span>
              </li>
            ))}
          </ol>
        </details>

        <details className="rotation-details">
          <summary>需要联系官方支持？展开无障碍协助申请说明（不含敏感资料）</summary>
          <textarea
            ref={supportRef}
            readOnly
            aria-label="无障碍协助申请说明"
            value={rotation?.supportTemplate || ""}
            rows={10}
          />
          <div className="rotation-actions">
            <button type="button" className="secondary-button rotation-btn" onClick={copySupportTemplate}>
              <ClipboardCopy size={15} aria-hidden="true" />
              复制申请说明
            </button>
            {copyNotice && <span role="status" className="rotation-note">{copyNotice}</span>}
          </div>
        </details>

        {Boolean(rotation?.history?.length) && (
          <details className="rotation-details">
            <summary>查看脱敏操作记录（共 {rotation.history.length} 条）</summary>
            <ul className="rotation-history-list">
              {[...rotation.history].reverse().map((entry, index) => (
                <li key={`${entry.at}-${index}`}>
                  <time dateTime={entry.at}>{entry.at ? new Date(entry.at).toLocaleString("zh-CN", { hour12: false }) : "-"}</time>
                  <span>{entry.phase} / {entry.result}{entry.errorCategory ? `（${entry.errorCategory}）` : ""}</span>
                  {entry.note && <small>{entry.note}</small>}
                </li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </div>
  );
}
