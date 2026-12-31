import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  ClientSnapshot,
  NetworkAdapterInfo,
  NetworkCheckup,
  ProbeKind,
  UiConfig,
  UpdateInfo,
} from "./types";

type Tab = "overview" | "settings" | "logs";
type ThemeMode = "system" | "dark" | "light";

function formatDuration(totalSec: number): string {
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
}

function probeBadgeInfo(kind: ProbeKind): { label: string; cls: string } {
  switch (kind) {
    case "ONLINE":
      return { label: "外网已通", cls: "online" };
    case "PORTAL":
      return { label: "门户拦截", cls: "portal" };
    case "NO_IP":
      return { label: "无有效IP", cls: "offline" };
    default:
      return { label: "外网不通", cls: "offline" };
  }
}

function classifyLogLine(line: string): string {
  if (
    line.includes("失败") ||
    line.includes("冲突") ||
    line.includes("被拒") ||
    line.includes("错误")
  ) {
    return "err";
  }
  if (
    line.includes("成功") ||
    line.includes("真实在线") ||
    line.includes("ONLINE")
  ) {
    return "ok";
  }
  if (
    line.includes("重连") ||
    line.includes("异常") ||
    line.includes("等待") ||
    line.includes("PORTAL")
  ) {
    return "warn";
  }
  return "info";
}

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem("drlite-theme");
    return saved === "dark" || saved === "light" || saved === "system"
      ? saved
      : "system";
  });
  const [showPwd, setShowPwd] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [checkup, setCheckup] = useState<NetworkCheckup | null>(null);
  const [checkingNet, setCheckingNet] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const autoCheckedRef = useRef(false);
  const toastTimer = useRef<number | null>(null);

  const [snap, setSnap] = useState<ClientSnapshot>({
    state: "DISCONNECTED",
    status_text: "未连接",
    server_ip: "192.168.255.249",
    client_ip: null,
    client_ipv6: null,
    mac: null,
    adapter_name: null,
    active_mode: null,
    online_seconds: 0,
    last_heartbeat_at: null,
    last_probe: null,
    last_error: null,
    reconnect_count: 0,
  });
  const [cfg, setCfg] = useState<UiConfig>({
    username: "",
    password: "",
    server_ip: "192.168.255.249",
    auto_login: true,
    auto_reconnect: true,
    ipv6_enabled: true,
    auth_mode: "wireless",
    selected_adapter: null,
  });
  const [adapters, setAdapters] = useState<NetworkAdapterInfo[]>([]);
  const [autostart, setAutostart] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const logRef = useRef<HTMLDivElement | null>(null);

  const activeAdapter =
    (snap.adapter_name
      ? adapters.find((a) => a.name === snap.adapter_name)
      : undefined) ??
    (cfg.selected_adapter
      ? adapters.find((a) => a.name === cfg.selected_adapter)
      : undefined) ??
    (cfg.auth_mode === "wireless"
      ? adapters.find((a) => !a.is_virtual && a.is_wifi && a.ipv4) ??
        adapters.find((a) => !a.is_virtual && a.is_wifi)
      : adapters.find((a) => !a.is_virtual && a.is_ethernet && a.ipv4) ??
        adapters.find((a) => !a.is_virtual && a.is_ethernet)) ??
    adapters.find((a) => !a.is_virtual && a.ipv4) ??
    adapters.find((a) => a.ipv4) ??
    adapters[0];

  function showToast(msg: string) {
    setToast(msg);
    if (toastTimer.current) {
      window.clearTimeout(toastTimer.current);
    }
    toastTimer.current = window.setTimeout(() => {
      setToast(null);
    }, 2400);
  }

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("drlite-theme", theme);
  }, [theme]);

  useEffect(() => {
    (async () => {
      try {
        const [st, c, lg, ad, auto] = await Promise.all([
          invoke<ClientSnapshot>("get_state"),
          invoke<UiConfig>("get_config"),
          invoke<string[]>("get_logs"),
          invoke<NetworkAdapterInfo[]>("list_adapters"),
          invoke<boolean>("get_autostart"),
        ]);
        setSnap(st);
        setCfg(c);
        setLogs(lg);
        setAdapters(ad);
        setAutostart(auto);
      } catch (e) {
        setErrorMsg(String(e));
      }
    })();

    const unlistenSnap = listen<ClientSnapshot>("state-changed", (ev) => {
      setSnap(ev.payload);
    });
    const unlistenLog = listen<string>("log-entry", (ev) => {
      setLogs((prev) => [...prev.slice(-299), ev.payload]);
    });

    return () => {
      unlistenSnap.then((f) => f());
      unlistenLog.then((f) => f());
    };
  }, []);

  useEffect(() => {
    if (snap.state !== "ONLINE" || autoCheckedRef.current) {
      return;
    }
    autoCheckedRef.current = true;
    invoke<UpdateInfo>("check_update")
      .then((info) => {
        if (info.has_update) {
          setUpdateInfo(info);
        }
      })
      .catch(() => {
        // Silent failure when offline or unreachable
      });
  }, [snap.state]);

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [logs, tab]);

  const isBusy =
    snap.state === "AUTHENTICATING" || snap.state === "PROBING";
  const isConnectedOrRetrying =
    snap.state === "ONLINE" || snap.state === "RECONNECTING" || isBusy;

  const dotClass =
    snap.state === "ONLINE"
      ? "online"
      : snap.state === "PORT_CONFLICT"
      ? "error"
      : isBusy || snap.state === "RECONNECTING"
      ? "busy"
      : "idle";

  async function handlePrimaryAction() {
    if (submitting) return;
    setErrorMsg(null);
    if (!isConnectedOrRetrying && (!cfg.username.trim() || !cfg.password)) {
      setTab("settings");
      showToast("请先填写学号和密码");
      return;
    }
    setSubmitting(true);
    try {
      if (isConnectedOrRetrying) {
        await invoke("logout");
      } else {
        await invoke("login", { cfg });
      }
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSaveSettings() {
    setErrorMsg(null);
    try {
      await invoke("save_ui_config", { cfg });
      showToast("设置已加密保存（DPAPI）");
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleAutostartChange(next: boolean) {
    setErrorMsg(null);
    try {
      await invoke("set_autostart", { enable: next });
      setAutostart(next);
      showToast(next ? "已开启开机自启" : "已关闭开机自启");
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleExportDiag() {
    setErrorMsg(null);
    try {
      const path = await invoke<string>("export_diagnostics");
      showToast(`已导出诊断报告：${path.split("\\").pop() ?? path}`);
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleNetworkCheckup() {
    if (checkingNet) return;
    setCheckingNet(true);
    setErrorMsg(null);
    try {
      const res = await invoke<NetworkCheckup>("run_network_checkup");
      setCheckup(res);
    } catch (e) {
      setErrorMsg(String(e));
    } finally {
      setCheckingNet(false);
    }
  }

  async function handleCopy(label: string, value: string | null | undefined) {
    if (!value || value === "-") return;
    try {
      await navigator.clipboard.writeText(value);
      showToast(`已复制 ${label}`);
    } catch {
      showToast("复制失败");
    }
  }

  async function handleRefreshAdapters() {
    try {
      const list = await invoke<NetworkAdapterInfo[]>("list_adapters");
      setAdapters(list);
      showToast("已刷新网卡列表");
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleCheckUpdate() {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const info = await invoke<UpdateInfo>("check_update");
      if (info.has_update) {
        setUpdateInfo(info);
        setUpdateDismissed(false);
        showToast(`发现新版本 v${info.latest_version}`);
      } else {
        showToast(`当前已是最新版本 v${info.current_version}`);
      }
    } catch (e) {
      showToast(String(e));
    } finally {
      setCheckingUpdate(false);
    }
  }

  async function handleOpenUpdateUrl() {
    if (!updateInfo?.download_url) return;
    try {
      await invoke("open_external_url", { url: updateInfo.download_url });
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleApplyUpdate() {
    if (!updateInfo?.download_url || updating) return;
    setUpdating(true);
    setErrorMsg(null);
    showToast("正在下载并校验新版本...");
    try {
      await invoke("download_and_apply_update", {
        url: updateInfo.download_url,
        expectedSha256: updateInfo.sha256 ?? null,
        latestVersion: updateInfo.latest_version,
      });
    } catch (e) {
      setErrorMsg(String(e));
      setUpdating(false);
    }
  }

  function handleCredentialKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter" && !isBusy && !submitting && !isConnectedOrRetrying) {
      e.preventDefault();
      handlePrimaryAction();
    }
  }

  const ipv4Display = snap.client_ip ?? activeAdapter?.ipv4 ?? "-";
  const macDisplay = snap.mac ?? activeAdapter?.mac ?? "-";
  const probeBadge = snap.last_probe ? probeBadgeInfo(snap.last_probe.kind) : null;
  const isWirelessActive =
    snap.active_mode?.includes("无线") ||
    (!snap.active_mode && cfg.auth_mode === "wireless");

  return (
    <div className="app">
      <div className="hero">
        <div className="hero-left">
          <div className="brand-row">
            <span className="brand">Dr.Lite</span>
            <span className="brand-sub">· 基于 Dr.COM 优化的轻量客户端</span>
          </div>
          <div className="status-row">
            <span className={`dot ${dotClass}`} />
            <span className="status-title">{snap.status_text}</span>
          </div>
          <div className="uptime">
            {snap.state === "ONLINE"
              ? `在线时长 ${formatDuration(snap.online_seconds)}${
                  snap.reconnect_count > 0
                    ? ` · 自动重连 ${snap.reconnect_count} 次`
                    : ""
                }`
              : "普通用户权限运行 · 无需管理员"}
          </div>
        </div>
        <button
          className={`btn ${isConnectedOrRetrying ? "btn-danger" : "btn-primary"}`}
          disabled={isBusy || submitting}
          onClick={handlePrimaryAction}
        >
          {isConnectedOrRetrying
            ? isWirelessActive
              ? "停止保活"
              : "注销下线"
            : "立即登录"}
        </button>
      </div>

      {(errorMsg || snap.last_error) && (
        <div className="alert">{errorMsg ?? snap.last_error}</div>
      )}

      {updateInfo?.has_update && !updateDismissed && (
        <div className="update-banner">
          <div className="update-banner-text">
            <strong>发现新版本 v{updateInfo.latest_version}</strong>
            <span>
              {updateInfo.release_notes
                ? ` · ${updateInfo.release_notes}`
                : ""}
            </span>
          </div>
          <div className="update-banner-actions">
            {updateInfo.download_url.toLowerCase().endsWith(".exe") ? (
              <>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={updating}
                  onClick={handleApplyUpdate}
                >
                  {updating ? "更新中..." : "立即更新"}
                </button>
                <button
                  className="btn btn-ghost btn-sm"
                  disabled={updating}
                  onClick={handleOpenUpdateUrl}
                >
                  浏览器
                </button>
              </>
            ) : (
              <button
                className="btn btn-primary btn-sm"
                onClick={handleOpenUpdateUrl}
              >
                前往下载
              </button>
            )}
            <button
              className="update-close"
              title="忽略本次提示"
              disabled={updating}
              onClick={() => setUpdateDismissed(true)}
            >
              ×
            </button>
          </div>
        </div>
      )}

      <div className="tabs">
        <button
          className={`tab ${tab === "overview" ? "active" : ""}`}
          onClick={() => setTab("overview")}
        >
          网络概览
        </button>
        <button
          className={`tab ${tab === "settings" ? "active" : ""}`}
          onClick={() => setTab("settings")}
        >
          账号与设置
        </button>
        <button
          className={`tab ${tab === "logs" ? "active" : ""}`}
          onClick={() => setTab("logs")}
        >
          日志与诊断
        </button>
      </div>

      {tab === "overview" && (
        <div className="panel">
          <div className="row-between">
            <strong>网络状态仪表盘</strong>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="btn btn-ghost" onClick={handleRefreshAdapters}>
                刷新网卡
              </button>
              <button
                className="btn btn-ghost"
                onClick={() => invoke("probe_now")}
              >
                立即探测
              </button>
            </div>
          </div>

          <div className="kv-grid">
            <div className="kv-item full">
              <div className="kv-label">当前活跃网卡</div>
              <div className="kv-value">
                {snap.adapter_name ?? activeAdapter?.name ?? "未检测到"}
                {activeAdapter?.is_ethernet
                  ? " (有线)"
                  : activeAdapter?.is_wifi
                  ? " (无线)"
                  : ""}
              </div>
            </div>
            <div
              className="kv-item clickable"
              onClick={() => handleCopy("IPv4", ipv4Display)}
              title="点击复制 IPv4"
            >
              <div className="kv-head">
                <span className="kv-label">本机 IPv4</span>
                <span className="copy-hint">复制</span>
              </div>
              <div className="kv-value">{ipv4Display}</div>
            </div>
            <div
              className="kv-item clickable"
              onClick={() => handleCopy("MAC", macDisplay)}
              title="点击复制 MAC"
            >
              <div className="kv-head">
                <span className="kv-label">网卡 MAC</span>
                <span className="copy-hint">复制</span>
              </div>
              <div className="kv-value">{macDisplay}</div>
            </div>
            <div className="kv-item full">
              <div className="kv-label">本机 IPv6</div>
              <div className="kv-value">
                {activeAdapter?.ipv6 ?? snap.client_ipv6 ?? "暂无全局 IPv6 地址"}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">认证方式 / AC</div>
              <div className="kv-value">
                {snap.active_mode
                  ? `${snap.active_mode} · ${snap.server_ip}`
                  : `${snap.server_ip}:61440`}
              </div>
            </div>
            <div className="kv-item">
              <div className="kv-label">最近心跳</div>
              <div className="kv-value">{snap.last_heartbeat_at ?? "-"}</div>
            </div>
            <div className="kv-item full">
              <div className="kv-label">真实外网 HTTP 探测（不依赖心跳）</div>
              {snap.last_probe && probeBadge ? (
                <div className="probe-row">
                  <span className={`probe-badge ${probeBadge.cls}`}>
                    {probeBadge.label}
                  </span>
                  <span className="kv-value" style={{ marginTop: 0 }}>
                    {snap.last_probe.detail}
                    {snap.last_probe.latency_ms != null
                      ? ` (${snap.last_probe.latency_ms} ms)`
                      : ""}
                  </span>
                </div>
              ) : (
                <div className="kv-value">点击「立即探测」或登录后自动检测</div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "settings" && (
        <div className="panel">
          <div className="field">
            <label>学号 / 账号</label>
            <input
              type="text"
              placeholder="输入校园网账号"
              value={cfg.username}
              onChange={(e) => setCfg({ ...cfg, username: e.target.value })}
              onKeyDown={handleCredentialKeyDown}
            />
          </div>
          <div className="field">
            <label>密码（Windows DPAPI 本机加密存储）</label>
            <div className="password-wrap">
              <input
                type={showPwd ? "text" : "password"}
                placeholder="输入校园网密码"
                value={cfg.password}
                onChange={(e) => setCfg({ ...cfg, password: e.target.value })}
                onKeyDown={handleCredentialKeyDown}
              />
              <button
                type="button"
                className="eye-btn"
                onClick={() => setShowPwd((v) => !v)}
              >
                {showPwd ? "隐藏" : "显示"}
              </button>
            </div>
          </div>
          <div className="field">
            <label>认证模式</label>
            <div className="segmented two">
              {(
                [
                  ["wireless", "无线"],
                  ["wired", "有线"],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={`seg-btn ${cfg.auth_mode === mode ? "active" : ""}`}
                  onClick={() => setCfg({ ...cfg, auth_mode: mode })}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="field">
            <label>认证网卡</label>
            <select
              value={cfg.selected_adapter ?? ""}
              onChange={(e) =>
                setCfg({
                  ...cfg,
                  selected_adapter: e.target.value || null,
                })
              }
            >
              <option value="">
                {cfg.auth_mode === "wireless"
                  ? "自动选择无线网卡"
                  : "自动选择有线网卡"}
              </option>
              {adapters.map((a) => (
                <option key={a.name} value={a.name}>
                  {a.name}{a.is_virtual ? " [虚拟]" : ""} ({a.ipv4 ?? "无IPv4"} / {a.mac})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>AC 服务器地址</label>
            <input
              type="text"
              value={cfg.server_ip}
              onChange={(e) => setCfg({ ...cfg, server_ip: e.target.value })}
            />
          </div>
          <div className="field">
            <label>外观主题</label>
            <div className="segmented">
              {(
                [
                  ["system", "跟随系统"],
                  ["dark", "深色"],
                  ["light", "浅色"],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={`seg-btn ${theme === mode ? "active" : ""}`}
                  onClick={() => setTheme(mode)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="switch-row">
              <div>
                <div>启动时自动登录</div>
                <div className="switch-sub">打开软件后自动完成认证</div>
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={cfg.auto_login}
                  onChange={(e) =>
                    setCfg({ ...cfg, auto_login: e.target.checked })
                  }
                />
                <span className="toggle-slider" />
              </label>
            </div>
            <div className="switch-row">
              <div>
                <div>掉线自动重连</div>
                <div className="switch-sub">基于真实 HTTP 探测，识别假在线</div>
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={cfg.auto_reconnect}
                  onChange={(e) =>
                    setCfg({ ...cfg, auto_reconnect: e.target.checked })
                  }
                />
                <span className="toggle-slider" />
              </label>
            </div>
            <div className="switch-row">
              <div>
                <div>开机自启动（最小化到托盘）</div>
                <div className="switch-sub">写入 HKCU，无需管理员权限</div>
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={autostart}
                  onChange={(e) => handleAutostartChange(e.target.checked)}
                />
                <span className="toggle-slider" />
              </label>
            </div>
            {cfg.auth_mode === "wired" && (
              <div className="switch-row">
                <div>
                  <div>IPv6 双栈认证</div>
                  <div className="switch-sub">登录时同步认证校园网 IPv6</div>
                </div>
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={cfg.ipv6_enabled}
                    onChange={(e) =>
                      setCfg({ ...cfg, ipv6_enabled: e.target.checked })
                    }
                  />
                  <span className="toggle-slider" />
                </label>
              </div>
            )}
          </div>

          <div className="settings-actions">
            <button className="btn btn-primary" onClick={handleSaveSettings}>
              保存设置
            </button>
            <button
              className="btn btn-ghost"
              disabled={checkingUpdate}
              onClick={handleCheckUpdate}
            >
              {checkingUpdate ? "检查中..." : "检查更新"}
            </button>
          </div>
        </div>
      )}

      {tab === "logs" && (
        <div className="panel">
          <div className="row-between">
            <strong>运行日志（密码已脱敏）</strong>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn btn-ghost"
                disabled={checkingNet}
                onClick={handleNetworkCheckup}
              >
                {checkingNet ? "体检中..." : "网络体检"}
              </button>
              <button
                className="btn btn-ghost"
                onClick={() => handleCopy("日志", logs.join("\n"))}
              >
                复制
              </button>
              <button
                className="btn btn-ghost"
                onClick={() => {
                  setLogs([]);
                  showToast("已清空当前日志视图");
                }}
              >
                清空
              </button>
              <button className="btn btn-ghost" onClick={handleExportDiag}>
                导出报告
              </button>
            </div>
          </div>
          {checkup && (
            <div className="checkup-card">
              <div className="checkup-head">
                <span>{checkup.summary}</span>
                <button
                  className="update-close"
                  title="关闭体检结果"
                  onClick={() => setCheckup(null)}
                >
                  ×
                </button>
              </div>
              <div className="checkup-grid">
                {checkup.items.map((item) => (
                  <div key={item.key} className="checkup-item">
                    <span className={`checkup-dot ${item.status}`} />
                    <span className="checkup-label">{item.label}</span>
                    <span className="checkup-value">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
          <div className="log-box" ref={logRef}>
            {logs.length === 0 ? (
              <div className="log-line info">
                暂无日志。点击「立即登录」或「立即探测」后将在此实时显示。
              </div>
            ) : (
              logs.map((line, idx) => (
                <div key={idx} className={`log-line ${classifyLogLine(line)}`}>
                  {line}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      <div className="footer">
        <span>Dr.Lite v1.7.3</span>
        <span>by QueYuuuu</span>
      </div>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
