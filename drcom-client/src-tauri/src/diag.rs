use crate::netcheck::{list_active_adapters, ProbeResult};
use chrono::Local;
use std::fs;
use std::path::PathBuf;

pub fn export_diagnostic_report(
    app_version: &str,
    status_label: &str,
    active_mode: Option<&str>,
    server_ip: &str,
    last_probe: Option<&ProbeResult>,
    logs: &[String],
) -> Result<PathBuf, String> {
    let now = Local::now();
    let desktop = dirs::desktop_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    let filename = format!("Dr.Lite-诊断报告-{}.txt", now.format("%Y%m%d-%H%M%S"));
    let path = desktop.join(filename);

    let mut out = String::new();
    out.push_str("=== Dr.Lite 诊断报告 ===\n");
    out.push_str(&format!("生成时间: {}\n", now.format("%Y-%m-%d %H:%M:%S")));
    out.push_str(&format!("客户端版本: {app_version}\n"));
    out.push_str(&format!("当前状态: {status_label}\n"));
    out.push_str(&format!("当前模式: {}\n", active_mode.unwrap_or("未连接")));
    if active_mode.is_some_and(|m| m.contains("无线")) {
        out.push_str(&format!("认证服务器: {server_ip}\n"));
    } else {
        out.push_str(&format!("认证服务器: {server_ip}:61440\n"));
    }
    if let Some(p) = last_probe {
        out.push_str(&format!(
            "最近外网探测: {:?} ({}ms) - {}\n",
            p.kind,
            p.latency_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            p.detail
        ));
    } else {
        out.push_str("最近外网探测: 暂无\n");
    }

    out.push_str("\n--- Wi-Fi 接口状态 ---\n");
    let w = crate::wifi::query_wifi_status();
    if !w.available {
        out.push_str("无无线网卡或 WLAN 服务未启用\n");
    } else {
        out.push_str(&format!(
            "connected={} ssid={} state={} mac={} degraded={} transitional={} radio_off={}\n",
            w.connected,
            if w.ssid.is_empty() { "-" } else { &w.ssid },
            if w.state.is_empty() { "-" } else { &w.state },
            if w.mac.is_empty() { "-" } else { &w.mac },
            w.degraded,
            w.transitional,
            w.radio_off,
        ));
    }

    out.push_str("\n--- 活跃网卡信息 ---\n");
    for a in list_active_adapters() {
        out.push_str(&format!(
            "- {} [{}] ifType={} ifIndex={} MAC={} IPv4={} IPv6={}\n",
            a.name,
            a.description,
            a.if_type,
            a.if_index,
            a.mac,
            a.ipv4.as_deref().unwrap_or("-"),
            a.ipv6.as_deref().unwrap_or("-"),
        ));
    }

    out.push_str("\n--- 最近运行日志（已脱敏，最多 200 条）---\n");
    let start = logs.len().saturating_sub(200);
    for line in &logs[start..] {
        out.push_str(line);
        out.push('\n');
    }

    fs::write(&path, out.as_bytes()).map_err(|e| format!("写入诊断报告失败: {e}"))?;
    Ok(path)
}
