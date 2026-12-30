use crate::netcheck::{list_active_adapters, ProbeResult};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckupItem {
    pub key: String,
    pub label: String,
    pub status: String, // "ok" | "warn" | "err"
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkCheckup {
    pub summary: String,
    pub items: Vec<CheckupItem>,
}

pub fn summarize_rtts(rtts: &[u64], total: usize) -> (Option<u64>, Option<u64>, usize) {
    let lost = total.saturating_sub(rtts.len());
    if rtts.is_empty() {
        return (None, None, lost);
    }
    let sum: u64 = rtts.iter().sum();
    let avg = sum / rtts.len() as u64;
    let min = *rtts.iter().min().unwrap_or(&avg);
    let max = *rtts.iter().max().unwrap_or(&avg);
    (Some(avg), Some(max.saturating_sub(min)), lost)
}

pub fn build_checkup_summary(
    ac_ok: bool,
    portal: bool,
    dns_status: &str,
    net_status: &str,
    ipv6_ok: bool,
) -> String {
    if !ac_ok {
        return "校园网 AC 暂不可达，请检查网线或 Wi-Fi 是否接入校园网".to_string();
    }
    if portal {
        return "检测到被认证门户拦截，请先点击「立即登录」完成认证".to_string();
    }
    if net_status == "err" {
        return "校园网内网已通，但无法访问外网，建议检查账号状态或稍后重试".to_string();
    }
    if dns_status == "err" {
        return "DNS 解析失败，可能导致网页打不开，请检查网卡 DNS 设置".to_string();
    }
    if net_status == "warn" {
        return "外网已连通，但延迟偏高或存在抖动/丢包".to_string();
    }
    if dns_status == "warn" {
        return "校园网与外网均已通畅，但 DNS 解析偏慢".to_string();
    }
    if ipv6_ok {
        return "校园网、DNS、外网与 IPv6 均正常".to_string();
    }
    "校园网、DNS 与外网均正常".to_string()
}

pub async fn run_network_checkup(server_ip: &str) -> NetworkCheckup {
    // 1. Campus AC reachability via TCP 80 / 801 (never touches UDP/61440)
    let mut ac_ms: Option<u64> = None;
    for port in [80u16, 801u16] {
        let addr = format!("{server_ip}:{port}");
        let t0 = Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await
        {
            ac_ms = Some(t0.elapsed().as_millis() as u64);
            break;
        }
    }
    let ac_ok = ac_ms.is_some();
    let ac_item = CheckupItem {
        key: "ac".to_string(),
        label: "校园网 AC".to_string(),
        status: if ac_ok { "ok" } else { "err" }.to_string(),
        value: ac_ms
            .map(|ms| format!("可达 ({ms}ms)"))
            .unwrap_or_else(|| "不可达".to_string()),
    };

    // 2. DNS resolution latency
    let t_dns = Instant::now();
    let dns_res = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host("www.baidu.com:80"),
    )
    .await;
    let (dns_status, dns_val) = match dns_res {
        Ok(Ok(mut iter)) => {
            if iter.next().is_some() {
                let ms = t_dns.elapsed().as_millis() as u64;
                if ms >= 200 {
                    ("warn", format!("偏慢 ({ms}ms)"))
                } else {
                    ("ok", format!("正常 ({ms}ms)"))
                }
            } else {
                ("err", "解析失败".to_string())
            }
        }
        _ => ("err", "解析失败".to_string()),
    };
    let dns_item = CheckupItem {
        key: "dns".to_string(),
        label: "DNS 解析".to_string(),
        status: dns_status.to_string(),
        value: dns_val,
    };

    // 3. Internet latency & jitter (3 direct no-proxy 204 probes)
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let mut rtts = Vec::with_capacity(3);
    let mut portal = false;
    for _ in 0..3 {
        let t0 = Instant::now();
        match client.get("http://connect.rom.miui.com/generate_204").send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_redirection() {
                    portal = true;
                    break;
                }
                if status.as_u16() == 204 {
                    rtts.push(t0.elapsed().as_millis() as u64);
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    let low = body.to_lowercase();
                    if low.contains("<html") || body.contains("Dr.COM") {
                        portal = true;
                        break;
                    }
                }
            }
            Err(_) => {}
        }
    }
    let (net_status, net_val) = if portal {
        ("err", "被门户拦截".to_string())
    } else {
        match summarize_rtts(&rtts, 3) {
            (None, _, _) => ("err", "无法访问外网".to_string()),
            (Some(avg), Some(jitter), lost) => {
                let mut text = format!("{avg}ms · 抖动 {jitter}ms");
                if lost > 0 {
                    text.push_str(&format!(" · 丢包 {lost}/3"));
                }
                let st = if lost > 0 || avg >= 150 || jitter >= 80 {
                    "warn"
                } else {
                    "ok"
                };
                (st, text)
            }
            (Some(avg), None, _) => ("ok", format!("{avg}ms")),
        }
    };
    let net_item = CheckupItem {
        key: "internet".to_string(),
        label: "外网延迟".to_string(),
        status: net_status.to_string(),
        value: net_val,
    };

    // 4. IPv6 reachability
    let has_v6 = list_active_adapters().iter().any(|a| a.ipv6.is_some());
    let (ipv6_status, ipv6_val, ipv6_ok) = if !has_v6 {
        ("warn", "暂无全局 IPv6".to_string(), false)
    } else {
        let target_v6 = SocketAddrV6::new(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1), 53, 0, 0);
        let t0 = Instant::now();
        match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(target_v6)).await {
            Ok(Ok(_)) => ("ok", format!("{}ms (可用)", t0.elapsed().as_millis()), true),
            _ => ("warn", "已分配但暂不可达".to_string(), false),
        }
    };
    let ipv6_item = CheckupItem {
        key: "ipv6".to_string(),
        label: "IPv6 连通".to_string(),
        status: ipv6_status.to_string(),
        value: ipv6_val,
    };

    let summary = build_checkup_summary(ac_ok, portal, dns_status, net_status, ipv6_ok);
    NetworkCheckup {
        summary,
        items: vec![ac_item, dns_item, net_item, ipv6_item],
    }
}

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
            "- {} [{}] ifType={} ifIndex={} virtual={} MAC={} IPv4={} IPv6={}\n",
            a.name,
            a.description,
            a.if_type,
            a.if_index,
            a.is_virtual,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_rtts_computes_avg_jitter_and_loss() {
        assert_eq!(summarize_rtts(&[20, 30, 40], 3), (Some(30), Some(20), 0));
        assert_eq!(summarize_rtts(&[15, 55], 3), (Some(35), Some(40), 1));
        assert_eq!(summarize_rtts(&[], 3), (None, None, 3));
    }

    #[test]
    fn checkup_summary_prioritizes_portal_ac_dns_and_jitter() {
        assert!(build_checkup_summary(false, false, "ok", "ok", false).contains("AC"));
        assert!(build_checkup_summary(true, true, "ok", "err", false).contains("门户"));
        assert!(build_checkup_summary(true, false, "err", "ok", false).contains("DNS"));
        assert!(build_checkup_summary(true, false, "ok", "warn", false).contains("抖动"));
        assert!(build_checkup_summary(true, false, "ok", "ok", true).contains("IPv6"));
    }
}
