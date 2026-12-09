use encoding_rs::GB18030;
use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WifiStatus {
    pub available: bool,
    pub connected: bool,
    pub ssid: String,
    pub state: String,
    pub mac: String,
    pub degraded: bool,
    pub transitional: bool,
    pub radio_off: bool,
}

fn decode_netsh(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (decoded, _, _) = GB18030.decode(raw);
    decoded.into_owned()
}

pub fn parse_netsh_interfaces(output: &str) -> WifiStatus {
    let low = output.to_lowercase();
    if low.contains("没有无线接口") || low.contains("no wireless interface") {
        return WifiStatus::default();
    }

    let denied = [
        "错误 5",
        "需要提升",
        "access is denied",
        "requires elevation",
        "位置权限",
        "location permission",
        "elevation required",
    ]
    .iter()
    .any(|m| low.contains(m));

    if denied {
        return WifiStatus {
            available: true,
            degraded: true,
            ..Default::default()
        };
    }

    let mut st = WifiStatus::default();
    for line in output.lines() {
        let line_low = line.to_lowercase();
        if ["软件 关", "硬件 关", "software off", "hardware off"]
            .iter()
            .any(|m| line_low.contains(m))
        {
            st.available = true;
            st.radio_off = true;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let k = k_raw.trim().to_lowercase();
        let v = v_raw.trim();
        if v.is_empty() {
            continue;
        }
        if k == "ssid" {
            st.available = true;
            st.ssid = v.to_string();
        } else if k == "physical address" || k == "物理地址" {
            st.available = true;
            st.mac = v.replace(':', "-").to_uppercase();
        } else if k == "state" || k == "状态" {
            st.available = true;
            st.state = v.to_string();
            let v_low = v.to_lowercase();
            st.connected = v_low == "connected" || v_low == "已连接";
            let is_settled_disconnected =
                v_low == "disconnected" || v_low == "已断开连接" || v_low == "已断开";
            st.transitional = !is_settled_disconnected
                && [
                    "authenticat",
                    "associat",
                    "disconnecting",
                    "discovering",
                    "scanning",
                    "connecting",
                    "正在认证",
                    "正在关联",
                    "正在断开",
                    "正在连接",
                    "正在扫描",
                ]
                .iter()
                .any(|t| v_low.contains(t));
        } else if k == "name" || k == "名称" {
            st.available = true;
        }
    }

    if !st.connected && st.state.is_empty() {
        st.ssid.clear();
    }
    st
}

pub fn query_wifi_status() -> WifiStatus {
    let out = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(res) => {
            let mut txt = decode_netsh(&res.stdout);
            txt.push_str(&decode_netsh(&res.stderr));
            parse_netsh_interfaces(&txt)
        }
        Err(_) => WifiStatus::default(),
    }
}

pub fn is_radio_off_error(msg: &str) -> bool {
    let low = msg.to_lowercase();
    [
        "0x80342002",
        "0x80342001",
        "radio is off",
        "powered down",
        "无线电已关闭",
        "无线电关闭",
    ]
    .iter()
    .any(|m| low.contains(m))
}

fn try_enable_wifi_radio() -> bool {
    let script = r#"
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
Function Await($WinRtTask, $ResultType) {
  $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
  $netTask = $asTask.Invoke($null, @($WinRtTask))
  $netTask.Wait(4000) | Out-Null
  $netTask.Result
}
[Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime] | Out-Null
$null = Await ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus])
$radios = Await ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]])
$wifi = $radios | Where-Object { $_.Kind -eq 'WiFi' } | Select-Object -First 1
if ($wifi -and $wifi.State -ne 'On') {
  $res = Await ($wifi.SetStateAsync([Windows.Devices.Radios.RadioState]::On)) ([Windows.Devices.Radios.RadioAccessStatus])
  if ($res -eq 'Allowed') { exit 0 } else { exit 2 }
} elseif ($wifi) {
  exit 0
} else {
  exit 3
}
"#;
    Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_netsh_connect(ssid: &str) -> Result<(), String> {
    let name_arg = format!("name={ssid}");
    let ssid_arg = format!("ssid={ssid}");
    let out = Command::new("netsh")
        .args(["wlan", "connect", &name_arg, &ssid_arg])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 netsh wlan 失败: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = decode_netsh(&out.stdout) + &decode_netsh(&out.stderr);
        Err(msg.trim().to_string())
    }
}

pub fn connect_wifi(ssid: &str) -> Result<(), String> {
    let ssid = ssid.trim();
    if ssid.is_empty() {
        return Ok(());
    }
    let st = query_wifi_status();
    if !st.available {
        return Err("本机未检测到无线网卡".to_string());
    }
    if st.transitional || (st.connected && st.ssid.eq_ignore_ascii_case(ssid)) {
        return Ok(());
    }

    let mut tried_enable = false;
    if st.radio_off {
        tried_enable = true;
        if try_enable_wifi_radio() {
            std::thread::sleep(std::time::Duration::from_millis(1500));
        } else {
            return Err("请先打开 Wi-Fi 开关".to_string());
        }
    }

    match run_netsh_connect(ssid) {
        Ok(()) => Ok(()),
        Err(msg) if is_radio_off_error(&msg) => {
            if !tried_enable && try_enable_wifi_radio() {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                match run_netsh_connect(ssid) {
                    Ok(()) => Ok(()),
                    Err(msg2) if is_radio_off_error(&msg2) => {
                        Err("请先打开 Wi-Fi 开关".to_string())
                    }
                    Err(msg2) => Err(format!("自动连接 Wi-Fi '{ssid}' 失败: {msg2}")),
                }
            } else {
                Err("请先打开 Wi-Fi 开关".to_string())
            }
        }
        Err(msg) => Err(format!("自动连接 Wi-Fi '{ssid}' 失败: {msg}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chinese_connected_wifi() {
        let sample = "\
系统上有 1 个接口:

    名称                   : WLAN
    说明                   : Intel(R) Wi-Fi 6 AX201
    物理地址               : aa:bb:cc:dd:ee:ff
    状态                   : 已连接
    SSID                   : XSYU-WLAN
";
        let st = parse_netsh_interfaces(sample);
        assert!(st.available);
        assert!(st.connected);
        assert!(!st.transitional);
        assert_eq!(st.ssid, "XSYU-WLAN");
        assert_eq!(st.mac, "AA-BB-CC-DD-EE-FF");
    }

    #[test]
    fn detects_transitional_and_disconnected_and_denied_and_no_wifi() {
        let trans = "    State : authenticating\n    SSID : XSYU\n";
        let st1 = parse_netsh_interfaces(trans);
        assert!(st1.available && st1.transitional && !st1.connected);

        let trans_disc_en = "    State : disconnecting\n";
        let st_disc_en = parse_netsh_interfaces(trans_disc_en);
        assert!(st_disc_en.available && st_disc_en.transitional && !st_disc_en.connected);

        let trans_disc_cn = "    状态 : 正在断开\n";
        let st_disc_cn = parse_netsh_interfaces(trans_disc_cn);
        assert!(st_disc_cn.available && st_disc_cn.transitional && !st_disc_cn.connected);

        let disc_en = "    Name : Wi-Fi\n    State : disconnected\n";
        let st_en = parse_netsh_interfaces(disc_en);
        assert!(st_en.available && !st_en.connected && !st_en.transitional);

        let disc_cn = "    名称 : WLAN\n    状态 : 已断开连接\n";
        let st_cn = parse_netsh_interfaces(disc_cn);
        assert!(st_cn.available && !st_cn.connected && !st_cn.transitional);

        let denied = "由于需要位置权限，此操作需要提升。\n";
        let st2 = parse_netsh_interfaces(denied);
        assert!(st2.available && st2.degraded && !st2.connected);

        let none = "系统上没有无线接口。\n";
        let st3 = parse_netsh_interfaces(none);
        assert!(!st3.available && !st3.connected);
    }

    #[test]
    fn detects_radio_off_status_and_error() {
        let cn_off = "    名称 : WLAN\n    状态 : 已断开连接\n    无线电状态 : 硬件 开\n                 软件 关\n";
        let st_cn = parse_netsh_interfaces(cn_off);
        assert!(st_cn.available && st_cn.radio_off);

        let en_off = "    Name : Wi-Fi\n    Radio status : Software Off\n";
        let st_en = parse_netsh_interfaces(en_off);
        assert!(st_en.available && st_en.radio_off);

        assert!(is_radio_off_error("连接请求失败，错误 0x80342002。"));
        assert!(!is_radio_off_error("找不到配置文件"));
    }
}
