use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_SZ,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const INTERNET_SETTINGS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

pub const ALIYUN_MANIFEST_URL: &str = "http://47.94.128.62/drlite/version.json";
pub const JSDELIVR_FASTLY_URL: &str =
    "https://fastly.jsdelivr.net/gh/QueYuxxxx/Dr.Lite@main/version.json";
pub const JSDELIVR_CDN_URL: &str =
    "https://cdn.jsdelivr.net/gh/QueYuxxxx/Dr.Lite@main/version.json";
pub const GITHUB_LATEST_API: &str =
    "https://api.github.com/repos/QueYuxxxx/Dr.Lite/releases/latest";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/QueYuxxxx/Dr.Lite/releases";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub download_url: String,
    pub release_notes: String,
    pub source: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManifestJson {
    version: String,
    #[serde(default)]
    download_url: String,
    #[serde(default)]
    github_url: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseJson {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: String,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn parse_version_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_version_tuple(current), parse_version_tuple(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

pub fn parse_wininet_proxy(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains('=') {
        let mut chosen = None;
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some(val) = part.strip_prefix("https=").or_else(|| part.strip_prefix("http=")) {
                if !val.trim().is_empty() {
                    chosen = Some(val.trim());
                    if part.starts_with("http=") {
                        break;
                    }
                }
            }
        }
        chosen?
    } else {
        trimmed
    };
    if candidate.contains("://") {
        Some(candidate.to_string())
    } else {
        Some(format!("http://{candidate}"))
    }
}

fn read_wininet_proxy() -> Option<String> {
    let subkey = to_wide(INTERNET_SETTINGS_SUBKEY);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let enable_name = to_wide("ProxyEnable");
    let mut data_type: u32 = 0;
    let mut enabled: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let q_en = unsafe {
        RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            (&mut enabled as *mut u32) as *mut u8,
            &mut len,
        )
    };
    if q_en != ERROR_SUCCESS || data_type != REG_DWORD || enabled == 0 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }

    let server_name = to_wide("ProxyServer");
    let mut srv_type: u32 = 0;
    let mut srv_len: u32 = 0;
    let q_len = unsafe {
        RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut srv_type,
            std::ptr::null_mut(),
            &mut srv_len,
        )
    };
    if q_len != ERROR_SUCCESS || srv_type != REG_SZ || srv_len == 0 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    let words = (srv_len as usize).div_ceil(2);
    let mut buf = vec![0u16; words];
    let q_srv = unsafe {
        RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut srv_type,
            buf.as_mut_ptr() as *mut u8,
            &mut srv_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if q_srv != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..end]);
    parse_wininet_proxy(&raw)
}

fn build_clients() -> (reqwest::Client, reqwest::Client) {
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(5))
        .user_agent("Dr.Lite-Updater")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut proxy_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(8))
        .user_agent("Dr.Lite-Updater");
    if let Some(proxy_url) = read_wininet_proxy() {
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            proxy_builder = proxy_builder.proxy(proxy);
        }
    }
    let proxy_client = proxy_builder
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    (direct_client, proxy_client)
}

async fn fetch_manifest(client: &reqwest::Client, url: &str) -> Result<ManifestJson, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let body = resp.text().await.map_err(|e| format!("读取响应失败: {e}"))?;
    serde_json::from_str::<ManifestJson>(&body).map_err(|e| format!("解析版本清单失败: {e}"))
}

async fn fetch_github_latest(client: &reqwest::Client) -> Result<GithubReleaseJson, String> {
    let resp = client
        .get(GITHUB_LATEST_API)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("请求 GitHub 失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub HTTP {}", resp.status().as_u16()));
    }
    let body = resp.text().await.map_err(|e| format!("读取响应失败: {e}"))?;
    serde_json::from_str::<GithubReleaseJson>(&body)
        .map_err(|e| format!("解析 GitHub Release 失败: {e}"))
}

pub async fn check_for_updates(current_version: &str) -> Result<UpdateInfo, String> {
    let (direct_client, proxy_client) = build_clients();
    let mut errors = Vec::new();

    // 1. Aliyun direct (campus network friendly, zero proxy dependency)
    match fetch_manifest(&direct_client, ALIYUN_MANIFEST_URL).await {
        Ok(m) => {
            let latest = m.version.trim().trim_start_matches(['v', 'V']).to_string();
            let download_url = if !m.download_url.trim().is_empty() {
                m.download_url
            } else if !m.github_url.trim().is_empty() {
                m.github_url
            } else {
                GITHUB_RELEASES_PAGE.to_string()
            };
            return Ok(UpdateInfo {
                current_version: current_version.to_string(),
                has_update: is_newer_version(current_version, &latest),
                latest_version: latest,
                download_url,
                release_notes: m.notes,
                source: "aliyun".to_string(),
                sha256: m.sha256.filter(|s| !s.trim().is_empty()),
            });
        }
        Err(e) => errors.push(format!("阿里云源: {e}")),
    }

    // 2. jsDelivr CDN mirrors (via WinINet proxy if enabled)
    for (name, url) in [
        ("jsdelivr-fastly", JSDELIVR_FASTLY_URL),
        ("jsdelivr-cdn", JSDELIVR_CDN_URL),
    ] {
        match fetch_manifest(&proxy_client, url).await {
            Ok(m) => {
                let latest = m.version.trim().trim_start_matches(['v', 'V']).to_string();
                let download_url = if !m.download_url.trim().is_empty() {
                    m.download_url
                } else if !m.github_url.trim().is_empty() {
                    m.github_url
                } else {
                    GITHUB_RELEASES_PAGE.to_string()
                };
                return Ok(UpdateInfo {
                    current_version: current_version.to_string(),
                    has_update: is_newer_version(current_version, &latest),
                    latest_version: latest,
                    download_url,
                    release_notes: m.notes,
                    source: name.to_string(),
                    sha256: m.sha256.filter(|s| !s.trim().is_empty()),
                });
            }
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }

    // 3. GitHub Releases API fallback
    match fetch_github_latest(&proxy_client).await {
        Ok(rel) => {
            let latest = rel.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
            let download_url = if rel.html_url.trim().is_empty() {
                GITHUB_RELEASES_PAGE.to_string()
            } else {
                rel.html_url
            };
            return Ok(UpdateInfo {
                current_version: current_version.to_string(),
                has_update: is_newer_version(current_version, &latest),
                latest_version: latest,
                download_url,
                release_notes: rel.body,
                source: "github".to_string(),
                sha256: None,
            });
        }
        Err(e) => errors.push(format!("GitHub: {e}")),
    }

    Err(format!("检查更新失败（{}）", errors.join("；")))
}

pub fn is_allowed_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    const ALLOWED_PREFIXES: &[&str] = &[
        "http://47.94.128.62/drlite/",
        "https://47.94.128.62/drlite/",
        "http://xsyutool.cn/drlite/",
        "https://xsyutool.cn/drlite/",
        "https://www.xsyutool.cn/drlite/",
        "https://github.com/QueYuxxxx/Dr.Lite",
    ];
    ALLOWED_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

pub fn open_allowed_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !is_allowed_external_url(trimmed) {
        return Err("不允许打开非受信任的更新链接".to_string());
    }
    Command::new("cmd")
        .args(["/c", "start", "", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("打开浏览器失败: {e}"))?;
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub async fn download_update_binary(
    url: &str,
    expected_sha256: Option<&str>,
    latest_version: &str,
) -> Result<std::path::PathBuf, String> {
    let trimmed = url.trim();
    if !is_allowed_external_url(trimmed) || !trimmed.to_lowercase().ends_with(".exe") {
        return Err("下载地址不是受信任的 .exe 直链，请改用浏览器打开".to_string());
    }

    let clean_ver: String = latest_version
        .trim()
        .trim_start_matches(['v', 'V'])
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if clean_ver.is_empty() {
        return Err("无效的目标版本号".to_string());
    }

    let current_exe =
        std::env::current_exe().map_err(|e| format!("获取当前程序目录失败: {e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "无法定位当前程序所在目录".to_string())?;
    let final_path = exe_dir.join(format!("DrLite-v{clean_ver}.exe"));
    let tmp_path = exe_dir.join(format!("DrLite-v{clean_ver}.exe.downloading"));

    let (direct_client, proxy_client) = build_dl_clients();
    let is_aliyun = trimmed.starts_with("http://47.94.128.62/")
        || trimmed.starts_with("https://47.94.128.62/")
        || trimmed.starts_with("http://xsyutool.cn/")
        || trimmed.starts_with("https://xsyutool.cn/")
        || trimmed.starts_with("https://www.xsyutool.cn/");

    let resp = if is_aliyun {
        match direct_client.get(trimmed).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => proxy_client
                .get(trimmed)
                .send()
                .await
                .map_err(|e| format!("下载更新包失败: {e}"))?,
        }
    } else {
        proxy_client
            .get(trimmed)
            .send()
            .await
            .map_err(|e| format!("下载更新包失败: {e}"))?
    };

    if !resp.status().is_success() {
        return Err(format!("下载更新包失败: HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取更新包数据失败: {e}"))?;
    if bytes.len() < 100_000 {
        return Err("下载的更新包大小异常，已取消更新".to_string());
    }

    if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(exp) {
            return Err("安装包 SHA256 校验失败，已取消更新".to_string());
        }
    }

    std::fs::write(&tmp_path, &bytes).map_err(|e| format!("写入临时更新包失败: {e}"))?;
    if final_path.exists() {
        let _ = std::fs::remove_file(&final_path);
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("保存新版程序失败: {e}")
    })?;
    Ok(final_path)
}

fn build_dl_clients() -> (reqwest::Client, reqwest::Client) {
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(120))
        .user_agent("Dr.Lite-Updater")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut proxy_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(120))
        .user_agent("Dr.Lite-Updater");
    if let Some(proxy_url) = read_wininet_proxy() {
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
            proxy_builder = proxy_builder.proxy(proxy);
        }
    }
    let proxy_client = proxy_builder
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    (direct_client, proxy_client)
}

pub fn launch_updated_binary(path: &std::path::Path) -> Result<(), String> {
    Command::new(path)
        .arg("--after-update")
        .spawn()
        .map_err(|e| format!("启动新版程序失败: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("1.5.6", "1.6.0"));
        assert!(is_newer_version("1.6.0", "v1.6.1"));
        assert!(is_newer_version("1.6.0", "2.0.0"));
        assert!(!is_newer_version("1.6.0", "1.6.0"));
        assert!(!is_newer_version("1.6.0", "v1.5.9"));
    }

    #[test]
    fn wininet_proxy_parsing_works() {
        assert_eq!(
            parse_wininet_proxy("127.0.0.1:7897"),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(
            parse_wininet_proxy("http=127.0.0.1:7897;https=127.0.0.1:7897"),
            Some("http://127.0.0.1:7897".to_string())
        );
        assert_eq!(parse_wininet_proxy("   "), None);
    }

    #[test]
    fn allowed_url_validation_works() {
        assert!(is_allowed_external_url(
            "http://47.94.128.62/drlite/DrLite-v1.6.0.exe"
        ));
        assert!(is_allowed_external_url(
            "https://xsyutool.cn/drlite/DrLite-v1.6.0.exe"
        ));
        assert!(is_allowed_external_url(
            "https://github.com/QueYuxxxx/Dr.Lite/releases/tag/v1.6.0"
        ));
        assert!(!is_allowed_external_url("https://evil.example.com/payload.exe"));
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
