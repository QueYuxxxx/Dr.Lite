use crate::protocol::AuthMode;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub username: String,
    pub encrypted_password: String,
    pub server_ip: String,
    pub auto_login: bool,
    pub auto_reconnect: bool,
    /// Whether IPv6 dual-stack authentication is enabled (true by default).
    pub ipv6_enabled: bool,
    pub auth_mode: AuthMode,
    pub selected_adapter: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            username: String::new(),
            encrypted_password: String::new(),
            server_ip: "192.168.255.249".to_string(),
            auto_login: true,
            auto_reconnect: true,
            ipv6_enabled: true,
            auth_mode: AuthMode::Wireless,
            selected_adapter: None,
        }
    }
}

pub fn default_config_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("DrLite").join("config.json")
}

pub fn default_log_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("DrLite").join("drlite.log")
}

fn legacy_config_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("XSYU-DrCom").join("config.json")
}

pub fn load_config(path: &Path) -> AppConfig {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => {
            let legacy = legacy_config_path();
            match fs::read_to_string(&legacy) {
                Ok(s) => s,
                Err(_) => return AppConfig::default(),
            }
        }
    };
    let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    serde_json::from_str(clean).unwrap_or_default()
}

pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;
    // Write UTF-8 without BOM
    fs::write(path, json.as_bytes()).map_err(|e| format!("写入配置失败: {e}"))?;
    Ok(())
}

/// Encrypt a UTF-8 secret using Windows DPAPI (current user scope) and encode as Base64.
pub fn encrypt_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let mut data = plaintext.as_bytes().to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("DPAPI 加密失败".to_string());
    }

    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encoded = B64.encode(slice);
    unsafe {
        LocalFree(out_blob.pbData as HLOCAL);
    }
    Ok(encoded)
}

/// Decrypt a Base64-encoded Windows DPAPI secret.
pub fn decrypt_secret(encoded: &str) -> Result<String, String> {
    if encoded.is_empty() {
        return Ok(String::new());
    }
    let mut cipher = B64
        .decode(encoded)
        .map_err(|e| format!("Base64 解码失败: {e}"))?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("DPAPI 解密失败".to_string());
    }

    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let text = String::from_utf8(slice.to_vec()).map_err(|e| format!("UTF-8 解码失败: {e}"))?;
    unsafe {
        LocalFree(out_blob.pbData as HLOCAL);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_handles_unicode_and_symbols() {
        let secret = "Passw0rd!@#中文测试";
        let enc = encrypt_secret(secret).unwrap();
        assert!(!enc.is_empty());
        assert_ne!(enc, secret);
        let dec = decrypt_secret(&enc).unwrap();
        assert_eq!(dec, secret);
    }

    #[test]
    fn config_save_has_no_utf8_bom() {
        let dir = std::env::temp_dir().join(format!("drlite-test-cfg-{}", std::process::id()));
        let path = dir.join("config.json");
        let cfg = AppConfig {
            username: "202600000001".to_string(),
            encrypted_password: "abc".to_string(),
            ..Default::default()
        };
        save_config(&path, &cfg).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.starts_with(&[0xef, 0xbb, 0xbf]), "must not write UTF-8 BOM");
        let loaded = load_config(&path);
        assert_eq!(loaded.username, "202600000001");
        let _ = fs::remove_dir_all(&dir);
    }
}
