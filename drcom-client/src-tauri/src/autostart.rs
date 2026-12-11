use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "DrLite";
const LEGACY_VALUE_NAME: &str = "XSYUDrComClient";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn expected_autostart_command() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
    Ok(format!("\"{}\" --minimized", exe.display()))
}

fn read_autostart_command() -> Option<String> {
    let subkey = to_wide(RUN_SUBKEY);
    let val_name = to_wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let mut data_type: u32 = 0;
    let mut data_len: u32 = 0;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if qrc != ERROR_SUCCESS || data_type != REG_SZ || data_len == 0 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    let word_len = (data_len as usize).div_ceil(2);
    let mut buf = vec![0u16; word_len];
    let qrc2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            buf.as_mut_ptr() as *mut u8,
            &mut data_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if qrc2 != ERROR_SUCCESS {
        return None;
    }
    let trimmed_len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..trimmed_len]))
}

fn autostart_command_matches(stored: &str, expected: &str) -> bool {
    stored.trim().eq_ignore_ascii_case(expected.trim())
}

pub fn is_autostart_enabled() -> bool {
    read_autostart_command().is_some_and(|s| !s.trim().is_empty())
}

pub fn sync_autostart_if_enabled() -> Result<bool, String> {
    let Some(stored) = read_autostart_command() else {
        return Ok(false);
    };
    if stored.trim().is_empty() {
        return Ok(false);
    }
    let expected = expected_autostart_command()?;
    if autostart_command_matches(&stored, &expected) {
        return Ok(false);
    }
    set_autostart_enabled(true)?;
    Ok(true)
}

pub fn set_autostart_enabled(enable: bool) -> Result<(), String> {
    let subkey = to_wide(RUN_SUBKEY);
    let val_name = to_wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("打开注册表自启项失败 (code={rc})"));
    }

    let result = if enable {
        let cmd = expected_autostart_command()?;
        let wide = to_wide(&cmd);
        let bytes = unsafe {
            std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2)
        };
        let s_rc = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if s_rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("写入开机自启注册表失败 (code={s_rc})"))
        }
    } else {
        let d_rc = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
        let legacy_wide = to_wide(LEGACY_VALUE_NAME);
        unsafe { RegDeleteValueW(hkey, legacy_wide.as_ptr()) };
        if d_rc == ERROR_SUCCESS || d_rc == 2 {
            // 2 = ERROR_FILE_NOT_FOUND
            Ok(())
        } else {
            Err(format!("删除开机自启注册表失败 (code={d_rc})"))
        }
    };

    unsafe { RegCloseKey(hkey) };
    result
}

#[cfg(test)]
mod tests {
    use super::autostart_command_matches;

    #[test]
    fn autostart_command_comparison_handles_case_and_version_upgrade() {
        let expected = r#""D:\Apps\DrLite-v1.5.6.exe" --minimized"#;
        assert!(autostart_command_matches(expected, expected));
        assert!(autostart_command_matches(
            r#"  "d:\apps\drlite-v1.5.6.exe" --minimized  "#,
            expected
        ));
        assert!(!autostart_command_matches(
            r#""D:\Apps\DrLite-v1.5.5.exe" --minimized"#,
            expected
        ));
    }
}
