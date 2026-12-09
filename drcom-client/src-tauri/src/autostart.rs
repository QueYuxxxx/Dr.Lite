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

pub fn is_autostart_enabled() -> bool {
    let subkey = to_wide(RUN_SUBKEY);
    let val_name = to_wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return false;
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
    unsafe { RegCloseKey(hkey) };
    qrc == ERROR_SUCCESS && data_type == REG_SZ && data_len > 0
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
        let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {e}"))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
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
