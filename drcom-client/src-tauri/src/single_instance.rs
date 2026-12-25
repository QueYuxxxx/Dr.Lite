use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
};

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct SingleInstanceGuard {
    handle: HANDLE,
}

impl SingleInstanceGuard {
    pub fn acquire(mutex_name: &str) -> Option<Self> {
        Self::acquire_with_retry(mutex_name, 0)
    }

    pub fn acquire_with_retry(mutex_name: &str, max_wait_ms: u64) -> Option<Self> {
        let wide_name = to_wide(mutex_name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_wait_ms);
        loop {
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide_name.as_ptr()) };
            if handle.is_null() {
                return Some(Self {
                    handle: std::ptr::null_mut(),
                });
            }
            let last_err = unsafe { GetLastError() };
            if last_err == ERROR_ALREADY_EXISTS {
                unsafe { CloseHandle(handle) };
                if std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                wake_existing_window("Dr.Lite");
                return None;
            }
            return Some(Self { handle });
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

fn wake_existing_window(title: &str) {
    let wide_class = to_wide("Window Class");
    let wide_title = to_wide(title);
    let mut hwnd: HWND = unsafe { FindWindowW(wide_class.as_ptr(), wide_title.as_ptr()) };
    if hwnd.is_null() {
        hwnd = unsafe { FindWindowW(std::ptr::null(), wide_title.as_ptr()) };
    }
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}
