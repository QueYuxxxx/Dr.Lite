#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    drcom_client_lib::run()
}
