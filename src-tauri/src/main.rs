// 发布版不附带控制台窗口（Windows GUI 子系统）。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    happyworking_vpn_app::run();
}
