# Dr.Lite

> 基于 Dr.COM 优化的轻量校园网客户端（by QueYuuuu）

**Dr.Lite** 是使用 **Rust + Tauri v2** 编写的原生 Windows 校园网登录客户端，针对西安石油大学（XSYU）校园网有线与无线双场景优化，**普通用户权限即可运行，无需管理员权限**。

## 核心特性

- **有线原生认证（Dr.COM `0x` 协议）**
  - 原生支持 **IPv4 + IPv6 双栈**认证（UDP/61440，自动获取校园 AC 下发的 IPv6 地址并完成双栈放行）。
  - 物理网卡直发（`IP_UNICAST_IF`），绕过代理 TUN / VPN 虚拟网卡劫持；心跳具备连续失败容错。
  - 真实 `06 01` 注销下线与 `0xff` + `0x07` 双心跳保活。
  - 断网自动重连前自动刷新网卡最新 IPv4 / IPv6 / MAC；密码错误等服务器拒绝场景自动止损停止重连。
- **无线门户认证（`XSYU_WLAN` ePortal）**
  - 自动检测并尝试开启被关闭的 Windows Wi-Fi 开关（WinRT Radio API，无需管理员权限）。
  - 自动连接 `XSYU_WLAN` 并等待 DHCP 分配地址后提交门户认证；若设备已在线则直接识别绿灯在线。
  - 后台定时真实外网连通性巡检与断线自动重连；无线状态下支持一键**停止保活**。
- **安全与体验**
  - 密码通过 **Windows DPAPI** 绑定本机当前用户加密保存于 `%APPDATA%\DrLite\config.json`，单文件 `.exe` 不包含任何账号密码。
  - 单实例防双开（重复双击自动唤醒已有托盘窗口），支持休眠唤醒秒级检测与重连。
  - 多源真实 HTTP 外网连通性探测（不依赖心跳假在线，降低单点误判）。
  - 支持联网自动检查更新（国内直连源 + CDN + GitHub 多层兜底）与设置页手动检查更新。
  - 4 态动态托盘状态灯（在线绿 / 认证重连黄 / 冲突错误红 / 离线灰），托盘菜单直连后端控制。
  - 支持 **跟随系统 / 深色 / 浅色** 三档外观主题、开机自启（HKCU 路径自动同步，无需 UAC）、一键导出脱敏诊断报告。

## 下载与使用

1. 前往本仓库 **Releases** 页面下载最新的 `DrLite-v*.exe`（单文件绿色运行，无需安装）。
2. 双击运行后进入「账号与设置」填写学号与密码，选择 **无线** 或 **有线** 模式并点击 **立即登录**。

## 本地开发与构建

前置环境：Node.js、Rust (`stable-x86_64-pc-windows-msvc`)、Microsoft Edge WebView2。

```powershell
cd drcom-client
npm install
npx tauri dev
```

打包独立可执行文件：

```powershell
cd drcom-client
npx tauri build --no-bundle
```

## 致谢与参考

本项目在协议研究与实现过程中参考了以下开源项目，特此致谢：

- [muzhiyun/xsyudogcom](https://github.com/muzhiyun/xsyudogcom) — 西安石油大学 Dr.COM 相关脚本与协议资料
- [drcom-generic](https://github.com/drcoms/drcom-generic) — Dr.COM 通用开源协议研究项目

> 本工具采用 Rust 从零独立实现，仅供本校同学学习交流与正常接入校园网使用。

