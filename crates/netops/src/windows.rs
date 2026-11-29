//! Windows 网络后端：TUN 设备由 wintun 驱动承载，地址 / 路由 / DNS 通过
//! netsh 落地。所有改动都记录为 NetworkOperation，断线时按事务回滚。

use std::net::Ipv4Addr;
use std::process::Command;

use happyworking_vpn_core::{ErrorCode, VpnError};

use crate::transaction::{NetworkBackend, NetworkOperation};

pub struct WindowsNetworkBackend {
    wintun: Option<wintun::Wintun>,
    adapter: Option<std::sync::Arc<wintun::Adapter>>,
    session: Option<std::sync::Arc<wintun::Session>>,
}

impl WindowsNetworkBackend {
    pub fn new() -> Self {
        Self {
            wintun: None,
            adapter: None,
            session: None,
        }
    }

    /// 取走已创建的 TUN 会话，供数据面读写 IP 包。
    pub fn take_session(&mut self) -> Option<std::sync::Arc<wintun::Session>> {
        self.session.take()
    }

    fn create_tun(&mut self, name: &str) -> Result<(), VpnError> {
        let bundled = std::env::current_exe()
            .ok()
            .map(|path| path.with_file_name("wintun.dll"));
        let wintun = match bundled {
            Some(path) if path.exists() => unsafe { wintun::load_from_path(path) },
            _ => unsafe { wintun::load() },
        }
        .map_err(|error| internal_error(format!("无法加载 wintun.dll：{error}")))?;
        let adapter = wintun::Adapter::create(&wintun, name, "HappyWorking VPN", None).map_err(
            |error| {
                let text = error.to_string();
                if text.contains("5") || text.to_lowercase().contains("access") {
                    network_error("创建虚拟网卡被拒绝：请以管理员身份运行 HappyWorking VPN")
                } else {
                    network_error(format!("创建虚拟网卡失败：{text}"))
                }
            },
        )?;
        let session = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|error| network_error(format!("启动 TUN 会话失败：{error}")))?;
        self.wintun = Some(wintun);
        self.adapter = Some(adapter);
        self.session = Some(std::sync::Arc::new(session));
        Ok(())
    }

    fn drop_tun(&mut self) {
        self.session = None;
        // Adapter 的 Drop 会通知驱动删除这块虚拟网卡。
        self.adapter = None;
        self.wintun = None;
    }
}

impl Default for WindowsNetworkBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkBackend for WindowsNetworkBackend {
    fn apply(&mut self, operation: &NetworkOperation) -> Result<(), VpnError> {
        match operation {
            NetworkOperation::CreateTun { name } => self.create_tun(name),
            NetworkOperation::SetAddress {
                interface,
                address,
                prefix,
            } => netsh(&[
                "interface".into(),
                "ipv4".into(),
                "set".into(),
                "address".into(),
                format!("name={interface}"),
                "static".into(),
                address.to_string(),
                prefix_mask(*prefix).to_string(),
            ]),
            NetworkOperation::AddRoute {
                network,
                prefix,
                interface,
                gateway,
            } => {
                let mut args = route_args("add", network, *prefix, interface, true);
                if let Some(gateway) = gateway {
                    args.push(format!("nexthop={gateway}"));
                }
                netsh(&args)
            }
            NetworkOperation::RemoveRoute {
                network,
                prefix,
                interface,
                gateway,
            } => {
                let mut args = route_args("delete", network, *prefix, interface, false);
                if let Some(gateway) = gateway {
                    args.push(format!("nexthop={gateway}"));
                }
                netsh(&args)
            }
            NetworkOperation::SetDns { interface, servers } => set_dns(interface, servers),
        }
    }

    fn rollback(&mut self, operation: &NetworkOperation) -> Result<(), VpnError> {
        match operation {
            NetworkOperation::CreateTun { .. } => {
                self.drop_tun();
                Ok(())
            }
            NetworkOperation::AddRoute {
                network,
                prefix,
                interface,
                gateway,
            } => {
                let mut args = route_args("delete", network, *prefix, interface, false);
                if let Some(gateway) = gateway {
                    args.push(format!("nexthop={gateway}"));
                }
                netsh(&args)
            }
            NetworkOperation::RemoveRoute {
                network,
                prefix,
                interface,
                gateway,
            } => {
                let mut args = route_args("add", network, *prefix, interface, true);
                if let Some(gateway) = gateway {
                    args.push(format!("nexthop={gateway}"));
                }
                netsh(&args)
            }
            NetworkOperation::SetAddress { .. } => Ok(()),
            NetworkOperation::SetDns { interface, .. } => netsh(&[
                "interface".into(),
                "ipv4".into(),
                "set".into(),
                "dnsservers".into(),
                format!("name={interface}"),
                "dhcp".into(),
            ]),
        }
    }
}

fn route_args(
    verb: &str,
    network: &Ipv4Addr,
    prefix: u8,
    interface: &str,
    prefer_vpn: bool,
) -> Vec<String> {
    let mut args = vec![
        "interface".to_owned(),
        "ipv4".to_owned(),
        verb.to_owned(),
        "route".to_owned(),
        format!("prefix={network}/{prefix}"),
        format!("interface=\"{interface}\""),
    ];
    if prefer_vpn {
        // 让 VPN 路由优先于物理网卡的自动度量。
        args.push("metric=1".to_owned());
    }
    args
}

fn set_dns(interface: &str, servers: &[Ipv4Addr]) -> Result<(), VpnError> {
    let Some(first) = servers.first() else {
        return Ok(());
    };
    netsh(&[
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name=\"{interface}\""),
        "static".into(),
        first.to_string(),
        "primary".into(),
    ])?;
    for (index, server) in servers.iter().enumerate().skip(1) {
        netsh(&[
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "dnsservers".into(),
            format!("\"{interface}\""),
            server.to_string(),
            format!("index={}", index + 1),
        ])?;
    }
    Ok(())
}

fn prefix_mask(prefix: u8) -> Ipv4Addr {
    let prefix = prefix.min(32);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(mask)
}

fn netsh(args: &[String]) -> Result<(), VpnError> {
    use std::os::windows::process::CommandExt;
    // 不弹控制台窗口。
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(io_error)?;
    if output.status.success() {
        return Ok(());
    }
    let details = String::from_utf8_lossy(&output.stderr);
    let details = if details.trim().is_empty() {
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        details.into_owned()
    };
    Err(network_error(format!(
        "netsh {} 失败：{}",
        args.get(2).map(String::as_str).unwrap_or(""),
        details.trim()
    )))
}

fn io_error(error: std::io::Error) -> VpnError {
    VpnError::new(ErrorCode::NetworkUnavailable, error.to_string(), &[])
}

fn network_error(message: impl Into<String>) -> VpnError {
    VpnError::new(ErrorCode::NetworkUnavailable, message, &[])
}

fn internal_error(message: impl Into<String>) -> VpnError {
    VpnError::new(ErrorCode::InternalError, message, &[])
}
