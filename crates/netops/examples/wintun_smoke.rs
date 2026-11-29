//! 冒烟测试：真实创建 wintun 网卡、配地址、加/删路由、设置 DNS，最后回滚。
//! 需要管理员权限运行。
use happyworking_vpn_netops::{NetworkBackend, NetworkOperation, WindowsNetworkBackend};

fn main() {
    let mut backend = WindowsNetworkBackend::new();
    let ops = [
        NetworkOperation::CreateTun {
            name: "omvpn-smoke".to_owned(),
        },
        NetworkOperation::SetAddress {
            interface: "omvpn-smoke".to_owned(),
            address: "10.253.253.2".parse().unwrap(),
            prefix: 24,
        },
        NetworkOperation::AddRoute {
            network: "198.51.100.0".parse().unwrap(),
            prefix: 24,
            interface: "omvpn-smoke".to_owned(),
            gateway: None,
        },
        NetworkOperation::SetDns {
            interface: "omvpn-smoke".to_owned(),
            servers: vec!["223.5.5.5".parse().unwrap()],
        },
    ];
    let mut applied = Vec::new();
    for op in &ops {
        match backend.apply(op) {
            Ok(()) => {
                println!("OK   apply: {op:?}");
                applied.push(op.clone());
            }
            Err(e) => {
                println!("FAIL apply: {op:?} -> {e}");
                break;
            }
        }
    }
    // 会话存活检查
    if backend.take_session().is_some() {
        println!("OK   session: taken");
    } else {
        println!("FAIL session: take_session returned None");
    }
    for op in applied.iter().rev() {
        match backend.rollback(op) {
            Ok(()) => println!("OK   rollback: {op:?}"),
            Err(e) => println!("FAIL rollback: {op:?} -> {e}"),
        }
    }
    println!("SMOKE_DONE");
}
