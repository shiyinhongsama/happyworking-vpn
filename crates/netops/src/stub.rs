use happyworking_vpn_core::{ErrorCode, VpnError};

use crate::transaction::{NetworkBackend, NetworkOperation};

/// 非 Linux 平台的占位后端：所有网络改动都会明确报“不支持”，
/// 避免在未实现的平台上静默失败。
pub struct UnsupportedNetworkBackend;

impl UnsupportedNetworkBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UnsupportedNetworkBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkBackend for UnsupportedNetworkBackend {
    fn apply(&mut self, _operation: &NetworkOperation) -> Result<(), VpnError> {
        Err(VpnError::new(
            ErrorCode::NetworkUnavailable,
            "当前平台暂不支持修改系统网络配置（目前仅支持 Linux）",
            &[],
        ))
    }

    fn rollback(&mut self, _operation: &NetworkOperation) -> Result<(), VpnError> {
        Ok(())
    }
}
