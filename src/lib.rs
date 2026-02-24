pub mod codec;
pub mod crypto;
pub mod envelope;
pub mod ffi;
pub mod net;
pub mod node;
pub mod physics;
pub mod topology;

pub const DEFAULT_MAX_CT_LEN: usize = 4096;
pub const RESONANT_SIGNATURE: u8 = 0x12;

pub fn protocol_version() -> &'static str {
    "1.2.0-rs"
}
