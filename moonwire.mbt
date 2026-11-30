///|
/// Protocol identification prologue defined by WireGuard specification §5.4.
pub const WG_CONSTRUCTION : String = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"

///|
/// WireGuard protocol identifier mixed into the initial Noise hash state.
pub const WG_IDENTIFIER : String = "WireGuard v1 zx2c4 Jason@zx2c4.com"

///|
/// Library semantic version string.
pub fn version() -> String {
  "0.1.0"
}
