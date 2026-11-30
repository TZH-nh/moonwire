///|
test "protocol constants and version" {
  inspect(@moonwire.version(), content="0.1.0")
  inspect(
    @moonwire.WG_CONSTRUCTION,
    content="Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
  )
  inspect(@moonwire.WG_IDENTIFIER, content="WireGuard v1 zx2c4 Jason@zx2c4.com")
}
