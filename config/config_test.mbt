///|
test "wg-quick config parser and static topology auditor detect real-world misconfigurations" {
  let iface_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let peer1_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let peer2_priv = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let psk = @crypto.from_hex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
  )

  let iface_priv_b64 = @crypto.to_base64(iface_priv)
  let peer1_pub_b64 = @crypto.to_base64(@crypto.x25519_public_key(peer1_priv))
  let peer2_pub_b64 = @crypto.to_base64(@crypto.x25519_public_key(peer2_priv))
  let psk_b64 = @crypto.to_base64(psk)

  let conf_text =
    $|[Interface]
    $|PrivateKey = \{iface_priv_b64}
    $|Address = 10.20.0.1/24, fd00:20::1/64
    $|ListenPort = 51820
    $|PostUp = iptables -A FORWARD -i wg0 -j ACCEPT
    $|
    $|# Gateway peer
    $|[Peer]
    $|PublicKey = \{peer1_pub_b64}
    $|PresharedKey = \{psk_b64}
    $|AllowedIPs = 10.20.0.0/16, 10.20.1.5/24
    $|Endpoint = 203.0.113.10:51820
    $|PersistentKeepalive = 25
    $|
    $|# Colliding peer claiming identical 10.20.1.0/24
    $|[Peer]
    $|PublicKey = \{peer2_pub_b64}
    $|AllowedIPs = 10.20.1.0/24
    $|
  let cfg = @config.parse_wg_config(conf_text)
  assert_eq(cfg.peers.length(), 2)
  assert_eq(cfg.iface.listen_port, Some(51820))
  assert_eq(cfg.peers[0].persistent_keepalive, Some(25))

  let report = @config.audit_wg_config(cfg)
  assert_true(report.has_errors())
  let mut saw_exact_conflict = false
  let mut saw_host_bits = false
  let mut saw_hook = false
  for f in report.findings {
    if f.code == "EXACT_ROUTE_CONFLICT" {
      saw_exact_conflict = true
    }
    if f.code == "NON_CANONICAL_ALLOWED_IP" {
      saw_host_bits = true
    }
    if f.code == "SHELL_HOOK_PRESENT" {
      saw_hook = true
    }
  }
  assert_true(saw_exact_conflict)
  assert_true(saw_host_bits)
  assert_true(saw_hook)
}
