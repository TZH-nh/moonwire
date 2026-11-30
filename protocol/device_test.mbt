///|
test "Multi-peer Device Cryptokey Routing dispatches traffic and blocks cross-peer IP spoofing" {
  let hub_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let spoke1_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let spoke2_priv = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let hub_pub = @crypto.x25519_public_key(hub_priv)
  let spoke1_pub = @crypto.x25519_public_key(spoke1_priv)
  let spoke2_pub = @crypto.x25519_public_key(spoke2_priv)

  let hub = @protocol.Device::new(
    hub_priv,
    Bytes::from_array(FixedArray::make(32, b'\x01')),
    100UL,
  )
  let p1_id = hub.add_peer(spoke1_pub, [@routing.parse_cidr("10.88.1.0/24")])
  let p2_id = hub.add_peer(spoke2_pub, [@routing.parse_cidr("10.88.2.0/24")])
  assert_eq(p1_id, 0)
  assert_eq(p2_id, 1)

  let spoke1 = @protocol.Device::new(
    spoke1_priv,
    Bytes::from_array(FixedArray::make(32, b'\x02')),
    100UL,
  )
  let _ = spoke1.add_peer(hub_pub, [@routing.parse_cidr("10.88.0.0/16")])

  // Spoke1 sends legitimate packet from 10.88.1.10 -> 10.88.0.1
  let legit_pkt = @packet.build_ipv4_icmp_echo(
    0x0a58010aU, 0x0a580001U, 1, 1, b"spoke1-ok",
  )
  let (_, init_out) = spoke1.route_and_encapsulate(legit_pkt, 200UL)
  let (rx_peer, hs_act, _) = hub.receive_wire(init_out[0], 210UL)
  assert_eq(rx_peer, p1_id)
  guard hs_act is HandshakeCompleted(response_wire=Some(resp_wire)) else {
    fail("expected HandshakeResponse from hub")
  }
  let (_, _, flushed) = spoke1.receive_wire(resp_wire, 220UL)
  assert_eq(flushed.length(), 1)

  let (data_peer, data_act, _) = hub.receive_wire(flushed[0], 230UL)
  assert_eq(data_peer, p1_id)
  guard data_act is DeliverInnerPacket(inner_ip=delivered, ..) else {
    fail("expected DeliverInnerPacket")
  }
  assert_eq(delivered, legit_pkt)

  // Now Spoke1 attempts to spoof Spoke2's address (10.88.2.99 -> 10.88.0.1) inside its authenticated tunnel!
  let spoofed_pkt = @packet.build_ipv4_icmp_echo(
    0x0a580263U, 0x0a580001U, 1, 2, b"spoof-attempt",
  )
  let (_, spoof_wire) = spoke1.route_and_encapsulate(spoofed_pkt, 240UL)
  try hub.receive_wire(spoof_wire[0], 250UL) catch {
    @protocol.ProtocolError::InvalidSourceIp(addr) =>
      inspect(addr.to_text(), content="10.88.2.99")
    _ => fail("expected InvalidSourceIp")
  } noraise {
    _ => fail("expected Cryptokey Routing anti-spoofing to block packet")
  }
}
