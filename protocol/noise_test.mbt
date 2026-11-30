///|
test "Noise_IKpsk2 matches independent OpenSSL 3.0.16 byte-for-byte transcript" {
  let (c0, h0) = @protocol.initial_noise_state()
  inspect(
    @crypto.to_hex(c0),
    content="60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36",
  )
  inspect(
    @crypto.to_hex(h0),
    content="2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3",
  )

  let init_static_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let resp_static_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let init_eph_priv = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let resp_eph_priv = @crypto.from_hex(
    "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
  )
  let psk = @crypto.from_hex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
  )

  let resp_static_pub = @crypto.x25519_public_key(resp_static_priv)
  let ts = @protocol.Tai64n::from_unix(1700000000UL, 123456789U)

  let (init_msg, init_hs) = @protocol.create_handshake_initiation(
    init_static_priv,
    resp_static_pub,
    init_eph_priv,
    0x11223344U,
    ts,
    preshared_key=psk,
  )
  inspect(
    @crypto.to_hex(init_msg.encrypted_static),
    content="71a66369dfc97cf4adf540f6fd89c140fae1564aa73046053b5dcd1c3bf424019a4a45755ce4ad3f9ce84f18a21f571e",
  )
  inspect(
    @crypto.to_hex(init_msg.encrypted_timestamp),
    content="1b3e0a7437430c0ead9f78e4063ef0f4b94e8240022ede002543f36a",
  )

  // Wire encode -> parse -> responder consume
  let init_wire = init_msg.encode()
  guard @packet.parse_wire_packet(init_wire, strict_reserved=true)
    is Initiation(parsed_init) else {
    fail("expected Initiation packet")
  }
  let consumed = @protocol.consume_handshake_initiation(
    parsed_init, resp_static_priv,
  )
  assert_eq(consumed.timestamp, ts)
  assert_eq(
    consumed.initiator_static_public,
    @crypto.x25519_public_key(init_static_priv),
  )

  let (resp_msg, resp_keys) = @protocol.create_handshake_response(
    consumed,
    resp_eph_priv,
    0x55667788U,
    preshared_key=psk,
  )
  inspect(
    @crypto.to_hex(resp_msg.encrypted_nothing),
    content="ccfa4e1886035c4502e92aa15b97672d",
  )

  let resp_wire = resp_msg.encode()
  guard @packet.parse_wire_packet(resp_wire, strict_reserved=true)
    is Response(parsed_resp) else {
    fail("expected Response packet")
  }
  let init_keys = @protocol.consume_handshake_response(init_hs, parsed_resp)

  assert_eq(init_keys.send_key, resp_keys.recv_key)
  assert_eq(init_keys.recv_key, resp_keys.send_key)
  inspect(
    @crypto.to_hex(init_keys.send_key),
    content="8531fb69b78a3a0c8965718b299ca33231c64dbe2fc62ac8e221e2caf9a188c3",
  )
  inspect(
    @crypto.to_hex(resp_keys.send_key),
    content="23922eb578072c50b07315283b864f3403c7fa2b5f1be59e6dea58a4a9085328",
  )

  // End-to-end transport data (ICMP Echo Request + Reply + Keepalive)
  let echo_req = @packet.build_ipv4_icmp_echo(
    0x0a000001U, 0x0a000002U, 0xbeef, 1, b"moonwire-mvp",
  )
  let data_pkt = @protocol.seal_transport_packet(
    init_keys.remote_index,
    init_keys.send_key,
    0UL,
    echo_req,
  )
  let data_wire = data_pkt.encode()
  assert_eq(data_wire.length(), 80) // 16 hdr + 48 padded + 16 tag
  guard @packet.parse_wire_packet(data_wire) is Transport(parsed_data) else {
    fail("expected Transport packet")
  }
  let decrypted_req = @protocol.open_transport_packet(
    resp_keys.recv_key,
    parsed_data,
  )
  assert_eq(decrypted_req, echo_req)

  // Keepalive (0-byte payload -> 32-byte wire frame)
  let keepalive_pkt = @protocol.seal_transport_packet(
    resp_keys.remote_index,
    resp_keys.send_key,
    0UL,
    b"",
  )
  assert_eq(keepalive_pkt.encode().length(), 32)
  assert_eq(
    @protocol.open_transport_packet(init_keys.recv_key, keepalive_pkt),
    b"",
  )
}

///|
test "Noise_IKpsk2 rejects invalid mac1, mismatched PSK, and stale timestamps" {
  let init_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let resp_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let eph1 = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let eph2 = @crypto.from_hex(
    "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
  )
  let resp_pub = @crypto.x25519_public_key(resp_priv)
  let t1 = @protocol.Tai64n::from_unix(1700000001UL, 0U)
  let t2 = @protocol.Tai64n::from_unix(1700000002UL, 0U)
  assert_true(t2.is_newer_than(t1))
  assert_true(!t1.is_newer_than(t1))

  let (init_msg, init_hs) = @protocol.create_handshake_initiation(
    init_priv, resp_pub, eph1, 1U, t1,
  )

  // Tamper mac1
  let bad_mac1 : @packet.HandshakeInitiation = {
    ..init_msg,
    mac1: Bytes::from_array(FixedArray::make(16, b'\xff')),
  }
  try @protocol.consume_handshake_initiation(bad_mac1, resp_priv) catch {
    @protocol.ProtocolError::InvalidMac1 => ()
    _ => fail("expected InvalidMac1")
  } noraise {
    _ => fail("expected tampered mac1 to fail")
  }

  // Responder uses wrong PSK -> initiator rejects response_auth
  let consumed = @protocol.consume_handshake_initiation(init_msg, resp_priv)
  let wrong_psk = Bytes::from_array(FixedArray::make(32, b'\xaa'))
  let (bad_resp, _) = @protocol.create_handshake_response(
    consumed,
    eph2,
    2U,
    preshared_key=wrong_psk,
  )
  try @protocol.consume_handshake_response(init_hs, bad_resp) catch {
    @protocol.ProtocolError::HandshakeDecryptionFailed(stage="response_auth") =>
      ()
    _ => fail("expected response_auth failure")
  } noraise {
    _ => fail("expected mismatched PSK to fail")
  }
}
