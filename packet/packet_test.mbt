///|
test "WireGuard 4 message wire formats roundtrip and length checks" {
  let init_msg : @packet.HandshakeInitiation = {
    sender_index: 0x01020304U,
    unencrypted_ephemeral: Bytes::from_array(FixedArray::make(32, b'\x11')),
    encrypted_static: Bytes::from_array(FixedArray::make(48, b'\x22')),
    encrypted_timestamp: Bytes::from_array(FixedArray::make(28, b'\x33')),
    mac1: Bytes::from_array(FixedArray::make(16, b'\x44')),
    mac2: Bytes::from_array(FixedArray::make(16, b'\x55')),
  }
  let init_bytes = init_msg.encode()
  assert_eq(init_bytes.length(), 148)
  assert_eq(@packet.parse_wire_packet(init_bytes), Initiation(init_msg))

  let resp_msg : @packet.HandshakeResponse = {
    sender_index: 0x0a0b0c0dU,
    receiver_index: 0x01020304U,
    unencrypted_ephemeral: Bytes::from_array(FixedArray::make(32, b'\x66')),
    encrypted_nothing: Bytes::from_array(FixedArray::make(16, b'\x77')),
    mac1: Bytes::from_array(FixedArray::make(16, b'\x88')),
    mac2: Bytes::from_array(FixedArray::make(16, b'\x99')),
  }
  let resp_bytes = resp_msg.encode()
  assert_eq(resp_bytes.length(), 92)
  assert_eq(@packet.parse_wire_packet(resp_bytes), Response(resp_msg))

  let cookie_msg : @packet.CookieReply = {
    receiver_index: 0x01020304U,
    nonce: Bytes::from_array(FixedArray::make(24, b'\xaa')),
    encrypted_cookie: Bytes::from_array(FixedArray::make(32, b'\xbb')),
  }
  let cookie_bytes = cookie_msg.encode()
  assert_eq(cookie_bytes.length(), 64)
  assert_eq(@packet.parse_wire_packet(cookie_bytes), Cookie(cookie_msg))

  let data_msg : @packet.TransportData = {
    receiver_index: 0x0a0b0c0dU,
    counter: 42UL,
    encrypted_packet: Bytes::from_array(FixedArray::make(32, b'\xcc')),
  }
  let data_bytes = data_msg.encode()
  assert_eq(data_bytes.length(), 48)
  assert_eq(@packet.parse_wire_packet(data_bytes), Transport(data_msg))

  // Truncated initiation must fail
  try @packet.parse_wire_packet(init_bytes[:147]) catch {
    @packet.PacketError::InvalidPacketLength(msg_type=b'\x01', ..) => ()
    _ => fail("expected InvalidPacketLength")
  } noraise {
    _ => fail("expected truncated initiation to fail")
  }
}

///|
test "IPv4/IPv6 parsing, ICMP Echo builder, and WireGuard block padding trim" {
  let ip4 = @packet.parse_ip_addr("10.66.66.1")
  inspect(ip4.to_text(), content="10.66.66.1")
  let ip6 = @packet.parse_ip_addr("fd00:dead:beef::1")
  inspect(ip6.to_text(), content="fd00:dead:beef:0:0:0:0:1")

  let echo_req = @packet.build_ipv4_icmp_echo(
    0x0a000001U, 0x0a000002U, 0x1234, 7, b"hello-wg",
  )
  assert_eq(echo_req.length(), 36)
  // Checksum over valid IPv4 header must fold to 0
  assert_eq(@packet.internet_checksum(echo_req[:20]), 0)
  assert_eq(@packet.internet_checksum(echo_req[20:]), 0)

  let padded = @packet.pad_inner_packet(echo_req)
  assert_eq(padded.length(), 48)
  let info = @packet.inspect_and_trim_inner_ip(padded)
  assert_eq(info.total_len, 36)
  assert_eq(info.trimmed_packet, echo_req)
  inspect(
    @packet.describe_inner_ip(padded),
    content="IPv4 10.0.0.1 -> 10.0.0.2 (ICMPv4 Echo Request seq=7, 36B)",
  )
}
