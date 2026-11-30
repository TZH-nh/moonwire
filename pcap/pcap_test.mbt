///|
test "PCAP builder, parser, and Wireshark wg.keylog_file full handshake + ICMP decryption" {
  let init_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let resp_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let init_eph = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let resp_eph = @crypto.from_hex(
    "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
  )
  let psk = @crypto.from_hex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
  )
  let resp_pub = @crypto.x25519_public_key(resp_priv)

  let ts = @protocol.Tai64n::from_unix(1700000100UL, 0U)
  let (init_msg, init_hs) = @protocol.create_handshake_initiation(
    init_priv,
    resp_pub,
    init_eph,
    0x10203040U,
    ts,
    preshared_key=psk,
  )
  let consumed = @protocol.consume_handshake_initiation(init_msg, resp_priv)
  let (resp_msg, resp_keys) = @protocol.create_handshake_response(
    consumed,
    resp_eph,
    0x50607080U,
    preshared_key=psk,
  )
  let init_keys = @protocol.consume_handshake_response(init_hs, resp_msg)

  let icmp_req = @packet.build_ipv4_icmp_echo(
    0x0a000001U, 0x0a000002U, 0x42, 1, b"pcap-decrypt-ok",
  )
  let icmp_rep = @packet.build_ipv4_icmp_echo(
    0x0a000002U,
    0x0a000001U,
    0x42,
    1,
    b"pcap-decrypt-ok",
    is_reply=true,
  )
  let data1 = @protocol.seal_transport_packet(
    init_keys.remote_index,
    init_keys.send_key,
    0UL,
    icmp_req,
  )
  let data2 = @protocol.seal_transport_packet(
    resp_keys.remote_index,
    resp_keys.send_key,
    0UL,
    icmp_rep,
  )

  let pcap_bytes = @pcap.build_ipv4_udp_pcap([
    (
      0xc0a80101U,
      51820,
      0xc0a80102U,
      51820,
      1700000100U,
      100U,
      init_msg.encode(),
    ),
    (
      0xc0a80102U,
      51820,
      0xc0a80101U,
      51820,
      1700000100U,
      200U,
      resp_msg.encode(),
    ),
    (0xc0a80101U, 51820, 0xc0a80102U, 51820, 1700000100U, 300U, data1.encode()),
    (0xc0a80102U, 51820, 0xc0a80101U, 51820, 1700000100U, 400U, data2.encode()),
  ])

  let keylog_txt = @pcap.format_wireshark_keylog(
    init_priv,
    resp_pub,
    [init_eph],
    preshared_key=psk,
  )
  let kl = @pcap.parse_keylog(keylog_txt)
  let summary = @pcap.inspect_wireguard_pcap(pcap_bytes, keylog=kl)

  assert_eq(summary.total_udp_frames, 4)
  assert_eq(summary.wireguard_frames, 4)
  assert_eq(summary.initiations, 1)
  assert_eq(summary.responses, 1)
  assert_eq(summary.transport_packets, 2)
  assert_eq(summary.decrypted_packets, 4)
  inspect(
    summary.records[2].detail,
    content="counter=0 -> IPv4 10.0.0.1 -> 10.0.0.2 (ICMPv4 Echo Request seq=1, 43B)",
  )
  inspect(
    summary.records[3].detail,
    content="counter=0 -> IPv4 10.0.0.2 -> 10.0.0.1 (ICMPv4 Echo Reply seq=1, 43B)",
  )
}
