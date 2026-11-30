///|
test "Cookie Reply challenge under DoS load and PeerTunnel full lifecycle" {
  let alice_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let bob_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let alice_pub = @crypto.x25519_public_key(alice_priv)
  let bob_pub = @crypto.x25519_public_key(bob_priv)
  let seed_a = Bytes::from_array(FixedArray::make(32, b'\x11'))
  let seed_b = Bytes::from_array(FixedArray::make(32, b'\x22'))
  let cookie_seed = Bytes::from_array(FixedArray::make(32, b'\x33'))
  let alice_ep = b"\xc0\xa8\x01\x0a\xcafe" // 192.168.1.10:51966

  let alice = @protocol.PeerTunnel::new(
    alice_priv,
    bob_pub,
    seed_a,
    initial_index=100U,
    persistent_keepalive_ms=25_000UL,
  )
  let bob = @protocol.PeerTunnel::new(
    bob_priv,
    alice_pub,
    seed_b,
    initial_index=200U,
  )
  let bob_cookies = @protocol.CookieValidator::new(bob_pub, cookie_seed, 1000UL)

  // 1. Alice encapsulates an ICMP packet at t=1000ms -> queues packet & emits HandshakeInitiation (mac2 = 0)
  let ping_req = @packet.build_ipv4_icmp_echo(
    0x0a000001U, 0x0a000002U, 1, 1, b"cookie-and-rekey",
  )
  let init_pkts = alice.encapsulate(ping_req, 1000UL)
  assert_eq(init_pkts.length(), 1)
  assert_eq(init_pkts[0].length(), 148)

  // 2. Bob is under DoS load! Rejects un-cookied initiation and replies with 64B CookieReply
  let (bob_act1, _) = bob.decapsulate(
    init_pkts[0],
    1010UL,
    under_load=true,
    cookie_validator=bob_cookies,
    peer_endpoint_bytes=alice_ep,
  )
  guard bob_act1 is SendWirePacket(cookie_wire) else {
    fail("expected Bob to challenge with CookieReply")
  }
  assert_eq(cookie_wire.length(), 64)
  assert_true(!bob.has_established_session(1010UL))

  // 3. Alice consumes CookieReply -> caches cookie; at t=6010ms (REKEY_TIMEOUT=5000ms), tick() retransmits Initiation WITH valid mac2!
  let (alice_cookie_act, _) = alice.decapsulate(cookie_wire, 1020UL)
  assert_eq(alice_cookie_act, NoOp)
  let retry_pkts = alice.tick(6020UL)
  assert_eq(retry_pkts.length(), 1)
  assert_eq(retry_pkts[0].length(), 148)

  // 4. Bob (still under_load=true!) now accepts valid mac2 and emits 92B HandshakeResponse
  let (bob_act2, _) = bob.decapsulate(
    retry_pkts[0],
    6030UL,
    under_load=true,
    cookie_validator=bob_cookies,
    peer_endpoint_bytes=alice_ep,
  )
  guard bob_act2 is HandshakeCompleted(response_wire=Some(resp_wire)) else {
    fail("expected HandshakeResponse from Bob")
  }
  assert_eq(resp_wire.length(), 92)

  // 5. Replayed Initiation with identical timestamp must be rejected by Bob!
  try
    bob.decapsulate(
      retry_pkts[0],
      6035UL,
      under_load=true,
      cookie_validator=bob_cookies,
      peer_endpoint_bytes=alice_ep,
    )
  catch {
    @protocol.ProtocolError::ReplayedOrStaleTimestamp => ()
    _ => fail("expected ReplayedOrStaleTimestamp")
  } noraise {
    _ => fail("expected replayed initiation to be rejected")
  }

  // 6. Alice consumes HandshakeResponse -> establishes session & automatically flushes queued ICMP packet!
  let (alice_hs_act, flushed) = alice.decapsulate(resp_wire, 6040UL)
  assert_eq(alice_hs_act, HandshakeCompleted(response_wire=None))
  assert_eq(flushed.length(), 1)
  assert_true(alice.has_established_session(6040UL))

  // 7. Bob receives first TransportData -> promotes next_session -> current_session (key confirmation) & delivers inner IP!
  assert_true(!bob.has_established_session(6045UL))
  let (bob_data_act, _) = bob.decapsulate(flushed[0], 6050UL)
  assert_true(bob.has_established_session(6050UL))
  guard bob_data_act is DeliverInnerPacket(inner_ip=got_ip, ..) else {
    fail("expected DeliverInnerPacket")
  }
  assert_eq(got_ip, ping_req)

  // 8. Replay of exact same TransportData packet must be blocked!
  try bob.decapsulate(flushed[0], 6051UL) catch {
    @protocol.ProtocolError::ReplayedOrTooOldPacket(0UL) => ()
    _ => fail("expected ReplayedOrTooOldPacket")
  } noraise {
    _ => fail("expected transport replay to fail")
  }

  // 9. Passive keepalive on Bob after 10s (KEEPALIVE_TIMEOUT_MS) of receiving data without sending
  let bob_ka = bob.tick(16_060UL)
  assert_eq(bob_ka.length(), 1)
  assert_eq(bob_ka[0].length(), 32)
  let (alice_ka_act, _) = alice.decapsulate(bob_ka[0], 16_070UL)
  assert_eq(alice_ka_act, ReceivedKeepalive(response_wire=None))

  // 10. Automatic Rekey after 120s (REKEY_AFTER_TIME_MS): sending data at t=127_000ms emits TransportData + fresh HandshakeInitiation!
  let ping2 = @packet.build_ipv4_icmp_echo(
    0x0a000001U, 0x0a000002U, 1, 2, b"rekey-trigger",
  )
  let rekey_out = alice.encapsulate(ping2, 127_000UL)
  assert_eq(rekey_out.length(), 2)
  assert_eq(rekey_out[1].length(), 148) // background rekey initiation

  // 11. Hard session expiration at 180s (REJECT_AFTER_TIME_MS): session purged if rekey never completes
  assert_true(!alice.has_established_session(187_000UL))
}
