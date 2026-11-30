///|
fn print_usage() -> Unit {
  let help =
    #|MoonWire — Pure MoonBit Userspace Sans-IO WireGuard Protocol Suite
    #|
    #|Usage:
    #|  moonwire version
    #|  moonwire genkey [--seed <64-hex-chars>]
    #|  moonwire pubkey <private-key-base64>
    #|  moonwire check-config <wg0.conf>
    #|  moonwire inspect-pcap <capture.pcap> [--keylog <wg.keys>] [--max <N>]
    #|  moonwire udp-demo [--export-pcap <out.pcap>] [--export-keys <out.keys>]
    #|  moonwire udp-client <host:port> <local-priv-b64> <peer-pub-b64> [psk-b64]
    #|
  println(help)
}

///|
fn parse_positive_int(s : String) -> Int32? {
  if s.length() == 0 {
    return None
  }
  let mut acc = 0
  for i in 0..<s.length() {
    let ch = s[i]
    if ch < '0' || ch > '9' {
      return None
    }
    acc = acc * 10 + (ch.to_int() - '0'.to_int())
  }
  Some(acc)
}

///|
fn cmd_genkey(args : Array[String]) -> Unit {
  let raw = if args.length() >= 4 && args[2] == "--seed" {
    @crypto.from_hex(args[3]) catch {
      _ => {
        println("error: --seed requires 64 hex characters (32 bytes)")
        @env.exit(1)
      }
    }
  } else {
    match @env.rand(32) {
      Some(r) => r
      None => {
        println("error: OS CSPRNG unavailable")
        @env.exit(1)
      }
    }
  }
  let clamped = @crypto.clamp_x25519_private_key(raw) catch {
    _ => {
      println("error: key must be 32 bytes")
      @env.exit(1)
    }
  }
  println(@crypto.to_base64(clamped))
}

///|
fn cmd_pubkey(args : Array[String]) -> Unit {
  if args.length() < 3 {
    println("usage: moonwire pubkey <private-key-base64>")
    @env.exit(1)
  }
  let priv_k = @crypto.from_base64(args[2]) catch {
    _ => {
      println("error: invalid Base64 private key")
      @env.exit(1)
    }
  }
  let pub_k = @crypto.x25519_public_key(priv_k) catch {
    _ => {
      println("error: private key must be 32 bytes")
      @env.exit(1)
    }
  }
  println(@crypto.to_base64(pub_k))
}

///|
async fn cmd_check_config(args : Array[String]) -> Unit {
  if args.length() < 3 {
    println("usage: moonwire check-config <wg0.conf>")
    @env.exit(1)
  }
  let path = args[2]
  let data : &@io.Data = @fs.read_file(path)
  let text = data.text()
  let cfg = @config.parse_wg_config(text) catch {
    err => {
      println("Config parse error in '\{path}': \{Repr(err)}")
      @env.exit(1)
    }
  }
  let report = @config.audit_wg_config(cfg)
  println(report.format_text())
  if report.has_errors() {
    @env.exit(2)
  }
}

///|
async fn cmd_inspect_pcap(args : Array[String]) -> Unit {
  if args.length() < 3 {
    println(
      "usage: moonwire inspect-pcap <capture.pcap> [--keylog <wg.keys>] [--max <N>]",
    )
    @env.exit(1)
  }
  let pcap_path = args[2]
  let mut keylog_path : String? = None
  let mut max_records = 30
  let mut i = 3
  while i < args.length() {
    if args[i] == "--keylog" && i + 1 < args.length() {
      keylog_path = Some(args[i + 1])
      i = i + 2
    } else if args[i] == "--max" && i + 1 < args.length() {
      if parse_positive_int(args[i + 1]) is Some(m) {
        max_records = m
      }
      i = i + 2
    } else {
      i = i + 1
    }
  }
  let pcap_data : &@io.Data = @fs.read_file(pcap_path)
  let pcap_bytes = pcap_data.binary()
  let summary = match keylog_path {
    None =>
      @pcap.inspect_wireguard_pcap(pcap_bytes) catch {
        err => {
          println("PCAP error: \{Repr(err)}")
          @env.exit(1)
        }
      }
    Some(kp) => {
      let kl_data : &@io.Data = @fs.read_file(kp)
      let kl = @pcap.parse_keylog(kl_data.text()) catch {
        err => {
          println("Keylog error: \{Repr(err)}")
          @env.exit(1)
        }
      }
      @pcap.inspect_wireguard_pcap(pcap_bytes, keylog=kl) catch {
        err => {
          println("PCAP error: \{Repr(err)}")
          @env.exit(1)
        }
      }
    }
  }
  println(summary.format_report(max_records~))
}

///|
async fn cmd_udp_demo(args : Array[String]) -> Unit {
  let mut out_pcap : String? = None
  let mut out_keys : String? = None
  let mut i = 2
  while i < args.length() {
    if args[i] == "--export-pcap" && i + 1 < args.length() {
      out_pcap = Some(args[i + 1])
      i = i + 2
    } else if args[i] == "--export-keys" && i + 1 < args.length() {
      out_keys = Some(args[i + 1])
      i = i + 2
    } else {
      i = i + 1
    }
  }

  let alice_priv = try! @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let bob_priv = try! @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let psk = try! @crypto.from_hex(
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
  )
  let alice_pub = try! @crypto.x25519_public_key(alice_priv)
  let bob_pub = try! @crypto.x25519_public_key(bob_priv)
  let seed_a = Bytes::from_array(FixedArray::make(32, b'\x11'))
  let seed_b = Bytes::from_array(FixedArray::make(32, b'\x22'))
  // Pre-compute Alice's deterministic ephemeral keys (attempt #1 and cookie-retry #2) for optional keylog export
  let (seed_a1, eph_a1) = @crypto.kdf2(
    @crypto.kdf2(seed_a, b"device-cookie").0,
    b"device-peer",
  )
  ignore(seed_a1)
  let (prng1, eph1) = @crypto.kdf2(eph_a1, b"ephemeral")
  let (_, eph2) = @crypto.kdf2(prng1, b"ephemeral")

  let alice_dev = try! @protocol.Device::new(alice_priv, seed_a, 1000UL)
  let _ = try! alice_dev.add_peer(
    bob_pub,
    [try! @routing.parse_cidr("10.99.0.2/32")],
    preshared_key=psk,
  )

  let bob_dev = try! @protocol.Device::new(bob_priv, seed_b, 1000UL)
  let _ = try! bob_dev.add_peer(
    alice_pub,
    [try! @routing.parse_cidr("10.99.0.1/32")],
    preshared_key=psk,
  )

  let recorded : Array[(UInt32, Int32, UInt32, Int32, UInt32, UInt32, Bytes)] = []
  let srv = @socket.UdpServer::UdpServer(@socket.Addr::parse("127.0.0.1:0"))
  let srv_port = srv.addr.port()
  println(
    "[udp-demo] Responder listening on 127.0.0.1:\{srv_port} (DoS cookie protection enabled)",
  )

  @async.with_task_group(group => {
    // Responder UDP task (Bob: 10.99.0.2)
    group.spawn_bg(() => {
      let buf = FixedArray::make(2048, b'\x00')
      let mut replies_sent = 0
      let mut sim_ms = 1010UL
      while replies_sent < 3 {
        let (n, peer_addr) = srv.recvfrom(buf)
        let wire_in = Bytes::from_array(buf)[:n].to_owned()
        let ep_token = b"\x7f\x00\x00\x01"
        let (_, act, _) = bob_dev.receive_wire(
          wire_in,
          sim_ms,
          under_load=true,
          peer_endpoint_bytes=ep_token,
        )
        sim_ms = sim_ms + 20UL
        match act {
          SendWirePacket(cookie_wire) => {
            println(
              "[udp-demo] Bob -> Alice: sent 64B CookieReply challenge (under_load=true)",
            )
            srv.sendto(cookie_wire, peer_addr)
            recorded.push(
              (
                0x7f000001U,
                srv_port,
                0x7f000001U,
                peer_addr.port(),
                1700000500U,
                (sim_ms * 100UL).to_uint(),
                cookie_wire,
              ),
            )
          }
          HandshakeCompleted(response_wire=Some(resp_wire)) => {
            println(
              "[udp-demo] Bob -> Alice: mac2 verified, sent 92B HandshakeResponse",
            )
            srv.sendto(resp_wire, peer_addr)
            recorded.push(
              (
                0x7f000001U,
                srv_port,
                0x7f000001U,
                peer_addr.port(),
                1700000500U,
                (sim_ms * 100UL).to_uint(),
                resp_wire,
              ),
            )
          }
          DeliverInnerPacket(inner_ip~, ..) => {
            let seq = @packet.read_u16_be(inner_ip, 26)
            let payload = inner_ip[28:]
            let echo_reply = @packet.build_ipv4_icmp_echo(
              0x0a630002U,
              0x0a630001U,
              0xcafe,
              seq,
              payload,
              is_reply=true,
            )
            let (_, out_pkts) = bob_dev.route_and_encapsulate(
              echo_reply, sim_ms,
            )
            for p in out_pkts {
              srv.sendto(p, peer_addr)
              recorded.push(
                (
                  0x7f000001U,
                  srv_port,
                  0x7f000001U,
                  peer_addr.port(),
                  1700000500U,
                  (sim_ms * 100UL).to_uint(),
                  p,
                ),
              )
            }
            replies_sent = replies_sent + 1
          }
          _ => ()
        }
      }
      srv.close()
    })

    // Initiator UDP task (Alice: 10.99.0.1)
    let cli = @socket.UdpClient::UdpClient(srv.addr)
    let rbuf = FixedArray::make(2048, b'\x00')

    // 1. Trigger initial handshake with ICMP seq=1
    let icmp1 = @packet.build_ipv4_icmp_echo(
      0x0a630001U, 0x0a630002U, 0xcafe, 1, b"moonwire-udp-1",
    )
    let (_, init1) = alice_dev.route_and_encapsulate(icmp1, 1000UL)
    for p in init1 {
      cli.send(p)
      recorded.push(
        (0x7f000001U, 50001, 0x7f000001U, srv_port, 1700000500U, 1000U, p),
      )
    }

    // 2. Receive CookieReply -> advance virtual timer 5s -> retry Initiation with valid mac2!
    let n_cookie = cli.recv(rbuf)
    let cookie_in = Bytes::from_array(rbuf)[:n_cookie].to_owned()
    let _ = alice_dev.receive_wire(cookie_in, 1030UL)
    let retry_list = alice_dev.tick_all(6050UL)
    for item in retry_list {
      let (_, p) = item
      cli.send(p)
      recorded.push(
        (0x7f000001U, 50001, 0x7f000001U, srv_port, 1700000505U, 2000U, p),
      )
    }

    // 3. Receive HandshakeResponse -> flush queued ICMP seq=1!
    let n_resp = cli.recv(rbuf)
    let resp_in = Bytes::from_array(rbuf)[:n_resp].to_owned()
    let (_, _, flushed) = alice_dev.receive_wire(resp_in, 6080UL)
    for p in flushed {
      cli.send(p)
      recorded.push(
        (0x7f000001U, 50001, 0x7f000001U, srv_port, 1700000505U, 3000U, p),
      )
    }

    // Receive ICMP Echo Reply #1
    let n_rep1 = cli.recv(rbuf)
    let (_, act_rep1, _) = alice_dev.receive_wire(
      Bytes::from_array(rbuf)[:n_rep1],
      6100UL,
    )
    guard act_rep1 is DeliverInnerPacket(inner_ip=rep1_ip, ..) else {
      println("error: expected ICMP Echo Reply #1")
      @env.exit(1)
    }
    println(
      "[udp-demo] Alice decrypted reply #1: \{@packet.describe_inner_ip(rep1_ip)}",
    )

    // 4. Send ICMP seq=2 and seq=3 over established tunnel
    for seq in 2..<=3 {
      let req = @packet.build_ipv4_icmp_echo(
        0x0a630001U, 0x0a630002U, 0xcafe, seq, b"moonwire-udp-burst",
      )
      let (_, pkts) = alice_dev.route_and_encapsulate(
        req,
        6100UL + seq.to_uint64() * 50UL,
      )
      for p in pkts {
        cli.send(p)
        recorded.push(
          (
            0x7f000001U,
            50001,
            0x7f000001U,
            srv_port,
            1700000505U,
            (4000 + seq * 100).reinterpret_as_uint(),
            p,
          ),
        )
      }
      let n_rep = cli.recv(rbuf)
      let (_, act_rep, _) = alice_dev.receive_wire(
        Bytes::from_array(rbuf)[:n_rep],
        6120UL + seq.to_uint64() * 50UL,
      )
      guard act_rep is DeliverInnerPacket(inner_ip=rep_ip, ..) else {
        println("error: expected ICMP Echo Reply #\{seq}")
        @env.exit(1)
      }
      println(
        "[udp-demo] Alice decrypted reply #\{seq}: \{@packet.describe_inner_ip(rep_ip)}",
      )
    }
    cli.close()
  })

  if out_pcap is Some(pcap_file) {
    let pcap_bytes = @pcap.build_ipv4_udp_pcap(recorded)
    @fs.write_file(pcap_file, pcap_bytes)
    println(
      "[udp-demo] Exported \{recorded.length()}-frame PCAP to \{pcap_file}",
    )
  }
  if out_keys is Some(keys_file) {
    let kl_txt = @pcap.format_wireshark_keylog(
      alice_priv,
      bob_pub,
      [eph1, eph2],
      preshared_key=psk,
    )
    @fs.write_file(keys_file, kl_txt)
    println("[udp-demo] Exported Wireshark keylog to \{keys_file}")
  }
  println(
    "[udp-demo] SUCCESS: Cookie challenge, Noise_IKpsk2 handshake, and 3 ICMP roundtrips verified over Windows UDP.",
  )
}

///|
async fn cmd_udp_client(args : Array[String]) -> Unit {
  if args.length() < 5 {
    println(
      "usage: moonwire udp-client <host:port> <local-priv-b64> <peer-pub-b64> [psk-b64]",
    )
    @env.exit(1)
  }
  let target_addr = @socket.Addr::parse(args[2])
  let local_priv = @crypto.from_base64(args[3]) catch {
    _ => {
      println("error: invalid local-priv-b64")
      @env.exit(1)
    }
  }
  let peer_pub = @crypto.from_base64(args[4]) catch {
    _ => {
      println("error: invalid peer-pub-b64")
      @env.exit(1)
    }
  }
  let psk_opt : Bytes? = if args.length() >= 6 {
    let q = @crypto.from_base64(args[5]) catch {
      _ => {
        println("error: invalid psk-b64")
        @env.exit(1)
      }
    }
    Some(q)
  } else {
    None
  }

  let seed = match @env.rand(32) {
    Some(s) => s
    None => Bytes::from_array(FixedArray::make(32, b'\x77'))
  }
  let now_ms = @env.now()
  let dev = try! @protocol.Device::new(local_priv, seed, now_ms)
  let _ = match psk_opt {
    Some(q) =>
      try! dev.add_peer(
        peer_pub,
        [try! @routing.parse_cidr("10.77.0.2/32")],
        preshared_key=q,
      )
    None =>
      try! dev.add_peer(peer_pub, [try! @routing.parse_cidr("10.77.0.2/32")])
  }

  let cli = @socket.UdpClient::UdpClient(target_addr)
  let rbuf = FixedArray::make(2048, b'\x00')
  let ping_req = @packet.build_ipv4_icmp_echo(
    0x0a4d0001U, 0x0a4d0002U, 0x7788, 1, b"interop-openssl-moonwire",
  )
  let (_, init_pkts) = dev.route_and_encapsulate(ping_req, now_ms)
  for p in init_pkts {
    cli.send(p)
  }

  // Receive HandshakeResponse
  let n_resp = cli.recv(rbuf)
  let (_, _, flushed) = dev.receive_wire(
    Bytes::from_array(rbuf)[:n_resp],
    now_ms + 10UL,
  )
  for p in flushed {
    cli.send(p)
  }

  // Receive encrypted ICMP Echo Reply
  let n_rep = cli.recv(rbuf)
  let (_, act, _) = dev.receive_wire(
    Bytes::from_array(rbuf)[:n_rep],
    now_ms + 20UL,
  )
  cli.close()
  guard act is DeliverInnerPacket(inner_ip~, ..) else {
    println("error: expected DeliverInnerPacket from external peer")
    @env.exit(1)
  }
  println(
    "[udp-client] External interop verified: \{@packet.describe_inner_ip(inner_ip)}",
  )
}

///|
async fn main {
  let args = @env.args()
  if args.length() < 2 {
    print_usage()
    return
  }
  match args[1] {
    "version" | "--version" | "-V" =>
      println("moonwire v\{@lib.version()} (\{@lib.WG_CONSTRUCTION})")
    "help" | "--help" | "-h" => print_usage()
    "genkey" => cmd_genkey(args)
    "pubkey" => cmd_pubkey(args)
    "check-config" => cmd_check_config(args)
    "inspect-pcap" => cmd_inspect_pcap(args)
    "udp-demo" => cmd_udp_demo(args)
    "udp-client" => cmd_udp_client(args)
    other => {
      println("unknown subcommand: \{other}")
      print_usage()
      @env.exit(1)
    }
  }
}
