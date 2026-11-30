///|
test "IPv4/IPv6 Longest-Prefix-Match Cryptokey Routing and anti-spoofing" {
  let rt : @routing.RoutingTable[String] = @routing.RoutingTable::new()
  rt.insert(@routing.parse_cidr("0.0.0.0/0"), "gateway")
  rt.insert(@routing.parse_cidr("10.0.0.0/8"), "corp-backbone")
  rt.insert(@routing.parse_cidr("10.10.2.0/24"), "branch-office")
  rt.insert(@routing.parse_cidr("10.10.2.99/32"), "admin-laptop")
  rt.insert(@routing.parse_cidr("fd00:10::/32"), "v6-backbone")
  rt.insert(@routing.parse_cidr("fd00:10:0:2::/64"), "v6-subnet2")

  assert_eq(rt.lookup(@packet.parse_ip_addr("8.8.8.8")), Some("gateway"))
  assert_eq(
    rt.lookup(@packet.parse_ip_addr("10.99.1.5")),
    Some("corp-backbone"),
  )
  assert_eq(
    rt.lookup(@packet.parse_ip_addr("10.10.2.42")),
    Some("branch-office"),
  )
  assert_eq(
    rt.lookup(@packet.parse_ip_addr("10.10.2.99")),
    Some("admin-laptop"),
  )
  assert_eq(
    rt.lookup(@packet.parse_ip_addr("fd00:10:0:2::abcd")),
    Some("v6-subnet2"),
  )
  assert_eq(
    rt.lookup(@packet.parse_ip_addr("fd00:10:0:9::1")),
    Some("v6-backbone"),
  )
  assert_eq(rt.lookup(@packet.parse_ip_addr("2001:db8::1")), None)

  // Reverse-path source IP check prevents branch-office from spoofing admin-laptop or 10.99.1.5
  assert_true(
    rt.verify_source(@packet.parse_ip_addr("10.10.2.42"), "branch-office"),
  )
  assert_true(
    !rt.verify_source(@packet.parse_ip_addr("10.10.2.99"), "branch-office"),
  )
  assert_true(
    !rt.verify_source(@packet.parse_ip_addr("10.99.1.5"), "branch-office"),
  )

  // Overlap and non-zero host bits detection
  let (canon, had_host_bits) = @routing.parse_cidr_detailed("10.10.2.55/24")
  assert_true(had_host_bits)
  inspect(canon.to_text(), content="10.10.2.0/24")

  let findings = @routing.analyze_overlaps([
    (
      "peer-a",
      [@routing.parse_cidr("10.0.0.0/8"), @routing.parse_cidr("10.1.0.0/16")],
    ),
    ("peer-b", [@routing.parse_cidr("10.1.0.0/16")]),
  ])
  assert_eq(findings.length(), 3)
}
