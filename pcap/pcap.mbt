///|
#derive(Debug, Eq)
pub(all) suberror PcapError {
  TruncatedGlobalHeader
  UnsupportedMagic(UInt32)
  TruncatedRecordHeader(offset~ : Int32)
  TruncatedRecordPayload(offset~ : Int32)
  InvalidKeylogLine(line~ : Int32, reason~ : String)
}

///|
/// Extracted UDP datagram from a Libpcap packet record.
#derive(Debug, Eq)
pub(all) struct UdpCaptureFrame {
  frame_no : Int32
  ts_sec : UInt32
  ts_subsec : UInt32
  src_ip : @packet.IpAddr
  dst_ip : @packet.IpAddr
  src_port : Int32
  dst_port : Int32
  udp_payload : Bytes
}

///|
fn read_u32_endian(data : BytesView, off : Int32, big_endian : Bool) -> UInt32 {
  if big_endian {
    (data[off].to_uint() << 24) |
    (data[off + 1].to_uint() << 16) |
    (data[off + 2].to_uint() << 8) |
    data[off + 3].to_uint()
  } else {
    @crypto.read_u32_le(data, off)
  }
}

///|
fn extract_ip_payload(linktype : UInt32, frame : BytesView) -> BytesView? {
  if linktype == 1U {
    // LINKTYPE_ETHERNET
    if frame.length() < 14 {
      None
    } else {
      let mut eth_type = @packet.read_u16_be(frame, 12)
      let mut ip_off = 14
      if eth_type == 0x8100 && frame.length() >= 18 {
        eth_type = @packet.read_u16_be(frame, 16)
        ip_off = 18
      }
      if eth_type == 0x0800 || eth_type == 0x86dd {
        Some(frame[ip_off:])
      } else {
        None
      }
    }
  } else if linktype == 0U {
    // LINKTYPE_NULL (BSD loopback)
    if frame.length() < 4 {
      None
    } else {
      Some(frame[4:])
    }
  } else if linktype == 101U {
    // LINKTYPE_RAW
    Some(frame)
  } else if linktype == 113U {
    // LINKTYPE_LINUX_SLL
    if frame.length() < 16 {
      None
    } else {
      let proto = @packet.read_u16_be(frame, 14)
      if proto == 0x0800 || proto == 0x86dd {
        Some(frame[16:])
      } else {
        None
      }
    }
  } else {
    None
  }
}

///|
fn extract_udp_from_ip(
  ip_bytes : BytesView,
) -> (@packet.IpAddr, @packet.IpAddr, Int32, Int32, Bytes)? {
  if ip_bytes.length() < 20 {
    return None
  }
  let ver = (ip_bytes[0].to_int() >> 4) & 0x0f
  if ver == 4 {
    let ihl = (ip_bytes[0].to_int() & 0x0f) * 4
    if ihl < 20 || ip_bytes.length() < ihl + 8 || ip_bytes[9] != b'\x11' {
      return None
    }
    let src = @packet.ipv4(
      ip_bytes[12],
      ip_bytes[13],
      ip_bytes[14],
      ip_bytes[15],
    )
    let dst = @packet.ipv4(
      ip_bytes[16],
      ip_bytes[17],
      ip_bytes[18],
      ip_bytes[19],
    )
    let sport = @packet.read_u16_be(ip_bytes, ihl)
    let dport = @packet.read_u16_be(ip_bytes, ihl + 2)
    let udp_len = @packet.read_u16_be(ip_bytes, ihl + 4)
    if udp_len < 8 || ihl + udp_len > ip_bytes.length() {
      return None
    }
    Some((src, dst, sport, dport, ip_bytes[ihl + 8:ihl + udp_len].to_owned()))
  } else if ver == 6 {
    if ip_bytes.length() < 48 || ip_bytes[6] != b'\x11' {
      return None
    }
    let src = @packet.IpAddr::V6(ip_bytes[8:24].to_owned())
    let dst = @packet.IpAddr::V6(ip_bytes[24:40].to_owned())
    let sport = @packet.read_u16_be(ip_bytes, 40)
    let dport = @packet.read_u16_be(ip_bytes, 42)
    let udp_len = @packet.read_u16_be(ip_bytes, 44)
    if udp_len < 8 || 40 + udp_len > ip_bytes.length() {
      return None
    }
    Some((src, dst, sport, dport, ip_bytes[48:40 + udp_len].to_owned()))
  } else {
    None
  }
}

///|
/// Parse a binary Libpcap file and extract all IPv4/IPv6 UDP datagrams.
pub fn parse_pcap_udp_frames(
  pcap_bytes : BytesView,
) -> Array[UdpCaptureFrame] raise PcapError {
  if pcap_bytes.length() < 24 {
    raise PcapError::TruncatedGlobalHeader
  }
  let magic_le = @crypto.read_u32_le(pcap_bytes, 0)
  let big_endian = if magic_le == 0xa1b2c3d4U || magic_le == 0xa1b23c4dU {
    false
  } else if magic_le == 0xd4c3b2a1U || magic_le == 0x4d3cb2a1U {
    true
  } else {
    raise PcapError::UnsupportedMagic(magic_le)
  }
  let linktype = read_u32_endian(pcap_bytes, 20, big_endian)
  let frames : Array[UdpCaptureFrame] = []
  let mut pos = 24
  let mut frame_no = 0
  let total = pcap_bytes.length()
  while pos < total {
    if pos + 16 > total {
      raise PcapError::TruncatedRecordHeader(offset=pos)
    }
    frame_no = frame_no + 1
    let ts_sec = read_u32_endian(pcap_bytes, pos, big_endian)
    let ts_subsec = read_u32_endian(pcap_bytes, pos + 4, big_endian)
    let incl_len = read_u32_endian(pcap_bytes, pos + 8, big_endian).reinterpret_as_int()
    if incl_len < 0 || pos + 16 + incl_len > total {
      raise PcapError::TruncatedRecordPayload(offset=pos)
    }
    let rec = pcap_bytes[pos + 16:pos + 16 + incl_len]
    if extract_ip_payload(linktype, rec) is Some(ip_slice) {
      if extract_udp_from_ip(ip_slice)
        is Some((src, dst, sport, dport, payload)) {
        frames.push({
          frame_no,
          ts_sec,
          ts_subsec,
          src_ip: src,
          dst_ip: dst,
          src_port: sport,
          dst_port: dport,
          udp_payload: payload,
        })
      }
    }
    pos = pos + 16 + incl_len
  }
  frames
}

///|
/// Build a standards-compliant Little-Endian `LINKTYPE_ETHERNET` (`.pcap`) capture containing IPv4 UDP datagrams,
/// directly readable by Wireshark, `tshark`, and `parse_pcap_udp_frames`.
pub fn build_ipv4_udp_pcap(
  datagrams : Array[(UInt32, Int32, UInt32, Int32, UInt32, UInt32, Bytes)],
) -> Bytes {
  let buf : Array[Byte] = []
  let hdr = FixedArray::make(24, b'\x00')
  @crypto.write_u32_le(hdr, 0, 0xa1b2c3d4U)
  @crypto.write_u32_le(hdr, 4, 0x00040002U) // version 2.4
  @crypto.write_u32_le(hdr, 16, 65535U) // snaplen
  @crypto.write_u32_le(hdr, 20, 1U) // LINKTYPE_ETHERNET
  for i in 0..<24 {
    buf.push(hdr[i])
  }

  for idx, item in datagrams {
    let (src_v4, sport, dst_v4, dport, ts_sec, ts_usec, udp_payload) = item
    let udp_len = 8 + udp_payload.length()
    let ip_len = 20 + udp_len
    let eth_len = 14 + ip_len

    let rec_hdr = FixedArray::make(16, b'\x00')
    @crypto.write_u32_le(rec_hdr, 0, ts_sec)
    @crypto.write_u32_le(rec_hdr, 4, ts_usec)
    @crypto.write_u32_le(rec_hdr, 8, eth_len.reinterpret_as_uint())
    @crypto.write_u32_le(rec_hdr, 12, eth_len.reinterpret_as_uint())
    for i in 0..<16 {
      buf.push(rec_hdr[i])
    }

    let frame = FixedArray::make(eth_len, b'\x00')
    // Synthetic local Ethernet MACs (`02:00:00:00:00:01` / `02:00:00:00:00:02`) + EtherType IPv4 `0x0800`
    frame[0] = b'\x02'
    frame[5] = b'\x02'
    frame[6] = b'\x02'
    frame[11] = b'\x01'
    frame[12] = b'\x08'
    frame[13] = b'\x00'

    // IPv4 header at offset 14
    frame[14] = b'\x45'
    @packet.write_u16_be(frame, 16, ip_len)
    @packet.write_u16_be(frame, 18, (idx + 1) & 0xffff)
    frame[20] = b'\x40'
    frame[22] = b'\x40'
    frame[23] = b'\x11' // UDP
    frame[26] = ((src_v4 >> 24) & 0xffU).to_byte()
    frame[27] = ((src_v4 >> 16) & 0xffU).to_byte()
    frame[28] = ((src_v4 >> 8) & 0xffU).to_byte()
    frame[29] = (src_v4 & 0xffU).to_byte()
    frame[30] = ((dst_v4 >> 24) & 0xffU).to_byte()
    frame[31] = ((dst_v4 >> 16) & 0xffU).to_byte()
    frame[32] = ((dst_v4 >> 8) & 0xffU).to_byte()
    frame[33] = (dst_v4 & 0xffU).to_byte()
    let ip_csum = @packet.internet_checksum(Bytes::from_array(frame)[14:34])
    @packet.write_u16_be(frame, 24, ip_csum)

    // UDP header at offset 34 (checksum 0 = optional in IPv4)
    @packet.write_u16_be(frame, 34, sport & 0xffff)
    @packet.write_u16_be(frame, 36, dport & 0xffff)
    @packet.write_u16_be(frame, 38, udp_len)
    for j in 0..<udp_payload.length() {
      frame[42 + j] = udp_payload[j]
    }
    for j in 0..<eth_len {
      buf.push(frame[j])
    }
  }
  Bytes::from_array(buf)
}
