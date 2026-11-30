///|
fn rotl64(x : UInt64, n : Int32) -> UInt64 {
  (x << n) | (x >> (64 - n))
}

///|
fn sip_round(state : FixedArray[UInt64]) -> Unit {
  state[0] = state[0] + state[1]
  state[1] = rotl64(state[1], 13)
  state[1] = state[1] ^ state[0]
  state[0] = rotl64(state[0], 32)
  state[2] = state[2] + state[3]
  state[3] = rotl64(state[3], 16)
  state[3] = state[3] ^ state[2]
  state[0] = state[0] + state[3]
  state[3] = rotl64(state[3], 21)
  state[3] = state[3] ^ state[0]
  state[2] = state[2] + state[1]
  state[1] = rotl64(state[1], 17)
  state[1] = state[1] ^ state[2]
  state[2] = rotl64(state[2], 32)
}

///|
/// SipHash-2-4 pseudorandom function: 16-byte key + arbitrary message -> 64-bit MAC.
pub fn siphash24(
  key16 : BytesView,
  msg : BytesView,
) -> UInt64 raise CryptoError {
  if key16.length() != 16 {
    raise CryptoError::InvalidKeyLength(expected=16, actual=key16.length())
  }
  let k0 = read_u64_le(key16, 0)
  let k1 = read_u64_le(key16, 8)
  let state : FixedArray[UInt64] = [
    k0 ^ 0x736f6d6570736575UL,
    k1 ^ 0x646f72616e646f6dUL,
    k0 ^ 0x6c7967656e657261UL,
    k1 ^ 0x7465646279746573UL,
  ]
  let len = msg.length()
  let blocks = len / 8
  for i in 0..<blocks {
    let m = read_u64_le(msg, i * 8)
    state[3] = state[3] ^ m
    sip_round(state)
    sip_round(state)
    state[0] = state[0] ^ m
  }
  let mut b = (len.to_uint64() & 0xffUL) << 56
  let tail_base = blocks * 8
  let rem = len - tail_base
  for i in 0..<rem {
    b = b | (msg[tail_base + i].to_uint64() << (i * 8))
  }
  state[3] = state[3] ^ b
  sip_round(state)
  sip_round(state)
  state[0] = state[0] ^ b
  state[2] = state[2] ^ 0xffUL
  sip_round(state)
  sip_round(state)
  sip_round(state)
  sip_round(state)
  state[0] ^ state[1] ^ state[2] ^ state[3]
}
