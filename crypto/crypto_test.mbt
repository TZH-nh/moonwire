///|
test "hex and base64 RFC 4648 roundtrip and strictness" {
  inspect(@crypto.to_base64(b""), content="")
  inspect(@crypto.to_base64(b"f"), content="Zg==")
  inspect(@crypto.to_base64(b"fo"), content="Zm8=")
  inspect(@crypto.to_base64(b"foo"), content="Zm9v")
  inspect(@crypto.to_base64(b"foob"), content="Zm9vYg==")
  inspect(@crypto.to_base64(b"fooba"), content="Zm9vYmE=")
  inspect(@crypto.to_base64(b"foobar"), content="Zm9vYmFy")

  let decoded = @crypto.from_base64("Zm9vYmFy")
  assert_eq(decoded, b"foobar")

  let key32 = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let b64 = @crypto.to_base64(key32)
  assert_eq(b64.length(), 44)
  assert_eq(@crypto.from_base64(b64), key32)

  // Non-canonical tail bits in 2-pad Base64 must fail
  try @crypto.from_base64("Zh==") catch {
    @crypto.CryptoError::InvalidBase64(_) => ()
    _ => fail("expected InvalidBase64")
  } noraise {
    _ => fail("expected non-canonical base64 to fail")
  }
}

///|
test "BLAKE2s RFC 7693 unkeyed, keyed, streaming, and KDF" {
  // RFC 7693 empty string
  let h_empty = @crypto.blake2s_256(b"")
  inspect(
    @crypto.to_hex(h_empty),
    content="69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
  )

  // RFC 7693 Appendix B: "abc"
  let h_abc = @crypto.blake2s_256(b"abc")
  inspect(
    @crypto.to_hex(h_abc),
    content="508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
  )

  // Streaming chunk-by-chunk across >64B boundary matches single-shot
  let long_msg = FixedArray::make(150, b'\x00')
  for i in 0..<150 {
    long_msg[i] = (i & 0xff).to_byte()
  }
  let long_bytes = Bytes::from_array(long_msg)
  let st = @crypto.Blake2s::new(out_len=32)
  st.update(long_bytes[:17])
  st.update(long_bytes[17:64])
  st.update(long_bytes[64:129])
  st.update(long_bytes[129:])
  assert_eq(st.finalize(), @crypto.blake2s_256(long_bytes))

  // Keyed BLAKE2s (32-byte key 00..1f, empty and non-empty message)
  let key32_arr = FixedArray::make(32, b'\x00')
  for i in 0..<32 {
    key32_arr[i] = i.to_byte()
  }
  let key32 = Bytes::from_array(key32_arr)
  let keyed_empty = @crypto.blake2s(b"", out_len=32, key=key32)
  inspect(
    @crypto.to_hex(keyed_empty),
    content="48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
  )
  let mac16 = @crypto.wg_mac(key32, b"WireGuard mac1 test")
  assert_eq(mac16.length(), 16)
  let cookie16 = key32[:16]
  let mac2 = @crypto.wg_mac(cookie16, b"WireGuard mac2 test")
  assert_eq(mac2.length(), 16)

  // Kdf1 / Kdf2 / Kdf3 prefix consistency
  let k1 = @crypto.kdf1(key32, b"input")
  let (k2_a, k2_b) = @crypto.kdf2(key32, b"input")
  let (k3_a, k3_b, k3_c) = @crypto.kdf3(key32, b"input")
  assert_eq(k1, k2_a)
  assert_eq(k2_a, k3_a)
  assert_eq(k2_b, k3_b)
  assert_true(!@crypto.ct_eq(k3_b, k3_c))
}

///|
test "Poly1305 and ChaCha20-Poly1305 RFC 8439 official vectors" {
  // RFC 8439 §2.5.2 Poly1305 test vector
  let poly_key = @crypto.from_hex(
    "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
  )
  let poly_msg = b"Cryptographic Forum Research Group"
  let poly_tag = @crypto.poly1305_mac(poly_key, poly_msg)
  inspect(@crypto.to_hex(poly_tag), content="a8061dc1305136c6c22b8baf0c0127a9")

  // RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD test vector
  let aead_key = @crypto.from_hex(
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
  )
  let nonce = @crypto.from_hex("070000004041424344454647")
  let aad = @crypto.from_hex("50515253c0c1c2c3c4c5c6c7")
  let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  let ct_and_tag = @crypto.chacha20_poly1305_seal(
    aead_key, nonce, plaintext, aad,
  )
  let expected_ct = @crypto.from_hex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
  )
  let expected_tag = @crypto.from_hex("1ae10b594f09e26a7e902ecbd0600691")
  assert_eq(ct_and_tag, @crypto.concat2(expected_ct, expected_tag))

  let opened = @crypto.chacha20_poly1305_open(aead_key, nonce, ct_and_tag, aad)
  assert_eq(opened, plaintext)

  // Tamper check on AAD
  try
    @crypto.chacha20_poly1305_open(
      aead_key,
      nonce,
      ct_and_tag,
      @crypto.from_hex("50515253c0c1c2c3c4c5c6c8"),
    )
  catch {
    @crypto.CryptoError::AuthenticationFailed => ()
    _ => fail("expected AuthenticationFailed")
  } noraise {
    _ => fail("expected tampered AAD to fail")
  }
}

///|
test "HChaCha20 and XChaCha20-Poly1305 draft-irtf-cfrg-xchacha vectors" {
  // §2.2.1 HChaCha20 test vector
  let hkey = @crypto.from_hex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  )
  let hnonce = @crypto.from_hex("000000090000004a0000000031415927")
  let subkey = @crypto.hchacha20(hkey, hnonce)
  inspect(
    @crypto.to_hex(subkey),
    content="82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
  )

  // Appendix A.3.1 XChaCha20-Poly1305 AEAD test vector
  let xkey = @crypto.from_hex(
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
  )
  let xnonce = @crypto.from_hex(
    "404142434445464748494a4b4c4d4e4f5051525354555657",
  )
  let xaad = @crypto.from_hex("50515253c0c1c2c3c4c5c6c7")
  let xplain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  let x_ct_and_tag = @crypto.xchacha20_poly1305_seal(xkey, xnonce, xplain, xaad)
  let xexpected_tag = @crypto.from_hex("c0875924c1c7987947deafd8780acf49")
  assert_eq(x_ct_and_tag[x_ct_and_tag.length() - 16:].to_owned(), xexpected_tag)
  assert_eq(
    @crypto.xchacha20_poly1305_open(xkey, xnonce, x_ct_and_tag, xaad),
    xplain,
  )
}

///|
test "X25519 RFC 7748 vectors, 1000-step ladder, and low-order rejection" {
  // RFC 7748 §5.2 test vector 1
  let s1 = @crypto.from_hex(
    "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
  )
  let u1 = @crypto.from_hex(
    "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
  )
  inspect(
    @crypto.to_hex(@crypto.x25519_dh(s1, u1)),
    content="c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
  )

  // RFC 7748 §6.1 Alice-Bob key exchange
  let alice_priv = @crypto.from_hex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
  )
  let bob_priv = @crypto.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
  )
  let alice_pub = @crypto.x25519_public_key(alice_priv)
  let bob_pub = @crypto.x25519_public_key(bob_priv)
  inspect(
    @crypto.to_hex(alice_pub),
    content="8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
  )
  inspect(
    @crypto.to_hex(bob_pub),
    content="de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
  )
  let shared_ab = @crypto.x25519_dh(alice_priv, bob_pub)
  let shared_ba = @crypto.x25519_dh(bob_priv, alice_pub)
  assert_eq(shared_ab, shared_ba)
  inspect(
    @crypto.to_hex(shared_ab),
    content="4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
  )

  // RFC 7748 §5.2 iterated test (1 iteration and 1,000 iterations)
  let base9 = FixedArray::make(32, b'\x00')
  base9[0] = b'\x09'
  let mut k = Bytes::from_array(base9)
  let mut u = Bytes::from_array(base9)
  let first_k = @crypto.x25519_raw(k, u)
  inspect(
    @crypto.to_hex(first_k),
    content="422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
  )
  u = k
  k = first_k
  for _ in 1..<1000 {
    let next_k = @crypto.x25519_raw(k, u)
    u = k
    k = next_k
  }
  inspect(
    @crypto.to_hex(k),
    content="684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
  )

  // Low-order point (all zeros and small-order point u=1) must be rejected by x25519_dh
  let zero_pt = Bytes::from_array(FixedArray::make(32, b'\x00'))
  try @crypto.x25519_dh(alice_priv, zero_pt) catch {
    @crypto.CryptoError::LowOrderPoint => ()
    _ => fail("expected LowOrderPoint")
  } noraise {
    _ => fail("expected zero point to be rejected")
  }
  let one_arr = FixedArray::make(32, b'\x00')
  one_arr[0] = b'\x01'
  try @crypto.x25519_dh(alice_priv, Bytes::from_array(one_arr)) catch {
    @crypto.CryptoError::LowOrderPoint => ()
    _ => fail("expected LowOrderPoint")
  } noraise {
    _ => fail("expected order-4 point u=1 to be rejected")
  }
}

///|
test "SipHash-2-4 official Aumasson-Bernstein reference vectors" {
  let key_arr = FixedArray::make(16, b'\x00')
  for i in 0..<16 {
    key_arr[i] = i.to_byte()
  }
  let key = Bytes::from_array(key_arr)
  assert_eq(@crypto.siphash24(key, b""), 0x726fdb47dd0e0e31UL)

  let msg15_arr = FixedArray::make(15, b'\x00')
  for i in 0..<15 {
    msg15_arr[i] = i.to_byte()
  }
  assert_eq(
    @crypto.siphash24(key, Bytes::from_array(msg15_arr)),
    0xa129ca6149be45e5UL,
  )
}
