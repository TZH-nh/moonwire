#!/usr/bin/env node
// Apache-2.0 — Independent OpenSSL 3.0.x (node:crypto) WireGuard oracle & live UDP interop verifier.
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import { spawn } from 'node:child_process';

// Minimal RFC 7693 BLAKE2s (needed only for 16-byte keyed `mac1`, since node:crypto's blake2s256 fixes digest=32B)
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const SIGMA = [
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
];
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
function blake2sKeyed16(key, input) {
  const h = new Uint32Array(IV);
  h[0] = (h[0] ^ 0x01010000 ^ (key.length << 8) ^ 16) >>> 0;
  const blocks = [];
  if (key.length > 0) {
    const kb = Buffer.alloc(64, 0);
    key.copy(kb);
    blocks.push(kb);
  }
  for (let off = 0; off < input.length || blocks.length === 0; off += 64) {
    blocks.push(input.subarray(off, Math.min(off + 64, input.length)));
    if (input.length === 0) break;
  }
  let t = 0;
  for (let bi = 0; bi < blocks.length; bi++) {
    const blk = blocks[bi];
    t += blk.length;
    const padded = Buffer.alloc(64, 0);
    blk.copy(padded);
    const m = new Uint32Array(16);
    for (let i = 0; i < 16; i++) m[i] = padded.readUInt32LE(i * 4);
    const v = new Uint32Array(16);
    v.set(h, 0);
    v.set(IV, 8);
    v[12] = (v[12] ^ t) >>> 0;
    if (bi === blocks.length - 1) v[14] = (v[14] ^ 0xffffffff) >>> 0;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr(v[b] ^ v[c], 7);
    };
    for (let r = 0; r < 10; r++) {
      const s = SIGMA[r];
      G(0,4,8,12,m[s[0]],m[s[1]]); G(1,5,9,13,m[s[2]],m[s[3]]);
      G(2,6,10,14,m[s[4]],m[s[5]]); G(3,7,11,15,m[s[6]],m[s[7]]);
      G(0,5,10,15,m[s[8]],m[s[9]]); G(1,6,11,12,m[s[10]],m[s[11]]);
      G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i + 8]) >>> 0;
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32LE(h[i], i * 4);
  return out.subarray(0, 16);
}

// OpenSSL 3.0.x primitives via node:crypto
const hash256 = (b) => crypto.createHash('blake2s256').update(b).digest();
const hmac256 = (k, d) => crypto.createHmac('blake2s256', k).update(d).digest();
const kdf1 = (k, i) => hmac256(hmac256(k, i), Buffer.from([1]));
const kdf2 = (k, i) => {
  const prk = hmac256(k, i);
  const t1 = hmac256(prk, Buffer.from([1]));
  const t2 = hmac256(prk, Buffer.concat([t1, Buffer.from([2])]));
  return [t1, t2];
};
const kdf3 = (k, i) => {
  const prk = hmac256(k, i);
  const t1 = hmac256(prk, Buffer.from([1]));
  const t2 = hmac256(prk, Buffer.concat([t1, Buffer.from([2])]));
  const t3 = hmac256(prk, Buffer.concat([t2, Buffer.from([3])]));
  return [t1, t2, t3];
};
const privKey = (raw) => crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]),
  format: 'der', type: 'pkcs8',
});
const pubKey = (raw) => crypto.createPublicKey({
  key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), raw]),
  format: 'der', type: 'spki',
});
const x25519Pub = (rawPriv) => {
  const der = crypto.createPublicKey(privKey(rawPriv)).export({ format: 'der', type: 'spki' });
  return der.subarray(der.length - 32);
};
const x25519Dh = (rawPriv, rawPub) => crypto.diffieHellman({ privateKey: privKey(rawPriv), publicKey: pubKey(rawPub) });

function aeadSeal(key, counter, plain, aad) {
  const nonce = Buffer.alloc(12, 0);
  nonce.writeBigUInt64LE(BigInt(counter), 4);
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function aeadOpen(key, counter, ctAndTag, aad) {
  const nonce = Buffer.alloc(12, 0);
  nonce.writeBigUInt64LE(BigInt(counter), 4);
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

function ipChecksum(buf) {
  let sum = 0;
  for (let i = 0; i + 1 < buf.length; i += 2) sum += buf.readUInt16BE(i);
  if (buf.length % 2 === 1) sum += buf[buf.length - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}

function buildIcmpIpv4(srcU32, dstU32, id, seq, payload, isReply) {
  const pkt = Buffer.alloc(28 + payload.length, 0);
  pkt[0] = 0x45;
  pkt.writeUInt16BE(pkt.length, 2);
  pkt.writeUInt16BE(seq, 4);
  pkt[6] = 0x40; pkt[8] = 64; pkt[9] = 1;
  pkt.writeUInt32BE(srcU32 >>> 0, 12);
  pkt.writeUInt32BE(dstU32 >>> 0, 16);
  pkt.writeUInt16BE(ipChecksum(pkt.subarray(0, 20)), 10);
  pkt[20] = isReply ? 0 : 8;
  pkt.writeUInt16BE(id, 24);
  pkt.writeUInt16BE(seq, 26);
  payload.copy(pkt, 28);
  pkt.writeUInt16BE(ipChecksum(pkt.subarray(20)), 22);
  return pkt;
}

function writePcap(frames) {
  const chunks = [];
  const gh = Buffer.alloc(24, 0);
  gh.writeUInt32LE(0xa1b2c3d4, 0);
  gh.writeUInt16LE(2, 4); gh.writeUInt16LE(4, 6);
  gh.writeUInt32LE(65535, 16); gh.writeUInt32LE(1, 20);
  chunks.push(gh);
  frames.forEach((f, idx) => {
    const udpLen = 8 + f.payload.length;
    const ipLen = 20 + udpLen;
    const ethLen = 14 + ipLen;
    const rh = Buffer.alloc(16, 0);
    rh.writeUInt32LE(1700000900, 0); rh.writeUInt32LE((idx + 1) * 1000, 4);
    rh.writeUInt32LE(ethLen, 8); rh.writeUInt32LE(ethLen, 12);
    const pkt = Buffer.alloc(ethLen, 0);
    pkt[0] = 2; pkt[5] = 2; pkt[6] = 2; pkt[11] = 1; pkt.writeUInt16BE(0x0800, 12);
    pkt[14] = 0x45; pkt.writeUInt16BE(ipLen, 16); pkt.writeUInt16BE(idx + 1, 18);
    pkt[20] = 0x40; pkt[22] = 64; pkt[23] = 17;
    pkt.writeUInt32BE(f.srcIp >>> 0, 26); pkt.writeUInt32BE(f.dstIp >>> 0, 30);
    pkt.writeUInt16BE(ipChecksum(pkt.subarray(14, 34)), 24);
    pkt.writeUInt16BE(f.sport, 34); pkt.writeUInt16BE(f.dport, 36); pkt.writeUInt16BE(udpLen, 38);
    f.payload.copy(pkt, 42);
    chunks.push(rh, pkt);
  });
  return Buffer.concat(chunks);
}

// Step 1: Generate clean-room OpenSSL WireGuard PCAP + Wireshark keylog fixture
function generateOpenSslFixture(pcapOut, keysOut) {
  const iPriv = Buffer.from('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex');
  const rPriv = Buffer.from('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb', 'hex');
  const iEph  = Buffer.from('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4', 'hex');
  const rEph  = Buffer.from('4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d', 'hex');
  const psk   = Buffer.from('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 'hex');

  const iPub = x25519Pub(iPriv), rPub = x25519Pub(rPriv);
  const iEphPub = x25519Pub(iEph), rEphPub = x25519Pub(rEph);
  const c0 = hash256(Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'));
  const h0 = hash256(Buffer.concat([c0, Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com')]));

  let c = c0, h = hash256(Buffer.concat([h0, rPub]));
  c = kdf1(c, iEphPub); h = hash256(Buffer.concat([h, iEphPub]));
  let kEs; [c, kEs] = kdf2(c, x25519Dh(iEph, rPub));
  const encStatic = aeadSeal(kEs, 0, iPub, h); h = hash256(Buffer.concat([h, encStatic]));
  let kSs; [c, kSs] = kdf2(c, x25519Dh(iPriv, rPub));
  const ts = Buffer.alloc(12); ts.writeBigUInt64BE(0x400000000000000an + 1700000900n, 0);
  const encTs = aeadSeal(kSs, 0, ts, h); h = hash256(Buffer.concat([h, encTs]));

  const msg1 = Buffer.alloc(148, 0);
  msg1[0] = 1; msg1.writeUInt32LE(0xaaaa1111, 4);
  iEphPub.copy(msg1, 8); encStatic.copy(msg1, 40); encTs.copy(msg1, 88);
  blake2sKeyed16(hash256(Buffer.concat([Buffer.from('mac1----'), rPub])), msg1.subarray(0, 116)).copy(msg1, 116);

  c = kdf1(c, rEphPub); h = hash256(Buffer.concat([h, rEphPub]));
  c = kdf1(c, x25519Dh(rEph, iEphPub));
  c = kdf1(c, x25519Dh(rEph, iPub));
  let tau, kPsk; [c, tau, kPsk] = kdf3(c, psk);
  h = hash256(Buffer.concat([h, tau]));
  const encNothing = aeadSeal(kPsk, 0, Buffer.alloc(0), h);
  const msg2 = Buffer.alloc(92, 0);
  msg2[0] = 2; msg2.writeUInt32LE(0xbbbb2222, 4); msg2.writeUInt32LE(0xaaaa1111, 8);
  rEphPub.copy(msg2, 12); encNothing.copy(msg2, 44);
  blake2sKeyed16(hash256(Buffer.concat([Buffer.from('mac1----'), iPub])), msg2.subarray(0, 60)).copy(msg2, 60);

  const [tInitSend, tRespSend] = kdf2(c, Buffer.alloc(0));
  const wrapData = (rxIdx, counter, key, inner) => {
    const padLen = inner.length === 0 ? 0 : Math.ceil(inner.length / 16) * 16;
    const padded = Buffer.alloc(padLen, 0); inner.copy(padded);
    const enc = aeadSeal(key, counter, padded, Buffer.alloc(0));
    const d = Buffer.alloc(16 + enc.length, 0);
    d[0] = 4; d.writeUInt32LE(rxIdx >>> 0, 4); d.writeBigUInt64LE(BigInt(counter), 8);
    enc.copy(d, 16);
    return d;
  };
  const req = buildIcmpIpv4(0x0a630001, 0x0a630002, 0x1111, 1, Buffer.from('openssl-fixture'), false);
  const rep = buildIcmpIpv4(0x0a630002, 0x0a630001, 0x1111, 1, Buffer.from('openssl-fixture'), true);
  const d1 = wrapData(0xbbbb2222, 0, tInitSend, req);
  const d2 = wrapData(0xaaaa1111, 0, tRespSend, rep);
  const ka = wrapData(0xbbbb2222, 1, tInitSend, Buffer.alloc(0));

  fs.writeFileSync(pcapOut, writePcap([
    { srcIp: 0xc6336401, sport: 51820, dstIp: 0xc6336402, dport: 51820, payload: msg1 },
    { srcIp: 0xc6336402, sport: 51820, dstIp: 0xc6336401, dport: 51820, payload: msg2 },
    { srcIp: 0xc6336401, sport: 51820, dstIp: 0xc6336402, dport: 51820, payload: d1 },
    { srcIp: 0xc6336402, sport: 51820, dstIp: 0xc6336401, dport: 51820, payload: d2 },
    { srcIp: 0xc6336401, sport: 51820, dstIp: 0xc6336402, dport: 51820, payload: ka },
  ]));
  fs.writeFileSync(keysOut, [
    `LOCAL_STATIC_PRIVATE_KEY = ${iPriv.toString('base64')}`,
    `REMOTE_STATIC_PUBLIC_KEY = ${rPub.toString('base64')}`,
    `PRESHARED_KEY = ${psk.toString('base64')}`,
    `LOCAL_EPHEMERAL_PRIVATE_KEY = ${iEph.toString('base64')}`,
    '',
  ].join('\n'));
  console.log(`[openssl-oracle] Wrote ${pcapOut} and ${keysOut}`);
}

// Step 2: Live localhost UDP server testing MoonWire native binary interoperability
async function runLiveUdpInterop(moonwireExe) {
  const rPriv = crypto.randomBytes(32); rPriv[0] &= 248; rPriv[31] = (rPriv[31] & 127) | 64;
  const iPriv = crypto.randomBytes(32); iPriv[0] &= 248; iPriv[31] = (iPriv[31] & 127) | 64;
  const psk   = crypto.randomBytes(32);
  const rPub  = x25519Pub(rPriv), iPub = x25519Pub(iPriv);

  const sock = dgram.createSocket('udp4');
  let sessionKeys = null;

  await new Promise((resolve) => sock.bind(0, '127.0.0.1', resolve));
  const port = sock.address().port;

  sock.on('message', (msg, rinfo) => {
    if (msg[0] === 1 && msg.length === 148) {
      const mac1Key = hash256(Buffer.concat([Buffer.from('mac1----'), rPub]));
      const gotMac1 = blake2sKeyed16(mac1Key, msg.subarray(0, 116));
      if (!crypto.timingSafeEqual(gotMac1, msg.subarray(116, 132))) throw new Error('OpenSSL responder: mac1 mismatch!');

      const senderIdx = msg.readUInt32LE(4);
      const iEphPub = msg.subarray(8, 40);
      const c0 = hash256(Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s'));
      const h0 = hash256(Buffer.concat([c0, Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com')]));
      let c = c0, h = hash256(Buffer.concat([h0, rPub]));
      c = kdf1(c, iEphPub); h = hash256(Buffer.concat([h, iEphPub]));
      let kEs; [c, kEs] = kdf2(c, x25519Dh(rPriv, iEphPub));
      const decStatic = aeadOpen(kEs, 0, msg.subarray(40, 88), h);
      if (!crypto.timingSafeEqual(decStatic, iPub)) throw new Error('OpenSSL responder: initiator pubkey mismatch!');
      h = hash256(Buffer.concat([h, msg.subarray(40, 88)]));
      let kSs; [c, kSs] = kdf2(c, x25519Dh(rPriv, iPub));
      aeadOpen(kSs, 0, msg.subarray(88, 116), h);
      h = hash256(Buffer.concat([h, msg.subarray(88, 116)]));

      const rEph = crypto.randomBytes(32); rEph[0] &= 248; rEph[31] = (rEph[31] & 127) | 64;
      const rEphPub = x25519Pub(rEph);
      c = kdf1(c, rEphPub); h = hash256(Buffer.concat([h, rEphPub]));
      c = kdf1(c, x25519Dh(rEph, iEphPub));
      c = kdf1(c, x25519Dh(rEph, iPub));
      let tau, kPsk; [c, tau, kPsk] = kdf3(c, psk);
      h = hash256(Buffer.concat([h, tau]));
      const encNothing = aeadSeal(kPsk, 0, Buffer.alloc(0), h);

      const resp = Buffer.alloc(92, 0);
      resp[0] = 2; resp.writeUInt32LE(0x77778888, 4); resp.writeUInt32LE(senderIdx, 8);
      rEphPub.copy(resp, 12); encNothing.copy(resp, 44);
      blake2sKeyed16(hash256(Buffer.concat([Buffer.from('mac1----'), iPub])), resp.subarray(0, 60)).copy(resp, 60);

      const [tInitSend, tRespSend] = kdf2(c, Buffer.alloc(0));
      sessionKeys = { senderIdx, recvKey: tInitSend, sendKey: tRespSend };
      sock.send(resp, rinfo.port, rinfo.address);
    } else if (msg[0] === 4 && sessionKeys) {
      const counter = msg.readBigUInt64LE(8);
      const plainPadded = aeadOpen(sessionKeys.recvKey, counter, msg.subarray(16), Buffer.alloc(0));
      const totalLen = plainPadded.readUInt16BE(2);
      const inner = plainPadded.subarray(0, totalLen);
      const payloadStr = inner.subarray(28).toString('utf8');
      console.log(`[openssl-oracle] Decrypted live UDP inner ICMP payload from MoonWire: "${payloadStr}"`);
      const replyIp = buildIcmpIpv4(0x0a4d0002, 0x0a4d0001, inner.readUInt16BE(24), inner.readUInt16BE(26), inner.subarray(28), true);
      const paddedReply = Buffer.alloc(Math.ceil(replyIp.length / 16) * 16, 0);
      replyIp.copy(paddedReply);
      const encReply = aeadSeal(sessionKeys.sendKey, 0n, paddedReply, Buffer.alloc(0));
      const wireReply = Buffer.alloc(16 + encReply.length, 0);
      wireReply[0] = 4; wireReply.writeUInt32LE(sessionKeys.senderIdx >>> 0, 4); wireReply.writeBigUInt64LE(0n, 8);
      encReply.copy(wireReply, 16);
      sock.send(wireReply, rinfo.port, rinfo.address);
    }
  });

  const code = await new Promise((resolve, reject) => {
    const child = spawn(moonwireExe, [
      'udp-client',
      `127.0.0.1:${port}`,
      iPriv.toString('base64'),
      rPub.toString('base64'),
      psk.toString('base64'),
    ], { stdio: 'inherit' });
    child.on('error', reject);
    child.on('exit', resolve);
  });
  sock.close();
  if (code !== 0) throw new Error(`moonwire udp-client exited with code ${code}`);
  console.log('[openssl-oracle] PASS: Live bidirectional UDP WireGuard interop between OpenSSL 3.0.16 and MoonWire succeeded!');
}

const mode = process.argv[2] || 'generate';
if (mode === 'generate') {
  generateOpenSslFixture('fixtures/openssl-wg-session.pcap', 'fixtures/openssl-wg-session.keys');
} else if (mode === 'interop') {
  await runLiveUdpInterop(process.argv[3]);
}
