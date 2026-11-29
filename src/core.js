// hashkit core: SHA-256 and HMAC-SHA256 written from scratch.
//
// Implementing crypto from scratch is normally a bad idea; the exception is a
// dependency-free tool whose entire purpose is to show the algorithm working,
// and the risk is mitigated the only way it can be: an exhaustive test suite
// against the published FIPS 180-4 and RFC 4231 vectors, run in CI.
// The site never claims to be a hardened crypto library.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

/** SHA-256 over a byte array (Array of ints 0-255 or Uint8Array). Returns 32 bytes as Uint8Array. */
export function sha256(messageBytes) {
  if (!Array.isArray(messageBytes) && !(messageBytes instanceof Uint8Array)) {
    throw new Error("message must be an array of bytes or a Uint8Array");
  }
  // validate BEFORE conversion: Uint8Array.from coerces out-of-range values silently
  for (const b of messageBytes) {
    if (!Number.isInteger(b) || b < 0 || b > 255) throw new Error("bytes must be integers 0-255");
  }
  const msg = messageBytes instanceof Uint8Array ? messageBytes : Uint8Array.from(messageBytes);

  const bitLen = msg.length * 8;
  // padding: 1 bit, zeros to 56 mod 64, then 64-bit big-endian length
  const paddedLen = (((msg.length + 8) >> 6) + 1) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 4, bitLen >>> 0);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000));

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0); odv.setUint32(4, h1); odv.setUint32(8, h2); odv.setUint32(12, h3);
  odv.setUint32(16, h4); odv.setUint32(20, h5); odv.setUint32(24, h6); odv.setUint32(28, h7);
  return out;
}

export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function utf8Bytes(str) {
  if (typeof str !== "string") throw new Error("input must be a string");
  return new TextEncoder().encode(str);
}

/** SHA-256 hex digest of a UTF-8 string. */
export function sha256Hex(text) {
  return toHex(sha256(utf8Bytes(text)));
}

/** HMAC-SHA256 per RFC 2104: block size 64 bytes. */
export function hmacSha256(keyBytes, messageBytes) {
  if (!Array.isArray(keyBytes) && !(keyBytes instanceof Uint8Array)) {
    throw new Error("key must be bytes");
  }
  let key = keyBytes instanceof Uint8Array ? keyBytes : Uint8Array.from(keyBytes);
  if (key.length > 64) key = sha256(key);
  const padded = new Uint8Array(64);
  padded.set(key);

  const ipad = new Uint8Array(64 + messageBytes.length);
  const opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    ipad[i] = padded[i] ^ 0x36;
    opad[i] = padded[i] ^ 0x5c;
  }
  ipad.set(messageBytes, 64);
  opad.set(sha256(ipad), 64);
  return sha256(opad);
}

/** HMAC-SHA256 hex of UTF-8 strings. */
export function hmacSha256Hex(key, message) {
  return toHex(hmacSha256(utf8Bytes(key), utf8Bytes(message)));
}

/** Convenience: hash any of hex/base64 representations from a digest. */
export function toBase64(bytes) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2];
    out += A[b0 >> 2];
    out += A[((b0 & 3) << 4) | ((b1 ?? 0) >> 4)];
    out += b1 === undefined ? "=" : A[((b1 & 15) << 2) | ((b2 ?? 0) >> 6)];
    out += b2 === undefined ? "=" : A[b2 & 63];
  }
  return out;
}

/** Parse a hex string to bytes (even length, hex only). */
export function fromHex(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
