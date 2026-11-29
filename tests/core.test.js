import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { sha256, sha256Hex, hmacSha256, hmacSha256Hex, toHex, toBase64, fromHex, utf8Bytes } from "../src/core.js";

// FIPS 180-4 test vectors
const FIPS = [
  ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  ["abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"],
];

for (const [input, expected] of FIPS) {
  test("sha256 FIPS vector: " + JSON.stringify(input.slice(0, 20)), () => {
    assert.equal(sha256Hex(input), expected);
  });
}

test("sha256('a' x 1,000,000) matches FIPS multi-block vector", () => {
  // FIPS expected: cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0
  const bytes = utf8Bytes("a".repeat(1_000_000));
  assert.equal(toHex(sha256(bytes)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
});

test("implementation agrees with node:crypto on assorted inputs", () => {
  const samples = ["hello", "The quick brown fox", "\u00e9\u4e2d\u6587 emoji \u{1F600}", "a".repeat(64), "z".repeat(65), "x".repeat(123)];
  for (const s of samples) {
    const expected = crypto.createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256Hex(s), expected, s.slice(0, 20));
  }
});

test("message length boundary cases (multi-block padding)", () => {
  for (const len of [55, 56, 57, 63, 64, 65, 119, 120, 121]) {
    const s = "m".repeat(len);
    const expected = crypto.createHash("sha256").update(s).digest("hex");
    assert.equal(sha256Hex(s), expected, "len=" + len);
  }
});

test("rejects non-byte inputs", () => {
  assert.throws(() => sha256("not bytes"), /array of bytes/);
  assert.throws(() => sha256([1, -2]), /integers 0-255/);
  assert.throws(() => sha256([1.5]), /integers 0-255/);
  assert.throws(() => sha256([256]), /integers 0-255/);
});

test("utf8Bytes rejects non-strings", () => {
  assert.throws(() => utf8Bytes(42));
});

// RFC 4231 HMAC-SHA256 test vectors
const RFC4231 = [
  ["0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "Hi There",
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"],
  ["4a656665", "what do ya want for nothing?",
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"],
  [ // key longer than block size (131 bytes of 0xaa) -> hashed first
    "aa".repeat(131),
    "Test Using Larger Than Block-Size Key - Hash Key First",
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"],
];

for (const [keyHex, msg, expected] of RFC4231) {
  test("hmac-sha256 RFC 4231 vector: " + msg.slice(0, 25), () => {
    const mac = toHex(hmacSha256(fromHex(keyHex), utf8Bytes(msg)));
    assert.equal(mac, expected);
  });
}

test("hmac agrees with node:crypto", () => {
  for (const [key, msg] of [["secret", "message"], ["k".repeat(100), "long key test"], ["", "empty key"]]) {
    const expected = crypto.createHmac("sha256", Buffer.from(key, "utf8")).update(msg, "utf8").digest("hex");
    assert.equal(hmacSha256Hex(key, msg), expected, JSON.stringify(key));
  }
});

test("hmac rejects non-byte keys", () => {
  assert.throws(() => hmacSha256("string key", utf8Bytes("m")), /key must be bytes/);
});

test("toHex / fromHex round-trip", () => {
  const bytes = Uint8Array.from([0, 1, 254, 255]);
  assert.equal(toHex(bytes), "0001feff");
  assert.deepEqual([...fromHex("0001feff")], [0, 1, 254, 255]);
  assert.deepEqual([...fromHex("0001FEFF")], [0, 1, 254, 255]);
});

test("fromHex rejects bad input", () => {
  assert.throws(() => fromHex("abc"), /invalid hex/);
  assert.throws(() => fromHex("zz"), /invalid hex/);
  assert.throws(() => fromHex(""), /invalid hex/);
  assert.throws(() => fromHex(null), /invalid hex/);
});

test("toBase64 matches standard encoding", () => {
  assert.equal(toBase64(Uint8Array.from([0x14, 0x10, 0x41])), "FBBB");
  // canonical check via Buffer
  assert.equal(toBase64(Uint8Array.from([0xfb, 0x14, 0x09, 0x41])), Buffer.from([0xfb, 0x14, 0x09, 0x41]).toString("base64"));
  assert.equal(toBase64(Uint8Array.from([0])), Buffer.from([0]).toString("base64"));
  assert.equal(toBase64(Uint8Array.from([0, 0])), Buffer.from([0, 0]).toString("base64"));
  assert.equal(toBase64(Uint8Array.from([0, 0, 0])), "AAAA");
});

test("digest determinism", () => {
  assert.equal(sha256Hex("same"), sha256Hex("same"));
  assert.notEqual(sha256Hex("same"), sha256Hex("same "));
});
