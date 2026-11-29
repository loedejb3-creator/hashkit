# hashkit

SHA-256 and HMAC-SHA256 calculator with hex/base64 output — implemented from
scratch in pure JavaScript and verified against the published standard test
vectors. Zero dependencies, fully offline.

## Run the site

Open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8080   # or: npx serve .
```

## Run the tests

```bash
npm install
npm test
```

## Correctness

The implementation is differential-tested, not trusted:

- **FIPS 180-4 vectors**: empty input, `"abc"`, the 448-bit multi-block
  message, and the one-million-`a` long-message vector
- **RFC 4231 HMAC-SHA256 vectors**: short keys, and the larger-than-block-size
  key case (hashed first per RFC 2104)
- **Differential tests**: outputs compared byte-for-byte against Node's native
  `crypto` module across unicode, multi-block boundaries (55/56/57/63/64/65…)
  and long keys
- **Boundary behavior**: out-of-range and fractional bytes are rejected
  *before* `Uint8Array.from` can silently coerce them

## Honest security note

Implementing crypto from scratch is normally the wrong move; this project does
it only because a dependency-free inspection tool is the point, and the risk is
mitigated the only way it can be — exhaustive vector tests in CI. **For
production crypto, use your platform's library.** The site says so too.

## Privacy

All hashing runs locally in the tab. Keys and messages are never uploaded,
logged or stored. No third-party scripts.

## License

MIT
