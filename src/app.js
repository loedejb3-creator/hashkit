import { sha256Hex, hmacSha256Hex, toBase64, fromHex } from "./core.js";

const $msg = document.getElementById("msg");
const $shaOut = document.getElementById("shaOut");
const $hmacKey = document.getElementById("hmacKey");
const $hmacMsg = document.getElementById("hmacMsg");
const $hmacOut = document.getElementById("hmacOut");

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function outRow(hex) {
  const bytes = (() => { try { return fromHex(hex); } catch { return null; } })();
  const b64 = bytes ? toBase64(bytes) : "";
  const b64safe = b64.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
  return (
    '<div class="digest">' +
    '<div class="label">hex</div><pre class="val">' + esc(hex) + "</pre>" +
    '<button class="cpy" data-v="' + esc(hex) + '" type="button">copy</button>' +
    "</div>" +
    '<div class="digest">' +
    '<div class="label">base64</div><pre class="val">' + esc(b64) + "</pre>" +
    '<button class="cpy" data-v="' + b64safe + '" type="button">copy</button>' +
    "</div>" +
    '<div class="digest">' +
    '<div class="label">length</div><div class="val">' + bytes.length + " bytes · 256 bits</div>" +
    "</div>"
  );
}

function updateSha() {
  $shaOut.innerHTML = outRow(sha256Hex($msg.value));
}

function updateHmac() {
  try {
    $hmacOut.innerHTML = outRow(hmacSha256Hex($hmacKey.value, $hmacMsg.value));
  } catch (e) {
    $hmacOut.innerHTML = '<div class="digest"><div class="label">error</div><div class="val">' +
      esc(e.message) + "</div></div>";
  }
}

document.getElementById("tabSha").addEventListener("click", () => {
  document.getElementById("paneSha").classList.remove("hidden");
  document.getElementById("paneHmac").classList.add("hidden");
  document.getElementById("tabSha").classList.add("active");
  document.getElementById("tabHmac").classList.remove("active");
  updateSha();
});
document.getElementById("tabHmac").addEventListener("click", () => {
  document.getElementById("paneHmac").classList.remove("hidden");
  document.getElementById("paneSha").classList.add("hidden");
  document.getElementById("tabHmac").classList.add("active");
  document.getElementById("tabSha").classList.remove("active");
  updateHmac();
});

$msg.addEventListener("input", updateSha);
$hmacKey.addEventListener("input", updateHmac);
$hmacMsg.addEventListener("input", updateHmac);

document.body.addEventListener("click", async (e) => {
  const btn = e.target.closest("button.cpy");
  if (!btn) return;
  await navigator.clipboard.writeText(btn.dataset.v);
  btn.textContent = "copied";
  setTimeout(() => (btn.textContent = "copy"), 1000);
});

updateSha();
