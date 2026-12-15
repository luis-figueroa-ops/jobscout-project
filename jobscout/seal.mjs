// AES-256-GCM with the same Web Crypto API the job board page uses (Python's standard library has no AES).
// Called by private_scores.py. Reads one JSON object on stdin, so the key never appears in a command line:
//   {"op": "seal", "key": b64, "aad": text, "data": b64}              -> {"iv": b64, "ct": b64}
//   {"op": "open", "key": b64, "aad": text, "iv": b64, "ct": b64}     -> {"data": b64}, or exit code 1
import { webcrypto as crypto } from "node:crypto";

const unb64 = s => new Uint8Array(Buffer.from(s, "base64"));
const b64 = b => Buffer.from(b).toString("base64");

let input = "";
for await (const chunk of process.stdin.setEncoding("utf8")) input += chunk;
const m = JSON.parse(input);
const key = await crypto.subtle.importKey("raw", unb64(m.key), "AES-GCM", false, ["encrypt", "decrypt"]);
const params = iv => ({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(m.aad) });

if (m.op === "seal") {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // fresh for every file
  console.log(JSON.stringify({ iv: b64(iv), ct: b64(await crypto.subtle.encrypt(params(iv), key, unb64(m.data))) }));
} else {
  try {
    console.log(JSON.stringify({ data: b64(await crypto.subtle.decrypt(params(unb64(m.iv)), key, unb64(m.ct))) }));
  } catch {
    console.error("wrong key, or the file was changed");
    process.exitCode = 1;
  }
}
