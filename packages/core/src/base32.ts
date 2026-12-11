// RFC 4648 Base32 (no padding on encode). Strict on decode.
const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let v = 0;
  let out = "";
  for (const b of bytes) {
    v = ((v << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      out += A[(v >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += A[(v << (5 - bits)) & 31];
  return out;
}

export function base32Decode(input: string): Uint8Array {
  const c = String(input).replace(/[\s=-]/g, "").toUpperCase();
  if (!c.length) throw new Error("Secret is required");
  if (!/^[A-Z2-7]+$/.test(c)) throw new Error("Invalid Base32 character");
  // 8 Base32 characters carry 5 bytes; a remainder of 1, 3 or 6 characters cannot encode whole bytes.
  if ([1, 3, 6].includes(c.length % 8)) throw new Error("Invalid Base32 length");
  let bits = 0;
  let v = 0;
  const out: number[] = [];
  for (const ch of c) {
    v = ((v << 5) | A.indexOf(ch)) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      out.push((v >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}
