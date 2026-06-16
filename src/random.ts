export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(n));
  crypto.getRandomValues(out);
  return out;
}

export function randomIV(): Uint8Array<ArrayBuffer> {
  return randomBytes(12);
}

export const PAIRING_CODE_LENGTH = 6;

export function randomPairingCode(): string {
  // 6 decimal digits, uniform. Rejection-sample to avoid modulo bias.
  const max = 1_000_000;
  const limit = Math.floor(0xffffffff / max) * max;
  while (true) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return String(buf[0] % max).padStart(PAIRING_CODE_LENGTH, "0");
    }
  }
}

export async function hashCode(code: string): Promise<Uint8Array<ArrayBuffer>> {
  const data = new TextEncoder().encode(code);
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return new Uint8Array(digest);
}
