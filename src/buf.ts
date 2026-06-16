// Convert any Uint8Array to one backed by a fresh ArrayBuffer.
// Needed for WebCrypto under TS6's strict ArrayBuffer/ArrayBufferLike distinction.
export function asAB(u: Uint8Array): Uint8Array<ArrayBuffer> {
  if (
    u.buffer instanceof ArrayBuffer &&
    u.byteOffset === 0 &&
    u.byteLength === u.buffer.byteLength
  ) {
    return u as Uint8Array<ArrayBuffer>;
  }
  const out = new Uint8Array(new ArrayBuffer(u.byteLength));
  out.set(u);
  return out;
}
