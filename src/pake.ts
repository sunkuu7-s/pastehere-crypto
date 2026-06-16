/**
 * CPace (balanced PAKE) over ristretto255 + SHA-512, per draft-irtf-cfrg-cpace.
 *
 * Why this exists: pairing must let two devices that share only a short, human
 * code derive a strong shared `transportKey` over the untrusted server, such
 * that the server (a passive *or active* relay) learns nothing that enables an
 * offline guess of the code, and a wrong code / man-in-the-middle simply causes
 * the handshake to fail. The room key then travels encrypted under that
 * transport key. This closes the unauthenticated-key-exchange MITM (CR-1).
 *
 * Byte formats are validated against the official CFRG test vector in
 * `pake.test.ts` — do not change the encodings without re-running it.
 */
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519.js";
import { sha512, sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { randomBytes, randomIV } from "./random";
import { asAB } from "./buf";

const Point = ristretto255.Point;

// ristretto255 / ed25519 group order L.
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

const utf8 = (s: string) => new TextEncoder().encode(s);
const DSI = utf8("CPaceRistretto255");
const DSI_ISK = utf8("CPaceRistretto255_ISK");
// Channel identifier — domain-separates this CPace use from any other.
const CI = utf8("pastehere-pair-v1");
const EMPTY = new Uint8Array(0);
const SHA512_BLOCK = 128;

export type CPaceRole = "initiator" | "responder";

export interface CPaceStart {
  /** Private scalar — stays in memory on this device only. */
  scalar: bigint;
  /** Public message Y = g·scalar (32 bytes), sent to the peer. */
  Y: Uint8Array<ArrayBuffer>;
}

export interface PakeKeys {
  macKey: Uint8Array<ArrayBuffer>;
  encKey: Uint8Array<ArrayBuffer>;
}

export interface SealedKey {
  iv: Uint8Array<ArrayBuffer>;
  box: Uint8Array<ArrayBuffer>;
}

/* ── byte helpers (LEB128 length-prefixed concat, per CPace lv_cat) ────────── */

function lvPrefix(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return Uint8Array.from(out);
}

function lv(bytes: Uint8Array): Uint8Array {
  return concatBytes(lvPrefix(bytes.length), bytes);
}

/* ── generator ─────────────────────────────────────────────────────────────
 * g = MapToRistretto( SHA-512( lv(DSI) ‖ lv(PRS) ‖ lv(ZPAD) ‖ lv(CI) ‖ lv(sid) ) )
 * where ZPAD aligns the hashed prefix to the SHA-512 block (precomputation
 * resistance for the password material). */
function generatorString(prs: Uint8Array, sid: Uint8Array): Uint8Array {
  const lenZpad = Math.max(
    0,
    SHA512_BLOCK - 1 - lv(prs).length - lv(DSI).length,
  );
  const zpad = new Uint8Array(lenZpad);
  return concatBytes(lv(DSI), lv(prs), lv(zpad), lv(CI), lv(sid));
}

// `deriveToCurve` is typed optional in @noble/curves but is always present on
// ristretto255_hasher — assert once at module load so the call site stays clean.
const ristrettoDeriveToCurve = ristretto255_hasher.deriveToCurve;
if (!ristrettoDeriveToCurve) {
  throw new Error("ristretto255 deriveToCurve missing — incompatible @noble/curves");
}

function deriveGenerator(code: string, sid: Uint8Array): InstanceType<typeof Point> {
  const h = sha512(generatorString(utf8(code), sid));
  // RFC 9496 element-derivation map from 64 uniform bytes → ristretto255 point.
  return ristrettoDeriveToCurve!(h);
}

function randomScalar(): bigint {
  // Wide (512-bit) reduction mod L — negligible bias. Never returns 0.
  for (;;) {
    const wide = randomBytes(64);
    let n = 0n;
    for (let i = 0; i < wide.length; i++) n = (n << 8n) | BigInt(wide[i]);
    const s = n % L;
    if (s !== 0n) return s;
  }
}

/* ── handshake ─────────────────────────────────────────────────────────────── */

/** Step 1 (both sides): derive g from the code+sid, pick a scalar, return Y. */
export function cpaceStart(code: string, sid: Uint8Array): CPaceStart {
  const g = deriveGenerator(code, sid);
  const scalar = randomScalar();
  const Y = asAB(g.multiply(scalar).toBytes());
  return { scalar, Y };
}

/**
 * Step 2 (both sides): given our scalar and the peer's Y, derive the 64-byte
 * ISK. `initiatorY`/`responderY` fix the transcript order identically on both
 * devices. Throws if the peer point is invalid or the shared point is identity.
 */
export function cpaceDeriveISK(args: {
  scalar: bigint;
  peerY: Uint8Array;
  sid: Uint8Array;
  initiatorY: Uint8Array;
  responderY: Uint8Array;
  /** Associated data; defaults to empty (pastehere binds none beyond sid). */
  adInitiator?: Uint8Array;
  adResponder?: Uint8Array;
}): Uint8Array<ArrayBuffer> {
  const peer = Point.fromBytes(asAB(args.peerY)); // rejects non-canonical encodings
  const K = peer.multiply(args.scalar);
  if (K.is0()) throw new Error("CPace: degenerate shared point");
  const Kb = K.toBytes();
  const input = concatBytes(
    lv(DSI_ISK),
    lv(args.sid),
    lv(Kb),
    lv(args.initiatorY),
    lv(args.adInitiator ?? EMPTY),
    lv(args.responderY),
    lv(args.adResponder ?? EMPTY),
  );
  return asAB(sha512(input));
}

/* ── key schedule + confirmation ─────────────────────────────────────────── */

export function cpaceKeys(isk: Uint8Array): PakeKeys {
  const macKey = hkdf(sha256, isk, EMPTY, utf8("pastehere-pake-mac-v1"), 32);
  const encKey = hkdf(sha256, isk, EMPTY, utf8("pastehere-pake-enc-v1"), 32);
  return { macKey: asAB(macKey), encKey: asAB(encKey) };
}

/** Mutual key-confirmation tag. Each side proves it derived the same ISK. */
export function confirmTag(macKey: Uint8Array, role: CPaceRole): Uint8Array<ArrayBuffer> {
  return asAB(hmac(sha256, macKey, utf8(`pastehere-confirm-${role}`)));
}

/** Constant-time equality for confirmation tags. */
export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

/* ── room-key transport box (AES-GCM under encKey, sid bound as AAD) ──────── */

export async function sealRoomKey(
  encKey: Uint8Array,
  sid: Uint8Array,
  roomKeyBytes: Uint8Array,
): Promise<SealedKey> {
  const key = await crypto.subtle.importKey(
    "raw",
    asAB(encKey),
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const iv = randomIV();
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: asAB(sid) },
    key,
    asAB(roomKeyBytes),
  );
  return { iv, box: new Uint8Array(ct) as Uint8Array<ArrayBuffer> };
}

export async function openRoomKey(
  encKey: Uint8Array,
  sid: Uint8Array,
  iv: Uint8Array,
  box: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    asAB(encKey),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: asAB(iv), additionalData: asAB(sid) },
    key,
    asAB(box),
  );
  return new Uint8Array(pt) as Uint8Array<ArrayBuffer>;
}

/** Random 16-byte CPace session id (generated by the initiator, sent in init). */
export function randomSid(): Uint8Array<ArrayBuffer> {
  return randomBytes(16);
}

// Exposed for the vector test only. The explicit type narrows deriveGenerator's
// return to the public surface the tests use — without it, declaration emit
// would try to inline @noble's non-exported ristretto Point class (TS4094).
export const _internal: {
  generatorString: (prs: Uint8Array, sid: Uint8Array) => Uint8Array;
  deriveGenerator: (code: string, sid: Uint8Array) => { toBytes(): Uint8Array };
  lv: (bytes: Uint8Array) => Uint8Array;
  L: bigint;
} = { generatorString, deriveGenerator, lv, L };
