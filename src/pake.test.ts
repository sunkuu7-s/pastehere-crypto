// Vector + roundtrip tests for the CPace (balanced PAKE) module.
// Run: bun test
import { describe, it, expect } from "bun:test";
import { ristretto255 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  _internal,
  cpaceStart,
  cpaceDeriveISK,
  cpaceKeys,
  confirmTag,
  ctEqual,
  sealRoomKey,
  openRoomKey,
  randomSid,
} from "./pake";

const Point = ristretto255.Point;

function scalarLE(hex: string): bigint {
  const b = hexToBytes(hex);
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
}

// ── Official CFRG vector: G_Ristretto255 / SHA-512 ──────────────────────────
const V = {
  sid: "7e4b4791d6a8ef019b936c79fb7f2c57",
  g: "a6fc82c3b8968fbb2e06fee81ca858586dea50d248f0c7ca6a18b0902a30b36b",
  ya: "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08",
  Ya: "d40fb265a7abeaee7939d91a585fe59f7053f982c296ec413c624c669308f87a",
  yb: "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d",
  Yb: "08bcf6e9777a9c313a3db6daa510f2d398403319c2341bd506a92e672eb7e307",
  ISK:
    "4c5469a16b2364c4b944ebc1a79e51d1674ad47db26e8718154f59faebfaa52d8346f30aa58377117eb20d527f2cbc5c76381f7fd372e89df8239f87f2e02ed1",
};

describe("CPace — official CFRG ristretto255/SHA-512 vector", () => {
  const sid = hexToBytes(V.sid);
  // The vector's channel identifier differs from this module's fixed CI, so we
  // exercise the math directly against the vector's own generator point.
  const g = Point.fromBytes(hexToBytes(V.g));

  it("Ya = g * ya", () => {
    expect(bytesToHex(g.multiply(scalarLE(V.ya)).toBytes())).toBe(V.Ya);
  });

  it("Yb = g * yb", () => {
    expect(bytesToHex(g.multiply(scalarLE(V.yb)).toBytes())).toBe(V.Yb);
  });

  it("ISK matches the vector through cpaceDeriveISK (with ADa/ADb)", () => {
    const isk = cpaceDeriveISK({
      scalar: scalarLE(V.ya),
      peerY: hexToBytes(V.Yb),
      sid,
      initiatorY: hexToBytes(V.Ya),
      responderY: hexToBytes(V.Yb),
      adInitiator: new TextEncoder().encode("ADa"),
      adResponder: new TextEncoder().encode("ADb"),
    });
    expect(bytesToHex(isk)).toBe(V.ISK);
  });
});

describe("CPace — generator derivation", () => {
  const sid = hexToBytes(V.sid);

  it("is deterministic for the same code + sid", () => {
    const a = _internal.deriveGenerator("123456", sid).toBytes();
    const b = _internal.deriveGenerator("123456", sid).toBytes();
    expect(bytesToHex(a)).toBe(bytesToHex(b));
  });

  it("differs by code", () => {
    const a = _internal.deriveGenerator("123456", sid).toBytes();
    const b = _internal.deriveGenerator("000000", sid).toBytes();
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });
});

describe("CPace — end-to-end pairing", () => {
  it("both sides derive the same ISK from the same code, and transport a room key", async () => {
    const code = "428193";
    const sid = randomSid();
    const A = cpaceStart(code, sid);
    const B = cpaceStart(code, sid);

    const iskA = cpaceDeriveISK({ scalar: A.scalar, peerY: B.Y, sid, initiatorY: A.Y, responderY: B.Y });
    const iskB = cpaceDeriveISK({ scalar: B.scalar, peerY: A.Y, sid, initiatorY: A.Y, responderY: B.Y });
    expect(bytesToHex(iskA)).toBe(bytesToHex(iskB));

    const kA = cpaceKeys(iskA);
    const kB = cpaceKeys(iskB);
    expect(ctEqual(confirmTag(kA.macKey, "responder"), confirmTag(kB.macKey, "responder"))).toBe(true);
    expect(ctEqual(confirmTag(kA.macKey, "initiator"), confirmTag(kB.macKey, "initiator"))).toBe(true);

    const roomKey = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await sealRoomKey(kA.encKey, sid, roomKey);
    const opened = await openRoomKey(kB.encKey, sid, sealed.iv, sealed.box);
    expect(bytesToHex(opened)).toBe(bytesToHex(roomKey));
  });

  it("a wrong code makes confirmation fail (MITM / typo detected)", () => {
    const sid = randomSid();
    const A = cpaceStart("123456", sid);
    const Bwrong = cpaceStart("999999", sid);

    const iskA = cpaceDeriveISK({ scalar: A.scalar, peerY: Bwrong.Y, sid, initiatorY: A.Y, responderY: Bwrong.Y });
    const iskB = cpaceDeriveISK({ scalar: Bwrong.scalar, peerY: A.Y, sid, initiatorY: A.Y, responderY: Bwrong.Y });

    const kA = cpaceKeys(iskA);
    const kB = cpaceKeys(iskB);
    expect(ctEqual(confirmTag(kA.macKey, "responder"), confirmTag(kB.macKey, "responder"))).toBe(false);
  });

  it("sealRoomKey binds the sid as AAD — wrong sid fails to open", async () => {
    const code = "111111";
    const sid = randomSid();
    const A = cpaceStart(code, sid);
    const B = cpaceStart(code, sid);
    const kA = cpaceKeys(cpaceDeriveISK({ scalar: A.scalar, peerY: B.Y, sid, initiatorY: A.Y, responderY: B.Y }));
    const kB = cpaceKeys(cpaceDeriveISK({ scalar: B.scalar, peerY: A.Y, sid, initiatorY: A.Y, responderY: B.Y }));

    const sealed = await sealRoomKey(kA.encKey, sid, crypto.getRandomValues(new Uint8Array(32)));
    await expect(openRoomKey(kB.encKey, randomSid(), sealed.iv, sealed.box)).rejects.toThrow();
  });
});
