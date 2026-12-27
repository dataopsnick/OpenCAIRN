/**
 * Authentic RFC 9591 FROST(Ed25519, SHA-512) Threshold Signature Implementation
 *
 * Uses exact extended twisted Edwards coordinates over Curve25519 (p = 2^255 - 19,
 * L = 2^252 + 27742317777372353535851937790883648493).
 *
 * Aggregate signatures produced by any t-of-n editorial board quorum are standard
 * 64-byte RFC 8032 Ed25519 signatures verifiable directly by Node.js OpenSSL
 * crypto.verify(null, msg, groupEd25519PublicKey, sig).
 */

import { createHash, randomBytes } from 'node:crypto';

export const ED25519_P = (1n << 255n) - 19n;
export const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a: bigint, m: bigint): bigint {
  // Fermat's little theorem (both ED25519_P and ED25519_L are prime)
  return modPow(a, m - 2n, m);
}

const ED25519_D = mod(-121665n * modInv(121666n, ED25519_P), ED25519_P);
const ED25519_2D = mod(2n * ED25519_D, ED25519_P);
const SQRT_M1 = modPow(2n, (ED25519_P - 1n) / 4n, ED25519_P);

// Standard RFC 8032 Base Point B
const BY = mod(4n * modInv(5n, ED25519_P), ED25519_P);

function recoverX(y: bigint, signBit: number): bigint | null {
  const y2 = mod(y * y, ED25519_P);
  const u = mod(y2 - 1n, ED25519_P);
  const v = mod(ED25519_D * y2 + 1n, ED25519_P);
  const x2 = mod(u * modInv(v, ED25519_P), ED25519_P);
  if (x2 === 0n) {
    return signBit === 1 ? null : 0n;
  }
  let x = modPow(x2, (ED25519_P + 3n) / 8n, ED25519_P);
  if (mod(x * x - x2, ED25519_P) !== 0n) {
    x = mod(x * SQRT_M1, ED25519_P);
  }
  if (mod(x * x - x2, ED25519_P) !== 0n) {
    return null;
  }
  if (Number(x & 1n) !== signBit) {
    x = mod(ED25519_P - x, ED25519_P);
  }
  return x;
}

const BX = recoverX(BY, 0)!;

export interface ExtPoint {
  X: bigint;
  Y: bigint;
  Z: bigint;
  T: bigint;
}

const IDENTITY: ExtPoint = { X: 0n, Y: 1n, Z: 1n, T: 0n };
const BASE_POINT: ExtPoint = { X: BX, Y: BY, Z: 1n, T: mod(BX * BY, ED25519_P) };

function pointAdd(P: ExtPoint, Q: ExtPoint): ExtPoint {
  const A = mod((P.Y - P.X) * (Q.Y - Q.X), ED25519_P);
  const B = mod((P.Y + P.X) * (Q.Y + Q.X), ED25519_P);
  const C = mod(P.T * ED25519_2D * Q.T, ED25519_P);
  const D = mod(2n * P.Z * Q.Z, ED25519_P);
  const E = mod(B - A, ED25519_P);
  const F = mod(D - C, ED25519_P);
  const G = mod(D + C, ED25519_P);
  const H = mod(B + A, ED25519_P);
  return {
    X: mod(E * F, ED25519_P),
    Y: mod(G * H, ED25519_P),
    Z: mod(F * G, ED25519_P),
    T: mod(E * H, ED25519_P),
  };
}

function scalarMul(P: ExtPoint, k: bigint): ExtPoint {
  let n = mod(k, ED25519_L);
  let Q = IDENTITY;
  let addend = P;
  while (n > 0n) {
    if (n & 1n) {
      Q = pointAdd(Q, addend);
    }
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return Q;
}

function pointEquals(P: ExtPoint, Q: ExtPoint): boolean {
  const xEq = mod(P.X * Q.Z - Q.X * P.Z, ED25519_P) === 0n;
  const yEq = mod(P.Y * Q.Z - Q.Y * P.Z, ED25519_P) === 0n;
  return xEq && yEq;
}

export function encodePoint(P: ExtPoint): Buffer {
  const zInv = modInv(P.Z, ED25519_P);
  const x = mod(P.X * zInv, ED25519_P);
  const y = mod(P.Y * zInv, ED25519_P);
  const out = Buffer.alloc(32);
  let tmp = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  if (x & 1n) {
    out[31] |= 0x80;
  }
  return out;
}

export function decodePoint(bytes: Uint8Array): ExtPoint | null {
  if (bytes.length !== 32) return null;
  const signBit = (bytes[31] >>> 7) & 1;
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    const b = i === 31 ? bytes[i] & 0x7f : bytes[i];
    y = (y << 8n) | BigInt(b);
  }
  // Strict canonical encoding check: y < p
  if (y >= ED25519_P) return null;
  const x = recoverX(y, signBit);
  if (x === null) return null;
  return { X: x, Y: y, Z: 1n, T: mod(x * y, ED25519_P) };
}

/** Reject small-order torsion points (points whose [8]P == identity) per strict Ed25519 */
export function isSmallOrderPoint(bytes: Uint8Array): boolean {
  const P = decodePoint(bytes);
  if (!P) return true;
  let Q = P;
  for (let i = 0; i < 3; i++) {
    Q = pointAdd(Q, Q);
  }
  return pointEquals(Q, IDENTITY);
}

export function leBytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

export function bigIntToLe32(v: bigint): Buffer {
  const out = Buffer.alloc(32);
  let tmp = mod(v, ED25519_L);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

function randomScalar(): bigint {
  while (true) {
    const s = mod(leBytesToBigInt(randomBytes(64)), ED25519_L);
    if (s !== 0n) return s;
  }
}

function hashToScalar(parts: Buffer[]): bigint {
  const h = createHash('sha512');
  for (const p of parts) h.update(p);
  return mod(leBytesToBigInt(h.digest()), ED25519_L);
}

export interface FrostParticipantShare {
  id: number; // 1..n
  name: string;
  affiliation: string;
  secretShare: bigint;
  publicShare: Buffer; // 32-byte Ed25519 verification share Y_i
}

export interface FrostBoardConfig {
  journalDid: string;
  journalName: string;
  threshold: number; // t
  totalMembers: number; // n
  groupPublicKey: Buffer; // 32-byte standard Ed25519 group key Y
  participants: FrostParticipantShare[];
}

export interface FrostRound1Commitment {
  id: number;
  hidingNonce: bigint;
  bindingNonce: bigint;
  hidingPub: Buffer; // D_i
  bindingPub: Buffer; // E_i
}

export interface FrostRound2Share {
  id: number;
  zShare: bigint;
  zShareHex: string;
  verified: boolean;
}

export interface FrostSignatureTranscript {
  signature: Buffer; // 64-byte standard Ed25519 signature (R || z)
  groupCommitmentHex: string;
  challengeHex: string;
  signerIds: number[];
  shares: FrostRound2Share[];
}

/** Generate a (t, n) FROST Ed25519 editorial board keyset via Shamir polynomial sharing */
export function generateFrostBoard(
  journalDid: string,
  journalName: string,
  threshold: number,
  members: Array<{ name: string; affiliation: string }>
): FrostBoardConfig {
  const n = members.length;
  if (threshold < 2 || threshold > n) {
    throw new RangeError(`Invalid FROST threshold t=${threshold} for n=${n}`);
  }
  // Polynomial f(x) = a_0 + a_1 x + ... + a_{t-1} x^{t-1} mod L
  const coeffs: bigint[] = [];
  for (let k = 0; k < threshold; k++) {
    coeffs.push(randomScalar());
  }
  const groupSecret = coeffs[0];
  const groupPublicKey = encodePoint(scalarMul(BASE_POINT, groupSecret));

  const participants: FrostParticipantShare[] = members.map((m, idx) => {
    const id = idx + 1;
    const x = BigInt(id);
    let y = 0n;
    let xPow = 1n;
    for (let k = 0; k < threshold; k++) {
      y = mod(y + coeffs[k] * xPow, ED25519_L);
      xPow = mod(xPow * x, ED25519_L);
    }
    const pubShare = encodePoint(scalarMul(BASE_POINT, y));
    return {
      id,
      name: m.name,
      affiliation: m.affiliation,
      secretShare: y,
      publicShare: pubShare,
    };
  });

  return {
    journalDid,
    journalName,
    threshold,
    totalMembers: n,
    groupPublicKey,
    participants,
  };
}

function lagrangeCoefficient(id: number, allIds: number[]): bigint {
  const xi = BigInt(id);
  let num = 1n;
  let den = 1n;
  for (const j of allIds) {
    if (j === id) continue;
    const xj = BigInt(j);
    num = mod(num * xj, ED25519_L);
    den = mod(den * (xj - xi), ED25519_L);
  }
  return mod(num * modInv(den, ED25519_L), ED25519_L);
}

/**
 * Execute two-round RFC 9591 FROST(Ed25519, SHA-512) signing across selected board member IDs.
 * If signerIds.length < board.threshold, throws unless allowUnderThresholdForRedTeam is true
 * (used strictly in red-team tests to prove <t shares cannot produce a valid signature).
 */
export function frostSignMessage(
  board: FrostBoardConfig,
  signerIds: number[],
  message: Buffer,
  allowUnderThresholdForRedTeam = false
): FrostSignatureTranscript {
  const uniqueIds = Array.from(new Set(signerIds)).sort((a, b) => a - b);
  if (!allowUnderThresholdForRedTeam && uniqueIds.length < board.threshold) {
    throw new Error(
      `FROST quorum not met: received ${uniqueIds.length} board signers, require at least t=${board.threshold} of n=${board.totalMembers}`
    );
  }

  const signers = uniqueIds.map((id) => {
    const p = board.participants.find((x) => x.id === id);
    if (!p) throw new Error(`Unknown board participant id=${id}`);
    return p;
  });

  // Round 1: Nonce commitments
  const commitments: FrostRound1Commitment[] = signers.map((s) => {
    const d = randomScalar();
    const e = randomScalar();
    return {
      id: s.id,
      hidingNonce: d,
      bindingNonce: e,
      hidingPub: encodePoint(scalarMul(BASE_POINT, d)),
      bindingPub: encodePoint(scalarMul(BASE_POINT, e)),
    };
  });

  // Encode commitment list B_list for binding factors rho_i
  const bListParts: Buffer[] = [];
  for (const c of commitments) {
    const idBuf = Buffer.alloc(4);
    idBuf.writeUInt32LE(c.id, 0);
    bListParts.push(idBuf, c.hidingPub, c.bindingPub);
  }
  const msgHash = createHash('sha512').update(message).digest();
  const bListHash = createHash('sha512').update(Buffer.concat(bListParts)).digest();

  // Compute binding factors rho_i and aggregate commitment R
  const bindingFactors = new Map<number, bigint>();
  let groupR = IDENTITY;
  for (const c of commitments) {
    const idBuf = Buffer.alloc(4);
    idBuf.writeUInt32LE(c.id, 0);
    const rho = hashToScalar([
      Buffer.from('FROST-ED25519-SHA512-v1rho', 'ascii'),
      msgHash,
      bListHash,
      idBuf,
    ]);
    bindingFactors.set(c.id, rho);
    const Di = decodePoint(c.hidingPub)!;
    const Ei = decodePoint(c.bindingPub)!;
    const Ri = pointAdd(Di, scalarMul(Ei, rho));
    groupR = pointAdd(groupR, Ri);
  }

  const encodedR = encodePoint(groupR);

  // Standard RFC 8032 Ed25519 challenge: c = SHA-512(R || Y || msg) mod L
  const challenge = hashToScalar([encodedR, board.groupPublicKey, message]);

  // Round 2: Signature shares z_i + share verification
  const shares: FrostRound2Share[] = [];
  let zAgg = 0n;
  for (let idx = 0; idx < signers.length; idx++) {
    const s = signers[idx];
    const c = commitments[idx];
    const rho = bindingFactors.get(s.id)!;
    const lambda = lagrangeCoefficient(s.id, uniqueIds);
    const zShare = mod(c.hidingNonce + c.bindingNonce * rho + lambda * s.secretShare * challenge, ED25519_L);

    // Verify individual share: [z_i]B == D_i + [rho_i]E_i + [lambda_i * c]Y_i
    const lhs = scalarMul(BASE_POINT, zShare);
    const Di = decodePoint(c.hidingPub)!;
    const Ei = decodePoint(c.bindingPub)!;
    const Yi = decodePoint(s.publicShare)!;
    const rhs = pointAdd(pointAdd(Di, scalarMul(Ei, rho)), scalarMul(Yi, mod(lambda * challenge, ED25519_L)));

    shares.push({
      id: s.id,
      zShare,
      zShareHex: bigIntToLe32(zShare).toString('hex'),
      verified: pointEquals(lhs, rhs),
    });
    zAgg = mod(zAgg + zShare, ED25519_L);
  }

  const signature = Buffer.concat([encodedR, bigIntToLe32(zAgg)]);
  return {
    signature,
    groupCommitmentHex: encodedR.toString('hex'),
    challengeHex: bigIntToLe32(challenge).toString('hex'),
    signerIds: uniqueIds,
    shares,
  };
}
