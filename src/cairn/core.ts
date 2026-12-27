/**
 * CAIRN v1 Normative Cryptographic Core & Verifier
 *
 * Implements:
 *  - BEP-52 16 KiB SHA-256 Merkle Trees & inclusion proofs
 *  - Strict Ed25519 (RFC 8032 + Brendel et al. S < L & small-order rejection)
 *  - All 11 normative Domain Separation Tags (Table 1)
 *  - Self-certifying did:cairn key-rotation chains (IdentityDoc)
 *  - Double-Blind salted author & private tenure-credit commitments
 *  - Authentic RFC 9474 RSABSSA-SHA384-PSS-Randomized blind reviewer tickets
 *  - RFC 6962 / RFC 9162 Transparency Log with inclusion & consistency proofs
 *  - HRW Consortium Pinning Ring shard placement (Eq. 3)
 *  - Sequential Dependent-Block PoR-Chain Auditor (Algorithm 2)
 */

import {
  constants as cryptoConstants,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import {
  base32LowerEncode,
  CID,
  cidFromDagCbor,
  cidFromRaw,
  dagCborEncode,
} from './cbor.ts';
import { ED25519_L, isSmallOrderPoint, leBytesToBigInt } from './frost.ts';

export const BLOCK_SIZE_16K = 16384;

export const OPEN_LICENSES = new Set<string>([
  'CC-BY-4.0',
  'CC-BY-SA-4.0',
  'CC0-1.0',
  'MIT',
  'Apache-2.0',
]);

export const CAIRN_DST = {
  ID_ROT: 'CAIRN-ID-ROT-v1',
  REV: 'CAIRN-REV-v1',
  AUTH_COMMIT: 'CAIRN-AUTH-COMMIT-v1',
  POOL: 'CAIRN-POOL-v1',
  TICKET: 'CAIRN-TICKET-v1',
  REVIEW: 'CAIRN-REVIEW-v1',
  CREDIT: 'CAIRN-CREDIT-v1',
  DECISION: 'CAIRN-DECISION-v1',
  DEANON: 'CAIRN-DEANON-v1',
  STH: 'CAIRN-STH-v1',
  POR_INIT: 'CAIRN-POR-INIT-v1',
  POR_STEP: 'CAIRN-POR-STEP-v1',
  SHARD: 'CAIRN-SHARD-v1',
} as const;

// DER prefixes for raw 32-byte Ed25519 keys in Node.js crypto
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export interface Ed25519Keypair {
  publicKeyRaw: Buffer; // 32 bytes
  privateKeyRaw: Buffer; // 32 bytes seed
  publicKeyObj: KeyObject;
  privateKeyObj: KeyObject;
}

export function generateEd25519Keypair(): Ed25519Keypair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  return {
    publicKeyRaw: Buffer.from(spki.subarray(spki.length - 32)),
    privateKeyRaw: Buffer.from(pkcs8.subarray(pkcs8.length - 32)),
    publicKeyObj: publicKey,
    privateKeyObj: privateKey,
  };
}

export function ed25519PublicKeyFromRaw(raw32: Uint8Array): KeyObject {
  if (raw32.length !== 32) {
    throw new Error('Ed25519 public key must be exactly 32 bytes');
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(raw32)]),
    format: 'der',
    type: 'spki',
  });
}

export function ed25519PrivateKeyFromRaw(seed32: Uint8Array): KeyObject {
  if (seed32.length !== 32) {
    throw new Error('Ed25519 private key seed must be exactly 32 bytes');
  }
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
    format: 'der',
    type: 'pkcs8',
  });
}

// --- 1. BitTorrent v2 (BEP 52) 16 KiB SHA-256 Merkle Trees ---

export interface Bep52MerkleTree {
  root: Buffer;
  chunks: Buffer[];
  levels: Buffer[][];
}

export type MerkleProofStep = readonly ['L' | 'R', Buffer];

export function bep52MerkleTree(data: Uint8Array): Bep52MerkleTree {
  const buf = Buffer.from(data);
  if (buf.length === 0) {
    return { root: Buffer.alloc(32, 0), chunks: [], levels: [] };
  }
  const chunks: Buffer[] = [];
  for (let i = 0; i < buf.length; i += BLOCK_SIZE_16K) {
    chunks.push(Buffer.from(buf.subarray(i, i + BLOCK_SIZE_16K)));
  }
  const leaves = chunks.map((c) => createHash('sha256').update(c).digest());
  if (leaves.length === 1) {
    return { root: leaves[0], chunks, levels: [leaves] };
  }
  let target = 1;
  while (target < leaves.length) target <<= 1;
  let cur: Buffer[] = [...leaves];
  while (cur.length < target) {
    cur.push(Buffer.alloc(32, 0));
  }
  const levels: Buffer[][] = [cur];
  while (cur.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(createHash('sha256').update(cur[i]).update(cur[i + 1]).digest());
    }
    cur = next;
    levels.push(cur);
  }
  return { root: levels[levels.length - 1][0], chunks, levels };
}

export function bep52Prove(levels: Buffer[][], leafIdx: number): MerkleProofStep[] {
  const proof: MerkleProofStep[] = [];
  let pos = leafIdx;
  for (let lvlIdx = 0; lvlIdx < levels.length - 1; lvlIdx++) {
    const lvl = levels[lvlIdx];
    if (pos % 2 === 0) {
      proof.push(['R', lvl[pos + 1]] as const);
    } else {
      proof.push(['L', lvl[pos - 1]] as const);
    }
    pos = Math.floor(pos / 2);
  }
  return proof;
}

export function bep52Verify(
  block: Uint8Array,
  proof: readonly MerkleProofStep[],
  expectedRoot: Uint8Array
): boolean {
  let cur = createHash('sha256').update(block).digest();
  for (const [side, sib] of proof) {
    const h = createHash('sha256');
    if (side === 'R') {
      h.update(cur).update(sib);
    } else {
      h.update(sib).update(cur);
    }
    cur = h.digest();
  }
  return cur.equals(Buffer.from(expectedRoot));
}

// --- 2. Strict Domain-Separated Ed25519 & Self-Certifying DIDs ---

export function signingPreimage(dst: string, payload: Record<string, unknown>): Buffer {
  const digest = createHash('sha256').update(dagCborEncode(payload)).digest();
  return Buffer.concat([Buffer.from(dst, 'ascii'), Buffer.from([0x00]), digest]);
}

export function signRecord(
  sk: KeyObject,
  dst: string,
  payload: Record<string, unknown>
): Buffer {
  return cryptoSign(null, signingPreimage(dst, payload), sk);
}

/**
 * Strict Ed25519 verification per Brendel et al. (IEEE S&P 2021):
 *  - Enforces 32-byte public key & 64-byte signature
 *  - Rejects non-canonical scalar S >= L
 *  - Rejects non-canonical or small-order torsion public key and R point
 */
export function verifyRecord(
  pkBytes: Uint8Array,
  dst: string,
  payload: Record<string, unknown>,
  sig: Uint8Array
): boolean {
  if (pkBytes.length !== 32 || sig.length !== 64) return false;
  const sScalar = leBytesToBigInt(sig.subarray(32, 64));
  if (sScalar >= ED25519_L) return false;
  if (isSmallOrderPoint(pkBytes)) return false;
  if (isSmallOrderPoint(sig.subarray(0, 32))) return false;
  try {
    const pkObj = ed25519PublicKeyFromRaw(pkBytes);
    return cryptoVerify(null, signingPreimage(dst, payload), pkObj, Buffer.from(sig));
  } catch {
    return false;
  }
}

export function deriveDid(genesisIdentityCid: CID): string {
  const h = createHash('sha256').update(genesisIdentityCid.raw).digest().subarray(0, 20);
  return 'did:cairn:' + base32LowerEncode(h);
}

export interface IdentityDoc {
  v: 1;
  seq: number;
  prev?: CID;
  active_pk: Buffer;
  recovery_pk: Buffer;
  orcid?: string;
  dns_domain?: string;
  ts: number;
  sig: Buffer;
}

export function createGenesisIdentityDoc(params: {
  activeKey: Ed25519Keypair;
  recoveryKey: Ed25519Keypair;
  orcid?: string;
  dnsDomain?: string;
  ts?: number;
}): { doc: IdentityDoc; cid: CID; did: string; bytes: Buffer } {
  const body: Record<string, unknown> = {
    v: 1,
    seq: 0,
    active_pk: params.activeKey.publicKeyRaw,
    recovery_pk: params.recoveryKey.publicKeyRaw,
    ts: params.ts ?? Math.floor(Date.now() / 1000),
  };
  if (params.orcid) body.orcid = params.orcid;
  if (params.dnsDomain) body.dns_domain = params.dnsDomain;
  const sig = signRecord(params.activeKey.privateKeyObj, CAIRN_DST.ID_ROT, body);
  const doc = { ...body, sig } as unknown as IdentityDoc;
  const { cid, bytes } = cidFromDagCbor(doc);
  return { doc, cid, did: deriveDid(cid), bytes };
}

export function rotateIdentityDoc(params: {
  priorDoc: IdentityDoc;
  priorCid: CID;
  signerKey: KeyObject; // either prior active_pk or recovery_pk
  newActiveKey: Ed25519Keypair;
  newRecoveryKey?: Ed25519Keypair;
  orcid?: string;
  dnsDomain?: string;
  ts?: number;
}): { doc: IdentityDoc; cid: CID; bytes: Buffer } {
  const body: Record<string, unknown> = {
    v: 1,
    seq: params.priorDoc.seq + 1,
    prev: params.priorCid,
    active_pk: params.newActiveKey.publicKeyRaw,
    recovery_pk: params.newRecoveryKey ? params.newRecoveryKey.publicKeyRaw : params.priorDoc.recovery_pk,
    ts: params.ts ?? Math.floor(Date.now() / 1000),
  };
  const orcid = params.orcid ?? params.priorDoc.orcid;
  const dns = params.dnsDomain ?? params.priorDoc.dns_domain;
  if (orcid) body.orcid = orcid;
  if (dns) body.dns_domain = dns;
  const sig = signRecord(params.signerKey, CAIRN_DST.ID_ROT, body);
  const doc = { ...body, sig } as unknown as IdentityDoc;
  const { cid, bytes } = cidFromDagCbor(doc);
  return { doc, cid, bytes };
}

export function verifyIdentityChain(docs: IdentityDoc[]): { valid: boolean; did?: string; reason: string } {
  if (docs.length === 0) return { valid: false, reason: 'Empty identity chain' };
  let prevCid: CID | null = null;
  let prevDoc: IdentityDoc | null = null;
  let did = '';
  for (let i = 0; i < docs.length; i++) {
    const doc = docs[i];
    if (doc.seq !== i) {
      return { valid: false, reason: `Sequence discontinuity at index ${i} (got seq=${doc.seq})` };
    }
    const { sig, ...body } = doc;
    if (i === 0) {
      if (doc.prev !== undefined) return { valid: false, reason: 'Genesis IdentityDoc must omit prev' };
      if (!verifyRecord(doc.active_pk, CAIRN_DST.ID_ROT, body, sig)) {
        return { valid: false, reason: 'Invalid genesis self-signature' };
      }
      const { cid } = cidFromDagCbor(doc);
      did = deriveDid(cid);
      prevCid = cid;
      prevDoc = doc;
    } else {
      if (!doc.prev || !prevCid || !doc.prev.equals(prevCid)) {
        return { valid: false, reason: `Broken prev CID link at seq=${i}` };
      }
      const signedByActive = verifyRecord(prevDoc!.active_pk, CAIRN_DST.ID_ROT, body, sig);
      const signedByRecovery = verifyRecord(prevDoc!.recovery_pk, CAIRN_DST.ID_ROT, body, sig);
      if (!signedByActive && !signedByRecovery) {
        return { valid: false, reason: `Rotation seq=${i} not signed by prior active_pk or recovery_pk` };
      }
      prevCid = cidFromDagCbor(doc).cid;
      prevDoc = doc;
    }
  }
  return { valid: true, did, reason: `Verified ${docs.length}-link key-rotation chain` };
}

// --- 3. RFC 9474 RSABSSA-SHA384-PSS-Randomized Blind Reviewer Tickets ---

function bufToBigIntBE(buf: Uint8Array): bigint {
  return BigInt('0x' + Buffer.from(buf).toString('hex'));
}

function bigIntToBufBE(v: bigint, len: number): Buffer {
  const hex = v.toString(16).padStart(len * 2, '0');
  return Buffer.from(hex.slice(hex.length - len * 2), 'hex');
}

function gcdBigInt(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function modPowBigInt(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function modInvExtended(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = ((a % m) + m) % m;
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Value is not invertible modulo N');
  return t < 0n ? t + m : t;
}

function mgf1Sha384(seed: Buffer, length: number): Buffer {
  const chunks: Buffer[] = [];
  let total = 0;
  let counter = 0;
  while (total < length) {
    const cBuf = Buffer.alloc(4);
    cBuf.writeUInt32BE(counter, 0);
    const digest = createHash('sha384').update(seed).update(cBuf).digest();
    chunks.push(digest);
    total += digest.length;
    counter++;
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function emsaPssEncodeSha384(msg: Buffer, emBits: number, saltLen = 48): Buffer {
  const emLen = Math.ceil(emBits / 8);
  const hLen = 48;
  const mHash = createHash('sha384').update(msg).digest();
  const salt = randomBytes(saltLen);
  const h = createHash('sha384')
    .update(Buffer.alloc(8, 0))
    .update(mHash)
    .update(salt)
    .digest();
  const psLen = emLen - saltLen - hLen - 2;
  const db = Buffer.concat([Buffer.alloc(psLen, 0), Buffer.from([0x01]), salt]);
  const mask = mgf1Sha384(h, emLen - hLen - 1);
  const maskedDb = Buffer.alloc(db.length);
  for (let i = 0; i < db.length; i++) {
    maskedDb[i] = db[i] ^ mask[i];
  }
  maskedDb[0] &= 0xff >>> (8 * emLen - emBits);
  return Buffer.concat([maskedDb, h, Buffer.from([0xbc])]);
}

export class RSABlindTicketAuthority {
  readonly keySize: number;
  readonly pkDer: Buffer;
  private readonly n: bigint;
  private readonly d: bigint;
  private readonly kLen: number;
  private zeroized = false;
  readonly claimedInvitees = new Set<string>();

  constructor(keySize = 2048) {
    this.keySize = keySize;
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
      modulusLength: keySize,
      publicExponent: 65537,
    });
    this.pkDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const jwk = privateKey.export({ format: 'jwk' }) as { n: string; d: string };
    this.n = bufToBigIntBE(Buffer.from(jwk.n, 'base64url'));
    this.d = bufToBigIntBE(Buffer.from(jwk.d, 'base64url'));
    this.kLen = Math.ceil(keySize / 8);
  }

  zeroize(): void {
    this.zeroized = true;
  }

  isZeroized(): boolean {
    return this.zeroized;
  }

  static blindRequest(
    pkDer: Buffer,
    msg: Buffer
  ): { blindedMsg: Buffer; rInv: bigint; prefix: Buffer } {
    const pkObj = createPublicKey({ key: pkDer, format: 'der', type: 'spki' });
    const jwk = pkObj.export({ format: 'jwk' }) as { n: string; e: string };
    const nBuf = Buffer.from(jwk.n, 'base64url');
    const n = bufToBigIntBE(nBuf);
    const e = bufToBigIntBE(Buffer.from(jwk.e, 'base64url'));
    const keyBits = nBuf.length * 8;
    const kLen = nBuf.length;

    const prefix = randomBytes(32);
    const em = emsaPssEncodeSha384(Buffer.concat([prefix, msg]), keyBits - 1, 48);
    const m = bufToBigIntBE(em);
    if (gcdBigInt(m, n) !== 1n) {
      throw new Error('Non-coprime RSA message representative');
    }
    let r = 0n;
    while (true) {
      r = bufToBigIntBE(randomBytes(kLen)) % n;
      if (r > 1n && r < n && gcdBigInt(r, n) === 1n) break;
    }
    const blindedInt = (m * modPowBigInt(r, e, n)) % n;
    return {
      blindedMsg: bigIntToBufBE(blindedInt, kLen),
      rInv: modInvExtended(r, n),
      prefix,
    };
  }

  blindSign(inviteeId: string, blindedMsg: Buffer, maxPool: number): Buffer {
    if (this.zeroized) {
      throw new Error('Per-submission RSA blind signing key has been zeroized');
    }
    if (this.claimedInvitees.has(inviteeId) || this.claimedInvitees.size >= maxPool) {
      throw new Error('PermissionError: Invitee already claimed ticket or review pool exhausted');
    }
    const mBlind = bufToBigIntBE(blindedMsg);
    const sBlind = modPowBigInt(mBlind, this.d, this.n);
    this.claimedInvitees.add(inviteeId);
    return bigIntToBufBE(sBlind, this.kLen);
  }

  static finalize(
    pkDer: Buffer,
    msg: Buffer,
    prefix: Buffer,
    blindSig: Buffer,
    rInv: bigint
  ): Buffer {
    const pkObj = createPublicKey({ key: pkDer, format: 'der', type: 'spki' });
    const jwk = pkObj.export({ format: 'jwk' }) as { n: string };
    const nBuf = Buffer.from(jwk.n, 'base64url');
    const n = bufToBigIntBE(nBuf);
    const kLen = nBuf.length;
    const sigInt = (bufToBigIntBE(blindSig) * rInv) % n;
    const sig = bigIntToBufBE(sigInt, kLen);
    if (!RSABlindTicketAuthority.verifyTicket(pkDer, msg, prefix, sig)) {
      throw new Error('Unblinded RFC 9474 ticket failed OpenSSL RSA-PSS verification');
    }
    return sig;
  }

  static verifyTicket(pkDer: Buffer, msg: Buffer, prefix: Buffer, sig: Buffer): boolean {
    try {
      const pkObj = createPublicKey({ key: pkDer, format: 'der', type: 'spki' });
      return cryptoVerify(
        'sha384',
        Buffer.concat([prefix, msg]),
        {
          key: pkObj,
          padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
          saltLength: 48,
        },
        sig
      );
    } catch {
      return false;
    }
  }
}

// --- 4. RFC 6962 / RFC 9162 Append-Only Merkle Transparency Log ---

function hLeaf(d: Uint8Array): Buffer {
  return createHash('sha256').update(Buffer.from([0x00])).update(d).digest();
}

function hNode(l: Buffer, r: Buffer): Buffer {
  return createHash('sha256').update(Buffer.from([0x01])).update(l).update(r).digest();
}

function largestPowerOf2LessThan(n: number): number {
  let k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

export function mth(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) return createHash('sha256').update(Buffer.alloc(0)).digest();
  if (n === 1) return hLeaf(leaves[0]);
  const k = largestPowerOf2LessThan(n);
  return hNode(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

export interface SignedTreeHead {
  v: 1;
  log_id: string;
  tree_size: number;
  ts: number;
  root_hash: Buffer;
  sig: Buffer;
  cosigs: Record<string, Buffer>;
}

export interface LogLeafMeta {
  index: number;
  recordType: string;
  cidStr: string;
  summary: string;
  ts: number;
  leafHashHex: string;
}

export class TransparencyLog {
  readonly logId: string;
  readonly keypair: Ed25519Keypair;
  readonly leaves: Buffer[] = [];
  readonly metadata: LogLeafMeta[] = [];
  private readonly witnesses: Array<{ id: string; keypair: Ed25519Keypair }> = [];

  constructor(logId: string, keypair?: Ed25519Keypair) {
    this.logId = logId;
    this.keypair = keypair ?? generateEd25519Keypair();
  }

  registerWitness(id: string, keypair: Ed25519Keypair): void {
    this.witnesses.push({ id, keypair });
  }

  append(leafBytes: Uint8Array, meta?: { recordType: string; cidStr: string; summary: string }): number {
    const buf = Buffer.from(leafBytes);
    const idx = this.leaves.length;
    this.leaves.push(buf);
    this.metadata.push({
      index: idx,
      recordType: meta?.recordType ?? 'Record',
      cidStr: meta?.cidStr ?? '',
      summary: meta?.summary ?? `Leaf #${idx}`,
      ts: Math.floor(Date.now() / 1000),
      leafHashHex: hLeaf(buf).toString('hex'),
    });
    return idx;
  }

  signedTreeHead(): SignedTreeHead {
    const n = this.leaves.length;
    const ts = Math.floor(Date.now() / 1000);
    const root = mth(this.leaves);
    const headerBuf = Buffer.alloc(16);
    headerBuf.writeBigUInt64BE(BigInt(n), 0);
    headerBuf.writeBigUInt64BE(BigInt(ts), 8);
    const pre = Buffer.concat([Buffer.from(CAIRN_DST.STH, 'ascii'), Buffer.from([0x00]), headerBuf, root]);
    const sig = cryptoSign(null, pre, this.keypair.privateKeyObj);
    const cosigs: Record<string, Buffer> = {};
    for (const w of this.witnesses) {
      cosigs[w.id] = cryptoSign(null, pre, w.keypair.privateKeyObj);
    }
    return {
      v: 1,
      log_id: this.logId,
      tree_size: n,
      ts,
      root_hash: root,
      sig,
      cosigs,
    };
  }

  inclusionProof(idx: number, treeSize?: number): Buffer[] {
    const n = treeSize ?? this.leaves.length;
    if (idx < 0 || idx >= n) throw new RangeError(`Leaf index ${idx} out of bounds for tree size ${n}`);
    const path = (m: number, sub: Buffer[]): Buffer[] => {
      if (sub.length === 1) return [];
      const k = largestPowerOf2LessThan(sub.length);
      return m < k
        ? [...path(m, sub.slice(0, k)), mth(sub.slice(k))]
        : [...path(m - k, sub.slice(k)), mth(sub.slice(0, k))];
    };
    return path(idx, this.leaves.slice(0, n));
  }

  consistencyProof(first: number, second: number): Buffer[] {
    if (first === second) return [];
    if (first <= 0 || first > second || second > this.leaves.length) {
      throw new RangeError(`Invalid consistency bounds first=${first}, second=${second}, size=${this.leaves.length}`);
    }
    const sub = (m: number, slice: Buffer[], complete: boolean): Buffer[] => {
      if (m === slice.length) return complete ? [] : [mth(slice)];
      const k = largestPowerOf2LessThan(slice.length);
      return m <= k
        ? [...sub(m, slice.slice(0, k), complete), mth(slice.slice(k))]
        : [...sub(m - k, slice.slice(k), false), mth(slice.slice(0, k))];
    };
    return sub(first, this.leaves.slice(0, second), true);
  }

  static verifyInclusion(
    leaf: Uint8Array,
    idx: number,
    size: number,
    proof: Buffer[],
    root: Buffer
  ): boolean {
    if (idx < 0 || idx >= size) return false;
    let fn = idx;
    let sn = size - 1;
    let r = hLeaf(leaf);
    for (const p of proof) {
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = hNode(p, r);
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = hNode(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && r.equals(root);
  }

  static verifyConsistency(
    first: number,
    second: number,
    h1: Buffer,
    h2: Buffer,
    proof: Buffer[]
  ): boolean {
    if (first === second) return h1.equals(h2) && proof.length === 0;
    if (first <= 0 || first > second || proof.length === 0) return false;
    let fn = first - 1;
    let sn = second - 1;
    while ((fn & 1) === 1) {
      fn >>= 1;
      sn >>= 1;
    }
    const isPow2 = (first & (first - 1)) === 0;
    let fr = isPow2 ? h1 : proof[0];
    let sr = isPow2 ? h1 : proof[0];
    const start = isPow2 ? 0 : 1;
    for (let i = start; i < proof.length; i++) {
      const c = proof[i];
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = hNode(c, fr);
        sr = hNode(c, sr);
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = hNode(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && fr.equals(h1) && sr.equals(h2);
  }
}

// --- 5. Commitments, Review Verifier, HRW Sharding & PoR-Chain Auditor ---

export function authorCommitment(blindCid: CID, authorDids: string[], salt: Buffer): Buffer {
  return createHash('sha256')
    .update(Buffer.from(CAIRN_DST.AUTH_COMMIT, 'ascii'))
    .update(Buffer.from([0x00]))
    .update(blindCid.raw)
    .update(dagCborEncode(authorDids))
    .update(salt)
    .digest();
}

export function creditCommitment(reviewerDid: string, pkEph: Buffer, salt: Buffer): Buffer {
  return createHash('sha256')
    .update(Buffer.from(CAIRN_DST.CREDIT, 'ascii'))
    .update(Buffer.from([0x00]))
    .update(Buffer.from(reviewerDid, 'utf8'))
    .update(pkEph)
    .update(salt)
    .digest();
}

export function ticketMessage(journalDid: string, submissionCid: CID, pkEph: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(CAIRN_DST.TICKET, 'ascii'),
    Buffer.from([0x00]),
    Buffer.from(journalDid, 'utf8'),
    submissionCid.raw,
    pkEph,
  ]);
}

export function verifyReviewAttestation(
  pool: Record<string, unknown>,
  review: Record<string, unknown>,
  journalPk: Buffer
): { ok: boolean; status: string } {
  const { sig: poolSig, ...poolBody } = pool;
  if (!verifyRecord(journalPk, CAIRN_DST.POOL, poolBody, poolSig as Buffer)) {
    return { ok: false, status: 'REJECT: Invalid ReviewPoolAnnounce board signature' };
  }
  const { sig: revSig, ...revBody } = review;
  const pkEph = review.pk_eph as Buffer;
  if (!verifyRecord(pkEph, CAIRN_DST.REVIEW, revBody, revSig as Buffer)) {
    return { ok: false, status: 'REJECT: Invalid ephemeral reviewer signature' };
  }
  const msg = ticketMessage(pool.journal_did as string, review.submission_cid as CID, pkEph);
  if (pool.mode === 'blind_rsa') {
    const ok = RSABlindTicketAuthority.verifyTicket(
      pool.pk_blind_der as Buffer,
      msg,
      review.ticket_prefix as Buffer,
      review.ticket_sig as Buffer
    );
    return ok
      ? { ok: true, status: 'PASS_BLIND_RSA' }
      : { ok: false, status: 'REJECT: Invalid RFC 9474 blind ticket' };
  }
  return { ok: false, status: 'REJECT: Unsupported pool mode' };
}

export interface LibraryNodeInfo {
  peerId: string;
  institution: string;
  asn: number;
  country: string;
  gatewayUrl: string;
  status: 'active' | 'degraded';
  consecutiveFailures: number;
  lastPorMs: number | null;
}

/**
 * Rendezvous (HRW) Hashing placement (Eq. 3) with jurisdictional diversity constraints:
 * at most 2 replicas per ASN and at most 4 per country.
 */
export function hrwAssignShards(
  cidRaw: Buffer,
  libraries: LibraryNodeInfo[],
  rRep = 12
): Array<LibraryNodeInfo & { weightHex: string }> {
  const scored = libraries
    .filter((l) => l.status === 'active')
    .map((lib) => {
      const digest = createHash('sha256')
        .update(Buffer.from(CAIRN_DST.SHARD, 'ascii'))
        .update(cidRaw)
        .update(Buffer.from(lib.peerId, 'utf8'))
        .digest();
      const weight = digest.readBigUInt64BE(0);
      return { lib, weight, weightHex: digest.subarray(0, 8).toString('hex') };
    })
    .sort((a, b) => (b.weight > a.weight ? 1 : b.weight < a.weight ? -1 : 0));

  const selected: Array<LibraryNodeInfo & { weightHex: string }> = [];
  const asnCounts = new Map<number, number>();
  const ccCounts = new Map<string, number>();

  for (const item of scored) {
    if (selected.length >= rRep) break;
    const aCount = asnCounts.get(item.lib.asn) ?? 0;
    const cCount = ccCounts.get(item.lib.country) ?? 0;
    if (aCount >= 2 || cCount >= 4) continue;
    asnCounts.set(item.lib.asn, aCount + 1);
    ccCounts.set(item.lib.country, cCount + 1);
    selected.push({ ...item.lib, weightHex: item.weightHex });
  }
  return selected;
}

export interface PorTranscriptStep {
  step: number;
  blockIndex: number;
  block: Buffer;
  proof: MerkleProofStep[];
}

export function verifyPorChain(params: {
  sthRoot: Buffer;
  epoch: number;
  peerId: string;
  nonce: Buffer;
  blockRoots: Buffer[];
  transcript: Array<{ block: Buffer; proof: MerkleProofStep[] }>;
  elapsedMs: number;
  maxMs?: number;
}): { ok: boolean; status: string; finalChainHashHex: string } {
  const maxMs = params.maxMs ?? 500.0;
  if (params.elapsedMs > maxMs) {
    return {
      ok: false,
      status: `REJECT: PoR timeout ${params.elapsedMs.toFixed(1)}ms > ${maxMs.toFixed(1)}ms (possible WAN proxy outsourcing)`,
      finalChainHashHex: '',
    };
  }
  const mU = params.blockRoots.length;
  if (mU === 0) {
    return { ok: false, status: 'REJECT: Empty block index', finalChainHashHex: '' };
  }
  const epochBuf = Buffer.alloc(8);
  epochBuf.writeBigUInt64BE(BigInt(params.epoch), 0);
  let h = createHash('sha256')
    .update(Buffer.from(CAIRN_DST.POR_INIT, 'ascii'))
    .update(Buffer.from([0x00]))
    .update(params.sthRoot)
    .update(epochBuf)
    .update(Buffer.from(params.peerId, 'utf8'))
    .update(params.nonce)
    .digest();

  for (let step = 0; step < params.transcript.length; step++) {
    const { block, proof } = params.transcript[step];
    const idx = Number(h.readBigUInt64BE(0) % BigInt(mU));
    if (!bep52Verify(block, proof, params.blockRoots[idx])) {
      return {
        ok: false,
        status: `REJECT: BEP-52 Merkle inclusion failed at step ${step} (block index ${idx})`,
        finalChainHashHex: h.toString('hex'),
      };
    }
    h = createHash('sha256')
      .update(Buffer.from(CAIRN_DST.POR_STEP, 'ascii'))
      .update(Buffer.from([0x00]))
      .update(h)
      .update(block)
      .digest();
  }
  return {
    ok: true,
    status: `PASS_POR_CHAIN (q=${params.transcript.length}, ${params.elapsedMs.toFixed(2)}ms <= ${maxMs}ms)`,
    finalChainHashHex: h.toString('hex'),
  };
}

export { CID, cidFromDagCbor, cidFromRaw, dagCborEncode };
