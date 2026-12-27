/**
 * Strict IPLD DAG-CBOR (0x71) & CIDv1 (0x55 raw / 0x71 dag-cbor) implementation
 * Conforms to RFC 8949 Section 4.2.1 Core Deterministic Encoding + IPLD DAG-CBOR rules:
 *  - Definite-length encodings only
 *  - Shortest canonical integers (floats strictly forbidden -> TypeError)
 *  - Map keys must be UTF-8 strings, sorted length-first then lexicographically by UTF-8 bytes
 *  - IPLD links encoded exclusively as CBOR Tag 42 wrapping 0x00 || 36-byte CIDv1
 *  - Absent optional fields must be omitted (null/undefined forbidden)
 */

import { createHash } from 'node:crypto';

export const CIDV1_RAW_PREFIX = Buffer.from([0x01, 0x55, 0x12, 0x20]);
export const CIDV1_DAG_CBOR_PREFIX = Buffer.from([0x01, 0x71, 0x12, 0x20]);

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const BASE32_LOOKUP: Record<string, number> = {};
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_LOOKUP[BASE32_ALPHABET[i]] = i;
}

export function base32LowerEncode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32LowerDecode(str: string): Buffer {
  const clean = str.toLowerCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const idx = BASE32_LOOKUP[ch];
    if (idx === undefined) {
      throw new Error(`Invalid base32lower character: '${ch}'`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export class CID {
  readonly raw: Buffer;

  constructor(raw: Uint8Array) {
    const buf = Buffer.from(raw);
    if (buf.length !== 36 || buf[0] !== 0x01 || buf[2] !== 0x12 || buf[3] !== 0x20) {
      throw new Error('Invalid CAIRN CIDv1 header (expected 36 bytes: 0x01 <codec> 0x12 0x20 <sha256>)');
    }
    if (buf[1] !== 0x55 && buf[1] !== 0x71) {
      throw new Error(`Unsupported CIDv1 codec 0x${buf[1].toString(16)}; expected 0x55 (raw) or 0x71 (dag-cbor)`);
    }
    this.raw = buf;
  }

  get codec(): number {
    return this.raw[1];
  }

  get digest(): Buffer {
    return this.raw.subarray(4);
  }

  toString(): string {
    return 'b' + base32LowerEncode(this.raw);
  }

  toJSON(): string {
    return this.toString();
  }

  equals(other: CID): boolean {
    return this.raw.equals(other.raw);
  }

  static fromString(s: string): CID {
    if (!s.startsWith('b')) {
      throw new Error("CAIRN CIDv1 must use base32lower multibase prefix 'b'");
    }
    const raw = base32LowerDecode(s.slice(1));
    return new CID(raw);
  }
}

function encodeUintHeader(majorType: number, value: bigint): Buffer {
  const mt = majorType << 5;
  if (value < 0n) {
    throw new RangeError('Unsigned CBOR argument cannot be negative');
  }
  if (value < 24n) {
    return Buffer.from([mt | Number(value)]);
  }
  if (value <= 0xffn) {
    return Buffer.from([mt | 24, Number(value)]);
  }
  if (value <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = mt | 25;
    b.writeUInt16BE(Number(value), 1);
    return b;
  }
  if (value <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = mt | 26;
    b.writeUInt32BE(Number(value), 1);
    return b;
  }
  if (value <= 0xffffffffffffffffn) {
    const b = Buffer.alloc(9);
    b[0] = mt | 27;
    b.writeBigUInt64BE(value, 1);
    return b;
  }
  throw new RangeError('CBOR integer exceeds uint64 range (Tag 2/3 bignums forbidden in DAG-CBOR)');
}

function encodeValue(val: unknown, chunks: Buffer[]): void {
  if (val === null || val === undefined) {
    throw new TypeError('Null/undefined forbidden in strict CAIRN DAG-CBOR: omit absent optional fields');
  }
  if (typeof val === 'boolean') {
    chunks.push(Buffer.from([val ? 0xf5 : 0xf4]));
    return;
  }
  if (typeof val === 'number') {
    if (!Number.isInteger(val) || !Number.isFinite(val)) {
      throw new TypeError('Floating-point values are strictly forbidden in CAIRN DAG-CBOR');
    }
    if (!Number.isSafeInteger(val)) {
      throw new RangeError('Unsafe JS integer; pass BigInt for 64-bit values');
    }
    const bi = BigInt(val);
    if (bi >= 0n) {
      chunks.push(encodeUintHeader(0, bi));
    } else {
      chunks.push(encodeUintHeader(1, -1n - bi));
    }
    return;
  }
  if (typeof val === 'bigint') {
    if (val >= 0n) {
      chunks.push(encodeUintHeader(0, val));
    } else {
      chunks.push(encodeUintHeader(1, -1n - val));
    }
    return;
  }
  if (typeof val === 'string') {
    const utf8 = Buffer.from(val, 'utf8');
    chunks.push(encodeUintHeader(3, BigInt(utf8.length)), utf8);
    return;
  }
  if (val instanceof CID) {
    // CBOR Tag 42 (0xd8 0x2a) wrapping byte string (0x00 || raw_cid_bytes)
    chunks.push(encodeUintHeader(6, 42n));
    const tagged = Buffer.concat([Buffer.from([0x00]), val.raw]);
    chunks.push(encodeUintHeader(2, BigInt(tagged.length)), tagged);
    return;
  }
  if (val instanceof Uint8Array || Buffer.isBuffer(val)) {
    const buf = Buffer.from(val);
    chunks.push(encodeUintHeader(2, BigInt(buf.length)), buf);
    return;
  }
  if (Array.isArray(val)) {
    chunks.push(encodeUintHeader(4, BigInt(val.length)));
    for (let i = 0; i < val.length; i++) {
      encodeValue(val[i], chunks);
    }
    return;
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val as Record<string, unknown>);
    const keyed = entries.map(([k, v]) => {
      if (v === undefined || v === null) {
        throw new TypeError(`Omit absent field '${k}' instead of serializing null/undefined`);
      }
      const keyUtf8 = Buffer.from(k, 'utf8');
      return { k, keyUtf8, v };
    });

    // RFC 8949 Section 4.2.1 Core Deterministic key order:
    // shorter UTF-8 byte length first; equal lengths sorted bytewise lexicographically
    keyed.sort((a, b) => {
      if (a.keyUtf8.length !== b.keyUtf8.length) {
        return a.keyUtf8.length - b.keyUtf8.length;
      }
      return Buffer.compare(a.keyUtf8, b.keyUtf8);
    });

    chunks.push(encodeUintHeader(5, BigInt(keyed.length)));
    for (const item of keyed) {
      chunks.push(encodeUintHeader(3, BigInt(item.keyUtf8.length)), item.keyUtf8);
      encodeValue(item.v, chunks);
    }
    return;
  }
  throw new TypeError(`Unsupported type in DAG-CBOR: ${typeof val}`);
}

export function dagCborEncode(obj: unknown): Buffer {
  const chunks: Buffer[] = [];
  encodeValue(obj, chunks);
  return Buffer.concat(chunks);
}

class Decoder {
  private readonly buf: Buffer;
  private offset = 0;

  constructor(buf: Buffer) {
    this.buf = buf;
  }

  private readByte(): number {
    if (this.offset >= this.buf.length) {
      throw new Error('Unexpected EOF in DAG-CBOR stream');
    }
    return this.buf[this.offset++];
  }

  private readArg(ai: number): bigint {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) return BigInt(this.readByte());
    if (ai === 25) {
      if (this.offset + 2 > this.buf.length) throw new Error('Unexpected EOF reading uint16');
      const v = this.buf.readUInt16BE(this.offset);
      this.offset += 2;
      return BigInt(v);
    }
    if (ai === 26) {
      if (this.offset + 4 > this.buf.length) throw new Error('Unexpected EOF reading uint32');
      const v = this.buf.readUInt32BE(this.offset);
      this.offset += 4;
      return BigInt(v);
    }
    if (ai === 27) {
      if (this.offset + 8 > this.buf.length) throw new Error('Unexpected EOF reading uint64');
      const v = this.buf.readBigUInt64BE(this.offset);
      this.offset += 8;
      return v;
    }
    throw new Error(`Indefinite-length or reserved CBOR additional info ${ai} forbidden in DAG-CBOR`);
  }

  decode(): unknown {
    const initial = this.readByte();
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    switch (major) {
      case 0: {
        const v = this.readArg(ai);
        return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
      }
      case 1: {
        const v = -1n - this.readArg(ai);
        return v >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(v) : v;
      }
      case 2: {
        const len = Number(this.readArg(ai));
        if (this.offset + len > this.buf.length) throw new Error('Unexpected EOF reading bstr');
        const out = Buffer.from(this.buf.subarray(this.offset, this.offset + len));
        this.offset += len;
        return out;
      }
      case 3: {
        const len = Number(this.readArg(ai));
        if (this.offset + len > this.buf.length) throw new Error('Unexpected EOF reading tstr');
        const out = this.buf.subarray(this.offset, this.offset + len).toString('utf8');
        this.offset += len;
        return out;
      }
      case 4: {
        const len = Number(this.readArg(ai));
        const arr: unknown[] = [];
        for (let i = 0; i < len; i++) {
          arr.push(this.decode());
        }
        return arr;
      }
      case 5: {
        const len = Number(this.readArg(ai));
        const obj: Record<string, unknown> = {};
        for (let i = 0; i < len; i++) {
          const k = this.decode();
          if (typeof k !== 'string') {
            throw new Error('DAG-CBOR map keys must be UTF-8 strings');
          }
          obj[k] = this.decode();
        }
        return obj;
      }
      case 6: {
        const tag = this.readArg(ai);
        if (tag !== 42n) {
          throw new Error(`Unsupported CBOR tag ${tag.toString()}; only Tag 42 (CID) permitted`);
        }
        const inner = this.decode();
        if (!Buffer.isBuffer(inner) || inner.length !== 37 || inner[0] !== 0x00) {
          throw new Error('Invalid Tag 42 CID encoding (expected 0x00 prefix + 36-byte CIDv1)');
        }
        return new CID(inner.subarray(1));
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        throw new Error(`CBOR simple/float value ${ai} forbidden in strict CAIRN DAG-CBOR`);
      }
      default:
        throw new Error(`Invalid CBOR major type ${major}`);
    }
  }

  assertConsumed(): void {
    if (this.offset !== this.buf.length) {
      throw new Error(`Trailing ${this.buf.length - this.offset} bytes in DAG-CBOR payload`);
    }
  }
}

export function dagCborDecode(buf: Uint8Array): unknown {
  const d = new Decoder(Buffer.from(buf));
  const val = d.decode();
  d.assertConsumed();
  return val;
}

export function cidFromDagCbor(obj: unknown): { cid: CID; bytes: Buffer } {
  const bytes = dagCborEncode(obj);
  const digest = createHash('sha256').update(bytes).digest();
  return {
    cid: new CID(Buffer.concat([CIDV1_DAG_CBOR_PREFIX, digest])),
    bytes,
  };
}

export function cidFromRaw(data: Uint8Array): CID {
  const digest = createHash('sha256').update(data).digest();
  return new CID(Buffer.concat([CIDV1_RAW_PREFIX, digest]));
}
