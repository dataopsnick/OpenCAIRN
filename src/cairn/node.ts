/**
 * CAIRN v1 Live Protocol Node, Curated Pinning Store & Overlay Journal Engine
 *
 * Maintains live cryptographically authentic records:
 *  - Self-certifying did:cairn identities with Ed25519 key-rotation chains
 *  - Two (3-of-5) RFC 9591 FROST overlay editorial boards
 *  - Seeded & user-submitted scholarly manuscripts across all lifecycle stages
 *  - Authentic RFC 9474 RSABSSA-SHA384-PSS-Randomized blind reviewer ticket pools
 *  - RFC 6962 / RFC 9162 Transparency Log with 4 library witness cosignatures
 *  - 16-institution Global Consortium Pinning Ring with HRW sharding & PoR-Chain blocks
 */

import { createHash, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { CID, cidFromDagCbor, cidFromRaw, dagCborDecode, dagCborEncode } from './cbor.ts';
import {
  authorCommitment,
  bep52MerkleTree,
  bep52Prove,
  CAIRN_DST,
  createGenesisIdentityDoc,
  creditCommitment,
  type Ed25519Keypair,
  generateEd25519Keypair,
  hrwAssignShards,
  type IdentityDoc,
  type LibraryNodeInfo,
  OPEN_LICENSES,
  rotateIdentityDoc,
  RSABlindTicketAuthority,
  signRecord,
  ticketMessage,
  TransparencyLog,
  verifyIdentityChain,
  verifyPorChain,
  verifyRecord,
  verifyReviewAttestation,
} from './core.ts';
import { type FrostBoardConfig, frostSignMessage, generateFrostBoard } from './frost.ts';

export interface StoredIdentity {
  did: string;
  displayName: string;
  affiliation: string;
  role: 'author' | 'reviewer' | 'editor';
  orcid?: string;
  dnsDomain?: string;
  docs: Array<{ doc: IdentityDoc; cidStr: string; rotatedBy: 'genesis' | 'active_pk' | 'recovery_pk' }>;
  activeKey: Ed25519Keypair;
  recoveryKey: Ed25519Keypair;
}

export interface StoredReview {
  reviewCid: string;
  poolCid: string;
  submissionCid: string;
  pkEphHex: string;
  ticketPrefixHex: string;
  ticketSigHex: string;
  bodyCid: string;
  reviewText: string;
  scores: { novelty: number; soundness: number; clarity: number };
  creditCommitHex?: string;
  privateCreditSecret?: { reviewerDid: string; reviewerName: string; saltHex: string };
  creditOpened?: boolean;
  ts: number;
  verified: boolean;
  verifyStatus: string;
  logIndex: number;
  rawRecord: Record<string, unknown>;
}

export interface StoredDecision {
  decisionCid: string;
  journalDid: string;
  journalName: string;
  submissionCid: string;
  decision: 'ACCEPT' | 'REJECT' | 'RETRACT';
  reviewCids: string[];
  rationaleCid: string;
  rationaleText: string;
  volume?: string;
  ts: number;
  sigHex: string;
  signerIds: number[];
  signerNames: string[];
  threshold: number;
  totalMembers: number;
  verified: boolean;
  logIndex: number;
}

export interface StoredPaper {
  id: string;
  title: string;
  abstract: string;
  manuscriptBody: string;
  field: string;
  discipline: string;
  archiveCode: string;
  topic: string;
  subjectClass: string;
  baseCitationCount: number;
  licenseSpdx: string;
  rrsStatement?: string;
  stage: 'blind_sub' | 'under_review' | 'accepted_blind' | 'camera_ready';
  bundleCid: string;
  pdfRootCid: string;
  pdfSize: number;
  bep52RootHex: string;
  datasetArtifact?: {
    name: string;
    sizeBytes: number;
    cidStr: string;
    bep52RootHex: string;
    infohashV2Hex: string;
  };
  blindSubCid: string;
  cameraReadyCid?: string;
  authorCommitHex: string;
  // Held privately by submitting authors until DeAnonAttestation
  privateAuthorSecret: { authorDids: string[]; authorNames: string[]; saltHex: string };
  revealedAuthors?: Array<{ did: string; name: string; affiliation: string; orcid?: string }>;
  deAnonCid?: string;
  deAnonVerified?: boolean;
  pool?: {
    poolCid: string;
    journalDid: string;
    journalName: string;
    mode: 'blind_rsa';
    poolSize: number;
    claimedCount: number;
    zeroized: boolean;
    pkBlindDerHex: string;
    deadline: number;
    logIndex: number;
    authority: RSABlindTicketAuthority;
    rawPool: Record<string, unknown>;
  };
  reviews: StoredReview[];
  decisions: StoredDecision[];
  revisions: Array<{
    cidStr: string;
    parentCid?: string;
    stage: string;
    ts: number;
    logIndex: number;
  }>;
  citations: string[];
  createdAt: number;
}

export interface PinnedPorFile {
  label: string;
  cidStr: string;
  root: Buffer;
  chunks: Buffer[];
  levels: Buffer[][];
}

export class CairnNode {
  readonly peerId = 'mit-lib-cairn-01';
  readonly blocks = new Map<string, Buffer>();
  readonly porFiles: PinnedPorFile[] = [];
  readonly log: TransparencyLog;
  readonly boards = new Map<string, FrostBoardConfig>();
  readonly identities = new Map<string, StoredIdentity>();
  readonly papers = new Map<string, StoredPaper>();
  readonly libraries: LibraryNodeInfo[];
  readonly witnessInfo: Array<{ id: string; institution: string; pkHex: string }> = [];
  porEpoch = 148;

  constructor() {
    this.log = new TransparencyLog('cairn-consortium-log-v1');

    // Register 4 consortium library witnesses for STH cosignatures
    const witnesses = [
      { id: 'wit-mit', institution: 'MIT Libraries (US)' },
      { id: 'wit-eth', institution: 'ETH Zürich Library (CH)' },
      { id: 'wit-mpdl', institution: 'Max Planck Digital Library (DE)' },
      { id: 'wit-utokyo', institution: 'University of Tokyo Library (JP)' },
    ];
    for (const w of witnesses) {
      const kp = generateEd25519Keypair();
      this.log.registerWitness(w.id, kp);
      this.witnessInfo.push({
        id: w.id,
        institution: w.institution,
        pkHex: kp.publicKeyRaw.toString('hex'),
      });
    }

    // 16 global university library consortium pinning nodes across distinct ASNs & countries
    this.libraries = [
      { peerId: 'mit-lib-cairn-01', institution: 'MIT Libraries', asn: 3, country: 'US', gatewayUrl: 'https://cairn.libraries.mit.edu', status: 'active', consecutiveFailures: 0, lastPorMs: 11.4 },
      { peerId: 'eth-bib-cairn-02', institution: 'ETH Zürich Library', asn: 559, country: 'CH', gatewayUrl: 'https://cairn.library.ethz.ch', status: 'active', consecutiveFailures: 0, lastPorMs: 14.2 },
      { peerId: 'mpdl-mpg-cairn-03', institution: 'Max Planck Digital Library', asn: 680, country: 'DE', gatewayUrl: 'https://cairn.mpdl.mpg.de', status: 'active', consecutiveFailures: 0, lastPorMs: 13.1 },
      { peerId: 'stanford-sul-04', institution: 'Stanford Libraries', asn: 32, country: 'US', gatewayUrl: 'https://cairn.library.stanford.edu', status: 'active', consecutiveFailures: 0, lastPorMs: 9.8 },
      { peerId: 'utokyo-lib-05', institution: 'University of Tokyo Library', asn: 2501, country: 'JP', gatewayUrl: 'https://cairn.dl.itc.u-tokyo.ac.jp', status: 'active', consecutiveFailures: 0, lastPorMs: 16.5 },
      { peerId: 'cern-opendata-06', institution: 'CERN Open Data', asn: 513, country: 'CH', gatewayUrl: 'https://cairn.cern.ch', status: 'active', consecutiveFailures: 0, lastPorMs: 12.0 },
      { peerId: 'cnrs-hal-07', institution: 'CNRS / HAL Archive', asn: 2200, country: 'FR', gatewayUrl: 'https://cairn.hal.science', status: 'active', consecutiveFailures: 0, lastPorMs: 15.3 },
      { peerId: 'ox-bodleian-08', institution: 'Oxford Bodleian Libraries', asn: 786, country: 'GB', gatewayUrl: 'https://cairn.bodleian.ox.ac.uk', status: 'active', consecutiveFailures: 0, lastPorMs: 14.7 },
      { peerId: 'cam-ul-09', institution: 'Cambridge University Library', asn: 786, country: 'GB', gatewayUrl: 'https://cairn.lib.cam.ac.uk', status: 'active', consecutiveFailures: 0, lastPorMs: 13.9 },
      { peerId: 'tudelft-lib-10', institution: 'TU Delft Library', asn: 1103, country: 'NL', gatewayUrl: 'https://cairn.library.tudelft.nl', status: 'active', consecutiveFailures: 0, lastPorMs: 11.8 },
      { peerId: 'nus-lib-11', institution: 'NUS Libraries', asn: 7472, country: 'SG', gatewayUrl: 'https://cairn.lib.nus.edu.sg', status: 'active', consecutiveFailures: 0, lastPorMs: 18.2 },
      { peerId: 'utoronto-lib-12', institution: 'University of Toronto Libraries', asn: 239, country: 'CA', gatewayUrl: 'https://cairn.library.utoronto.ca', status: 'active', consecutiveFailures: 0, lastPorMs: 12.6 },
      { peerId: 'anu-lib-13', institution: 'Australian National University', asn: 7575, country: 'AU', gatewayUrl: 'https://cairn.library.anu.edu.au', status: 'active', consecutiveFailures: 0, lastPorMs: 19.4 },
      { peerId: 'epfl-lib-14', institution: 'EPFL Library', asn: 559, country: 'CH', gatewayUrl: 'https://cairn.epfl.ch', status: 'active', consecutiveFailures: 0, lastPorMs: 13.5 },
      { peerId: 'caltech-lib-15', institution: 'Caltech Library', asn: 196, country: 'US', gatewayUrl: 'https://cairn.library.caltech.edu', status: 'active', consecutiveFailures: 0, lastPorMs: 10.9 },
      { peerId: 'kth-lib-16', institution: 'KTH Royal Institute Library', asn: 1653, country: 'SE', gatewayUrl: 'https://cairn.kth.se', status: 'active', consecutiveFailures: 0, lastPorMs: 14.1 },
    ];

    this.seedInitialState();
  }

  private putBlock(cid: CID, bytes: Buffer): void {
    this.blocks.set(cid.toString(), bytes);
  }

  putRawArtifact(label: string, data: Buffer): { cid: CID; bep52Root: Buffer } {
    const { root, chunks, levels } = bep52MerkleTree(data);
    const cid = cidFromRaw(data);
    this.putBlock(cid, data);
    if (chunks.length > 0) {
      this.porFiles.push({ label, cidStr: cid.toString(), root, chunks, levels });
    }
    return { cid, bep52Root: root };
  }

  createIdentity(params: {
    displayName: string;
    affiliation: string;
    role: 'author' | 'reviewer' | 'editor';
    orcid?: string;
    dnsDomain?: string;
  }): StoredIdentity {
    const activeKey = generateEd25519Keypair();
    const recoveryKey = generateEd25519Keypair();
    const gen = createGenesisIdentityDoc({
      activeKey,
      recoveryKey,
      orcid: params.orcid,
      dnsDomain: params.dnsDomain,
    });
    this.putBlock(gen.cid, gen.bytes);
    this.log.append(gen.cid.raw, {
      recordType: 'IdentityDoc',
      cidStr: gen.cid.toString(),
      summary: `Genesis DID ${gen.did.slice(0, 22)}... (${params.displayName})`,
    });
    const identity: StoredIdentity = {
      did: gen.did,
      displayName: params.displayName,
      affiliation: params.affiliation,
      role: params.role,
      orcid: params.orcid,
      dnsDomain: params.dnsDomain,
      docs: [{ doc: gen.doc, cidStr: gen.cid.toString(), rotatedBy: 'genesis' }],
      activeKey,
      recoveryKey,
    };
    this.identities.set(gen.did, identity);
    return identity;
  }

  rotateIdentity(did: string, useRecoveryKey = false): {
    identity: StoredIdentity;
    newCidStr: string;
    chainCheck: { valid: boolean; did?: string; reason: string };
  } {
    const id = this.identities.get(did);
    if (!id) throw new Error(`Unknown identity DID: ${did}`);
    const latest = id.docs[id.docs.length - 1];
    const newActive = generateEd25519Keypair();
    const signer = useRecoveryKey ? id.recoveryKey.privateKeyObj : id.activeKey.privateKeyObj;
    const rotated = rotateIdentityDoc({
      priorDoc: latest.doc,
      priorCid: CID.fromString(latest.cidStr),
      signerKey: signer,
      newActiveKey: newActive,
    });
    this.putBlock(rotated.cid, rotated.bytes);
    id.activeKey = newActive;
    id.docs.push({
      doc: rotated.doc,
      cidStr: rotated.cid.toString(),
      rotatedBy: useRecoveryKey ? 'recovery_pk' : 'active_pk',
    });
    this.log.append(rotated.cid.raw, {
      recordType: 'IdentityDoc',
      cidStr: rotated.cid.toString(),
      summary: `Key rotation seq=${rotated.doc.seq} (${id.displayName}, via ${useRecoveryKey ? 'recovery_pk' : 'active_pk'})`,
    });
    const chainCheck = verifyIdentityChain(id.docs.map((d) => d.doc));
    return { identity: id, newCidStr: rotated.cid.toString(), chainCheck };
  }

  submitBlindPaper(params: {
    title: string;
    abstract: string;
    manuscriptBody: string;
    field: string;
    discipline?: string;
    archiveCode?: string;
    topic?: string;
    subjectClass?: string;
    baseCitationCount?: number;
    createdAt?: number;
    authorDids: string[];
    licenseSpdx: string;
    rrsStatement?: string;
    includeDataset?: { name: string; sizeBytes: number };
    citations?: string[];
  }): StoredPaper {
    if (!params.title.trim() || !params.abstract.trim()) {
      throw new Error('Title and abstract are required');
    }
    if (params.authorDids.length === 0) {
      throw new Error('At least one author DID is required');
    }
    const authorNames = params.authorDids.map((d) => this.identities.get(d)?.displayName ?? d);

    // Pad manuscript payload to at least 64 KiB (4 x 16 KiB BEP-52 blocks) for realistic PoR-Chain auditing
    const headerText = `# ${params.title}\n\nAbstract:\n${params.abstract}\n\n${params.manuscriptBody}\n`;
    const textBuf = Buffer.from(headerText, 'utf8');
    const minLen = Math.max(65536, Math.ceil(textBuf.length / 16384) * 16384);
    const pdfBuf = Buffer.alloc(minLen, 0x20);
    textBuf.copy(pdfBuf, 0);

    const { cid: pdfRootCid, bep52Root } = this.putRawArtifact(params.title.slice(0, 48), pdfBuf);

    const artifacts: Array<Record<string, unknown>> = [];
    let datasetArtifact: StoredPaper['datasetArtifact'];
    if (params.includeDataset) {
      const dsSample = randomBytes(131072); // 128 KiB representative shard for real BEP-52 root
      const dsPut = this.putRawArtifact(params.includeDataset.name, dsSample);
      const infohashV2 = createHash('sha256')
        .update(Buffer.from('bep52-info-dict:'))
        .update(dsPut.bep52Root)
        .digest();
      artifacts.push({
        name: params.includeDataset.name,
        size: params.includeDataset.sizeBytes,
        cid: dsPut.cid,
        bep52_root: dsPut.bep52Root,
        infohash_v2: infohashV2,
      });
      datasetArtifact = {
        name: params.includeDataset.name,
        sizeBytes: params.includeDataset.sizeBytes,
        cidStr: dsPut.cid.toString(),
        bep52RootHex: dsPut.bep52Root.toString('hex'),
        infohashV2Hex: infohashV2.toString('hex'),
      };
    }

    const citationCids = (params.citations ?? []).map((c) => CID.fromString(c));
    const bundleObj: Record<string, unknown> = {
      v: 1,
      title: params.title,
      abstract: params.abstract,
      pdf_root: pdfRootCid,
      pdf_size: pdfBuf.length,
      artifacts,
      citations: citationCids,
      blind: true,
    };
    const { cid: bundleCid, bytes: bundleBytes } = cidFromDagCbor(bundleObj);
    this.putBlock(bundleCid, bundleBytes);

    // Phase 1: Salted author commitment C_auth
    const salt = randomBytes(32);
    const cAuth = authorCommitment(bundleCid, params.authorDids, salt);
    const ephemSubmitter = generateEd25519Keypair();
    const ts = params.createdAt ?? Math.floor(Date.now() / 1000);
    const revBody: Record<string, unknown> = {
      v: 1,
      bundle: bundleCid,
      stage: 'blind_sub',
      author_commit: cAuth,
      license_spdx: params.licenseSpdx,
      ts,
    };
    if (params.rrsStatement) revBody.rrs_statement = params.rrsStatement;
    const subSig = signRecord(ephemSubmitter.privateKeyObj, CAIRN_DST.REV, revBody);
    const revRecord = { ...revBody, sigs: [subSig] };
    const { cid: blindSubCid, bytes: blindSubBytes } = cidFromDagCbor(revRecord);
    this.putBlock(blindSubCid, blindSubBytes);

    const logIndex = this.log.append(blindSubCid.raw, {
      recordType: 'ManuscriptRevision',
      cidStr: blindSubCid.toString(),
      summary: `Blind submission: ${params.title.slice(0, 52)}`,
    });

    const id = `cairn-${(this.papers.size + 1).toString().padStart(3, '0')}`;
    const discipline = params.discipline ?? 'Computer Science';
    const archiveCode = params.archiveCode ?? 'cs';
    const topic = params.topic ?? (params.field || 'Cryptography and Security');
    const subjectClass = params.subjectClass ?? 'cs.CR';

    const paper: StoredPaper = {
      id,
      title: params.title,
      abstract: params.abstract,
      manuscriptBody: params.manuscriptBody,
      field: params.field,
      discipline,
      archiveCode,
      topic,
      subjectClass,
      baseCitationCount: params.baseCitationCount ?? 0,
      licenseSpdx: params.licenseSpdx,
      rrsStatement: params.rrsStatement,
      stage: 'blind_sub',
      bundleCid: bundleCid.toString(),
      pdfRootCid: pdfRootCid.toString(),
      pdfSize: pdfBuf.length,
      bep52RootHex: bep52Root.toString('hex'),
      datasetArtifact,
      blindSubCid: blindSubCid.toString(),
      authorCommitHex: cAuth.toString('hex'),
      privateAuthorSecret: {
        authorDids: params.authorDids,
        authorNames,
        saltHex: salt.toString('hex'),
      },
      reviews: [],
      decisions: [],
      revisions: [
        {
          cidStr: blindSubCid.toString(),
          stage: 'blind_sub',
          ts,
          logIndex,
        },
      ],
      citations: params.citations ?? [],
      createdAt: ts,
    };
    this.papers.set(id, paper);
    return paper;
  }

  openReviewPool(paperId: string, journalDid: string, poolSize = 3, signerIds = [1, 2, 3]): StoredPaper {
    const paper = this.papers.get(paperId);
    if (!paper) throw new Error(`Unknown paper ${paperId}`);
    const board = this.boards.get(journalDid);
    if (!board) throw new Error(`Unknown editorial board ${journalDid}`);
    if (poolSize < 2 || poolSize > 7) throw new Error('Pool size m must be between 2 and 7');

    const authority = new RSABlindTicketAuthority(2048);
    const deadline = Math.floor(Date.now() / 1000) + 14 * 86400;
    const poolBody: Record<string, unknown> = {
      v: 1,
      journal_did: board.journalDid,
      submission_cid: CID.fromString(paper.blindSubCid),
      pk_blind_der: authority.pkDer,
      mode: 'blind_rsa',
      pool_size: poolSize,
      deadline,
    };

    // Board signs ReviewPoolAnnounce via FROST t-of-n
    const preimage = Buffer.concat([
      Buffer.from(CAIRN_DST.POOL, 'ascii'),
      Buffer.from([0x00]),
      createHash('sha256').update(dagCborEncode(poolBody)).digest(),
    ]);
    const frostSig = frostSignMessage(board, signerIds, preimage);
    const poolObj = { ...poolBody, sig: frostSig.signature };
    const { cid: poolCid, bytes: poolBytes } = cidFromDagCbor(poolObj);
    this.putBlock(poolCid, poolBytes);

    const logIndex = this.log.append(poolCid.raw, {
      recordType: 'ReviewPoolAnnounce',
      cidStr: poolCid.toString(),
      summary: `RFC 9474 RSA-2048 blind pool (m=${poolSize}) by ${board.journalName}`,
    });

    paper.pool = {
      poolCid: poolCid.toString(),
      journalDid: board.journalDid,
      journalName: board.journalName,
      mode: 'blind_rsa',
      poolSize,
      claimedCount: 0,
      zeroized: false,
      pkBlindDerHex: authority.pkDer.toString('hex'),
      deadline,
      logIndex,
      authority,
      rawPool: poolObj,
    };
    paper.stage = 'under_review';
    return paper;
  }

  submitBlindReview(params: {
    paperId: string;
    inviteeId: string;
    reviewerDid?: string;
    reviewText: string;
    scores: { novelty: number; soundness: number; clarity: number };
    includeTenureCredit?: boolean;
  }): StoredReview {
    const paper = this.papers.get(params.paperId);
    if (!paper || !paper.pool) throw new Error('Review pool not initialized for this paper');
    const board = this.boards.get(paper.pool.journalDid);
    if (!board) throw new Error('Editorial board not found');

    const subCid = CID.fromString(paper.blindSubCid);
    const eph = generateEd25519Keypair();
    const msg = ticketMessage(paper.pool.journalDid, subCid, eph.publicKeyRaw);

    // 1. Reviewer blinds message locally
    const { blindedMsg, rInv, prefix } = RSABlindTicketAuthority.blindRequest(
      paper.pool.authority.pkDer,
      msg
    );
    // 2. Editorial board blind-signs without seeing pk_eph or prefix
    const blindSig = paper.pool.authority.blindSign(params.inviteeId, blindedMsg, paper.pool.poolSize);
    paper.pool.claimedCount = paper.pool.authority.claimedInvitees.size;
    if (paper.pool.claimedCount >= paper.pool.poolSize) {
      paper.pool.authority.zeroize();
      paper.pool.zeroized = true;
    }
    // 3. Reviewer unblinds signature & verifies against RSA-PSS-SHA384
    const ticketSig = RSABlindTicketAuthority.finalize(
      paper.pool.authority.pkDer,
      msg,
      prefix,
      blindSig,
      rInv
    );

    const bodyBuf = Buffer.from(params.reviewText, 'utf8');
    const bodyCid = cidFromRaw(bodyBuf);
    this.putBlock(bodyCid, bodyBuf);

    let creditCommitBuf: Buffer | undefined;
    let privateCreditSecret: StoredReview['privateCreditSecret'];
    if (params.includeTenureCredit && params.reviewerDid) {
      const rCredit = randomBytes(32);
      creditCommitBuf = creditCommitment(params.reviewerDid, eph.publicKeyRaw, rCredit);
      privateCreditSecret = {
        reviewerDid: params.reviewerDid,
        reviewerName: this.identities.get(params.reviewerDid)?.displayName ?? params.reviewerDid,
        saltHex: rCredit.toString('hex'),
      };
    }

    const ts = Math.floor(Date.now() / 1000);
    const revBody: Record<string, unknown> = {
      v: 1,
      pool_cid: CID.fromString(paper.pool.poolCid),
      submission_cid: subCid,
      pk_eph: eph.publicKeyRaw,
      ticket_prefix: prefix,
      ticket_sig: ticketSig,
      body_cid: bodyCid,
      scores: {
        novelty: Math.round(params.scores.novelty),
        soundness: Math.round(params.scores.soundness),
        clarity: Math.round(params.scores.clarity),
      },
      ts,
    };
    if (creditCommitBuf) revBody.credit_commit = creditCommitBuf;

    const revSig = signRecord(eph.privateKeyObj, CAIRN_DST.REVIEW, revBody);
    const revRecord = { ...revBody, sig: revSig };
    const { cid: reviewCid, bytes: reviewBytes } = cidFromDagCbor(revRecord);
    this.putBlock(reviewCid, reviewBytes);

    const verification = verifyReviewAttestation(paper.pool.rawPool, revRecord, board.groupPublicKey);

    const logIndex = this.log.append(reviewCid.raw, {
      recordType: 'ReviewAttestation',
      cidStr: reviewCid.toString(),
      summary: `Anonymous RFC 9474 review for ${paper.id} (ephemeral ${eph.publicKeyRaw.toString('hex').slice(0, 10)}...)`,
    });

    const stored: StoredReview = {
      reviewCid: reviewCid.toString(),
      poolCid: paper.pool.poolCid,
      submissionCid: paper.blindSubCid,
      pkEphHex: eph.publicKeyRaw.toString('hex'),
      ticketPrefixHex: prefix.toString('hex'),
      ticketSigHex: ticketSig.toString('hex'),
      bodyCid: bodyCid.toString(),
      reviewText: params.reviewText,
      scores: params.scores,
      creditCommitHex: creditCommitBuf?.toString('hex'),
      privateCreditSecret,
      creditOpened: false,
      ts,
      verified: verification.ok,
      verifyStatus: verification.status,
      logIndex,
      rawRecord: revRecord,
    };
    paper.reviews.push(stored);
    return stored;
  }

  openReviewTenureCredit(paperId: string, reviewCid: string): {
    verified: boolean;
    reviewerDid: string;
    reviewerName: string;
    creditCommitHex: string;
    saltHex: string;
  } {
    const paper = this.papers.get(paperId);
    if (!paper) throw new Error('Paper not found');
    const review = paper.reviews.find((r) => r.reviewCid === reviewCid);
    if (!review || !review.privateCreditSecret || !review.creditCommitHex) {
      throw new Error('No private tenure-credit commitment attached to this review');
    }
    const recomputed = creditCommitment(
      review.privateCreditSecret.reviewerDid,
      Buffer.from(review.pkEphHex, 'hex'),
      Buffer.from(review.privateCreditSecret.saltHex, 'hex')
    );
    const verified = recomputed.toString('hex') === review.creditCommitHex;
    review.creditOpened = verified;
    return {
      verified,
      reviewerDid: review.privateCreditSecret.reviewerDid,
      reviewerName: review.privateCreditSecret.reviewerName,
      creditCommitHex: review.creditCommitHex,
      saltHex: review.privateCreditSecret.saltHex,
    };
  }

  certifyWithFrost(params: {
    paperId: string;
    journalDid: string;
    decision: 'ACCEPT' | 'REJECT' | 'RETRACT';
    signerIds: number[];
    rationaleText: string;
    volume?: string;
    allowUnderThresholdTest?: boolean;
  }): {
    decision: StoredDecision | null;
    verified: boolean;
    error?: string;
    transcript: {
      groupCommitmentHex: string;
      challengeHex: string;
      signerIds: number[];
      shareCount: number;
      threshold: number;
    };
  } {
    const paper = this.papers.get(params.paperId);
    if (!paper) throw new Error(`Unknown paper ${params.paperId}`);
    const board = this.boards.get(params.journalDid);
    if (!board) throw new Error(`Unknown editorial board ${params.journalDid}`);

    const rationaleBuf = Buffer.from(params.rationaleText, 'utf8');
    const rationaleCid = cidFromRaw(rationaleBuf);
    this.putBlock(rationaleCid, rationaleBuf);

    const ts = Math.floor(Date.now() / 1000);
    const subCid = CID.fromString(paper.blindSubCid);
    const reviewCids = paper.reviews.filter((r) => r.verified).map((r) => CID.fromString(r.reviewCid));
    const decBody: Record<string, unknown> = {
      v: 1,
      journal_did: board.journalDid,
      submission_cid: subCid,
      decision: params.decision,
      review_cids: reviewCids,
      rationale_cid: rationaleCid,
      ts,
    };
    if (params.volume) decBody.volume = params.volume;

    const preimage = Buffer.concat([
      Buffer.from(CAIRN_DST.DECISION, 'ascii'),
      Buffer.from([0x00]),
      createHash('sha256').update(dagCborEncode(decBody)).digest(),
    ]);

    const frostRes = frostSignMessage(
      board,
      params.signerIds,
      preimage,
      Boolean(params.allowUnderThresholdTest)
    );
    const verified = verifyRecord(board.groupPublicKey, CAIRN_DST.DECISION, decBody, frostRes.signature);

    if (!verified) {
      return {
        decision: null,
        verified: false,
        error: `FROST verification FAILED: ${frostRes.signerIds.length} shares cannot reconstruct group key (requires t=${board.threshold} of ${board.totalMembers}).`,
        transcript: {
          groupCommitmentHex: frostRes.groupCommitmentHex,
          challengeHex: frostRes.challengeHex,
          signerIds: frostRes.signerIds,
          shareCount: frostRes.shares.length,
          threshold: board.threshold,
        },
      };
    }

    const decRecord = { ...decBody, sig: frostRes.signature };
    const { cid: decisionCid, bytes: decisionBytes } = cidFromDagCbor(decRecord);
    this.putBlock(decisionCid, decisionBytes);

    const logIndex = this.log.append(decisionCid.raw, {
      recordType: 'EditorialDecision',
      cidStr: decisionCid.toString(),
      summary: `FROST(${frostRes.signerIds.length}/${board.totalMembers}) ${params.decision} by ${board.journalName} for ${paper.id}`,
    });

    const signerNames = frostRes.signerIds.map(
      (id) => board.participants.find((p) => p.id === id)?.name ?? `Editor #${id}`
    );

    const stored: StoredDecision = {
      decisionCid: decisionCid.toString(),
      journalDid: board.journalDid,
      journalName: board.journalName,
      submissionCid: paper.blindSubCid,
      decision: params.decision,
      reviewCids: paper.reviews.filter((r) => r.verified).map((r) => r.reviewCid),
      rationaleCid: rationaleCid.toString(),
      rationaleText: params.rationaleText,
      volume: params.volume,
      ts,
      sigHex: frostRes.signature.toString('hex'),
      signerIds: frostRes.signerIds,
      signerNames,
      threshold: board.threshold,
      totalMembers: board.totalMembers,
      verified,
      logIndex,
    };
    paper.decisions.push(stored);
    if (params.decision === 'ACCEPT' && paper.stage !== 'camera_ready') {
      paper.stage = 'accepted_blind';
    }

    return {
      decision: stored,
      verified,
      transcript: {
        groupCommitmentHex: frostRes.groupCommitmentHex,
        challengeHex: frostRes.challengeHex,
        signerIds: frostRes.signerIds,
        shareCount: frostRes.shares.length,
        threshold: board.threshold,
      },
    };
  }

  deAnonymizePaper(paperId: string): StoredPaper {
    const paper = this.papers.get(paperId);
    if (!paper) throw new Error(`Unknown paper ${paperId}`);
    if (!OPEN_LICENSES.has(paper.licenseSpdx)) {
      throw new Error(`Copyright firewall: license '${paper.licenseSpdx}' is not in OPEN_LICENSES`);
    }

    const { authorDids, saltHex } = paper.privateAuthorSecret;
    const salt = Buffer.from(saltHex, 'hex');
    const blindBundleCid = CID.fromString(paper.bundleCid);
    const recomputed = authorCommitment(blindBundleCid, authorDids, salt);
    if (recomputed.toString('hex') !== paper.authorCommitHex) {
      throw new Error('Author commitment mismatch: cannot open C_auth');
    }

    const ts = Math.floor(Date.now() / 1000);
    const camBody: Record<string, unknown> = {
      v: 1,
      bundle: blindBundleCid,
      parent: CID.fromString(paper.blindSubCid),
      stage: 'camera_ready',
      authors: authorDids,
      license_spdx: paper.licenseSpdx,
      ts,
    };
    if (paper.rrsStatement) camBody.rrs_statement = paper.rrsStatement;

    const camSigs = authorDids.map((did) => {
      const id = this.identities.get(did);
      if (!id) throw new Error(`Missing keypair for author ${did}`);
      return signRecord(id.activeKey.privateKeyObj, CAIRN_DST.REV, camBody);
    });
    const camRecord = { ...camBody, sigs: camSigs };
    const { cid: camCid, bytes: camBytes } = cidFromDagCbor(camRecord);
    this.putBlock(camCid, camBytes);

    const camLogIndex = this.log.append(camCid.raw, {
      recordType: 'ManuscriptRevision',
      cidStr: camCid.toString(),
      summary: `Camera-ready revision (${paper.licenseSpdx}) for ${paper.id}`,
    });

    const deAnonBody: Record<string, unknown> = {
      v: 1,
      blind_sub_cid: CID.fromString(paper.blindSubCid),
      camera_ready_cid: camCid,
      authors: authorDids,
      salt,
      ts,
    };
    const deAnonSigs = authorDids.map((did) => {
      const id = this.identities.get(did)!;
      return signRecord(id.activeKey.privateKeyObj, CAIRN_DST.DEANON, deAnonBody);
    });
    const deAnonRecord = { ...deAnonBody, sigs: deAnonSigs };
    const { cid: deAnonCid, bytes: deAnonBytes } = cidFromDagCbor(deAnonRecord);
    this.putBlock(deAnonCid, deAnonBytes);

    // Verify every author signature on DeAnonAttestation
    const allSigsOk = authorDids.every((did, i) => {
      const id = this.identities.get(did)!;
      return verifyRecord(id.activeKey.publicKeyRaw, CAIRN_DST.DEANON, deAnonBody, deAnonSigs[i]);
    });

    this.log.append(deAnonCid.raw, {
      recordType: 'DeAnonAttestation',
      cidStr: deAnonCid.toString(),
      summary: `De-anonymization opening C_auth for ${paper.id} (${authorDids.length} authors)`,
    });

    paper.cameraReadyCid = camCid.toString();
    paper.deAnonCid = deAnonCid.toString();
    paper.deAnonVerified = allSigsOk;
    paper.stage = 'camera_ready';
    paper.revealedAuthors = authorDids.map((did) => {
      const id = this.identities.get(did);
      return {
        did,
        name: id?.displayName ?? did,
        affiliation: id?.affiliation ?? 'Independent Researcher',
        orcid: id?.orcid,
      };
    });
    paper.revisions.push({
      cidStr: camCid.toString(),
      parentCid: paper.blindSubCid,
      stage: 'camera_ready',
      ts,
      logIndex: camLogIndex,
    });
    return paper;
  }

  /** Curated Pinning Gate (Listing 2): enforces TrustPolicy & OPEN_LICENSES */
  ingestCertifiedDecision(decisionCbor: Buffer, revisionCbor: Buffer): {
    decision_cid: string;
    leaf_index: number;
    sth_root: string;
    tree_size: number;
    proof: string[];
  } {
    const dec = dagCborDecode(decisionCbor) as Record<string, unknown>;
    const rev = dagCborDecode(revisionCbor) as Record<string, unknown>;
    const jDid = String(dec.journal_did ?? '');
    const board = this.boards.get(jDid);
    if (!board) {
      throw new Error(`PermissionError: Untrusted journal DID (Sybil quarantine): ${jDid}`);
    }
    const license = String(rev.license_spdx ?? '');
    if (!OPEN_LICENSES.has(license)) {
      throw new Error(`PermissionError: Non-open license rejected (copyright firewall): ${license}`);
    }
    const { sig, ...decBody } = dec;
    if (!verifyRecord(board.groupPublicKey, CAIRN_DST.DECISION, decBody, sig as Buffer)) {
      throw new Error('PermissionError: Invalid FROST/Ed25519 EditorialDecision signature');
    }
    const dCid = cidFromDagCbor(dec);
    const rCid = cidFromDagCbor(rev);
    this.putBlock(dCid.cid, dCid.bytes);
    this.putBlock(rCid.cid, rCid.bytes);
    const leafIdx = this.log.append(dCid.cid.raw, {
      recordType: 'EditorialDecision',
      cidStr: dCid.cid.toString(),
      summary: `Ingested certified decision from ${board.journalName}`,
    });
    const sth = this.log.signedTreeHead();
    return {
      decision_cid: dCid.cid.toString(),
      leaf_index: leafIdx,
      sth_root: sth.root_hash.toString('hex'),
      tree_size: sth.tree_size,
      proof: this.log.inclusionProof(leafIdx).map((h) => h.toString('hex')),
    };
  }

  /** Execute real q=64 Sequential Dependent-Block PoR-Chain audit against a consortium node */
  runPorAudit(params: {
    peerId: string;
    q?: number;
    simulateMode?: 'honest' | 'freerider' | 'proxy';
  }): {
    epoch: number;
    peerId: string;
    institution: string;
    q: number;
    totalBlocksIndexed: number;
    elapsedMs: number;
    maxMs: number;
    ok: boolean;
    status: string;
    nodeStatus: 'active' | 'degraded';
    consecutiveFailures: number;
    autoRepairTriggered: boolean;
    nonceHex: string;
    sthRootHex: string;
    finalChainHashHex: string;
    sampleSteps: Array<{ step: number; blockIndex: number; proofDepth: number; blockSha256Prefix: string }>;
  } {
    const lib = this.libraries.find((l) => l.peerId === params.peerId) ?? this.libraries[0];
    const q = Math.min(Math.max(params.q ?? 64, 8), 128);
    const mode = params.simulateMode ?? 'honest';
    const epoch = ++this.porEpoch;
    const sth = this.log.signedTreeHead();
    const nonce = randomBytes(32);

    const flatBlocks: Array<{ root: Buffer; block: Buffer; proof: ReturnType<typeof bep52Prove> }> = [];
    for (const f of this.porFiles) {
      for (let i = 0; i < f.chunks.length; i++) {
        flatBlocks.push({
          root: f.root,
          block: f.chunks[i],
          proof: bep52Prove(f.levels, i),
        });
      }
    }
    const blockRoots = flatBlocks.map((b) => b.root);

    const t0 = performance.now();
    const epochBuf = Buffer.alloc(8);
    epochBuf.writeBigUInt64BE(BigInt(epoch), 0);
    let h = createHash('sha256')
      .update(Buffer.from(CAIRN_DST.POR_INIT, 'ascii'))
      .update(Buffer.from([0x00]))
      .update(sth.root_hash)
      .update(epochBuf)
      .update(Buffer.from(lib.peerId, 'utf8'))
      .update(nonce)
      .digest();

    const transcript: Array<{ block: Buffer; proof: ReturnType<typeof bep52Prove> }> = [];
    const sampleSteps: Array<{ step: number; blockIndex: number; proofDepth: number; blockSha256Prefix: string }> = [];

    for (let step = 0; step < q; step++) {
      const idx = Number(h.readBigUInt64BE(0) % BigInt(flatBlocks.length));
      let blk = flatBlocks[idx].block;
      const proof = flatBlocks[idx].proof;

      if (mode === 'freerider' && step === Math.floor(q / 3)) {
        // Free-riding library dropped cold block & tries to return zero-filled placeholder
        blk = Buffer.alloc(blk.length, 0x00);
      }

      transcript.push({ block: blk, proof });
      if (step < 6 || step === q - 1 || (mode === 'freerider' && step === Math.floor(q / 3))) {
        sampleSteps.push({
          step,
          blockIndex: idx,
          proofDepth: proof.length,
          blockSha256Prefix: createHash('sha256').update(blk).digest('hex').slice(0, 16),
        });
      }
      h = createHash('sha256')
        .update(Buffer.from(CAIRN_DST.POR_STEP, 'ascii'))
        .update(Buffer.from([0x00]))
        .update(h)
        .update(blk)
        .digest();
    }

    const measuredMs = performance.now() - t0;
    // Proxy outsourcing across WAN incurs q * ~40ms sequential RTTs
    const reportedMs = mode === 'proxy' ? Number((measuredMs + q * 41.2).toFixed(2)) : Number(measuredMs.toFixed(2));

    const ver = verifyPorChain({
      sthRoot: sth.root_hash,
      epoch,
      peerId: lib.peerId,
      nonce,
      blockRoots,
      transcript,
      elapsedMs: reportedMs,
      maxMs: 500,
    });

    let autoRepairTriggered = false;
    if (ver.ok) {
      lib.consecutiveFailures = 0;
      lib.status = 'active';
      lib.lastPorMs = reportedMs;
    } else {
      lib.consecutiveFailures += 1;
      lib.lastPorMs = reportedMs;
      if (lib.consecutiveFailures >= 2) {
        lib.status = 'degraded';
        autoRepairTriggered = true;
      }
    }

    return {
      epoch,
      peerId: lib.peerId,
      institution: lib.institution,
      q,
      totalBlocksIndexed: flatBlocks.length,
      elapsedMs: reportedMs,
      maxMs: 500,
      ok: ver.ok,
      status: ver.status,
      nodeStatus: lib.status,
      consecutiveFailures: lib.consecutiveFailures,
      autoRepairTriggered,
      nonceHex: nonce.toString('hex'),
      sthRootHex: sth.root_hash.toString('hex'),
      finalChainHashHex: ver.finalChainHashHex,
      sampleSteps,
    };
  }

  /** Raw CBOR PoR-Chain response for POST /v1/por/challenge */
  answerPorChallengeCbor(sthRoot: Buffer, epoch: number, nonce: Buffer, q = 64): Buffer {
    const flatBlocks: Array<{ block: Buffer; proof: ReturnType<typeof bep52Prove> }> = [];
    for (const f of this.porFiles) {
      for (let i = 0; i < f.chunks.length; i++) {
        flatBlocks.push({ block: f.chunks[i], proof: bep52Prove(f.levels, i) });
      }
    }
    if (flatBlocks.length === 0) throw new Error('No pinned blocks available');
    const epochBuf = Buffer.alloc(8);
    epochBuf.writeBigUInt64BE(BigInt(epoch), 0);
    let h = createHash('sha256')
      .update(Buffer.from(CAIRN_DST.POR_INIT, 'ascii'))
      .update(Buffer.from([0x00]))
      .update(sthRoot)
      .update(epochBuf)
      .update(Buffer.from(this.peerId, 'utf8'))
      .update(nonce)
      .digest();

    const transcript: Array<[Buffer, Array<[string, Buffer]>]> = [];
    for (let i = 0; i < q; i++) {
      const idx = Number(h.readBigUInt64BE(0) % BigInt(flatBlocks.length));
      const item = flatBlocks[idx];
      transcript.push([item.block, item.proof.map(([side, sib]) => [side, sib])]);
      h = createHash('sha256')
        .update(Buffer.from(CAIRN_DST.POR_STEP, 'ascii'))
        .update(Buffer.from([0x00]))
        .update(h)
        .update(item.block)
        .digest();
    }
    return dagCborEncode(transcript);
  }

  private seedInitialState(): void {
    // 1. Seed editorial boards (3-of-5 FROST Ed25519)
    const board1 = generateFrostBoard(
      'did:cairn:dcaoverlayjournal000001',
      'Discrete Cryptographic Analysis',
      3,
      [
        { name: 'Prof. Elena Vance', affiliation: 'ETH Zürich' },
        { name: 'Prof. Kenji Takahashi', affiliation: 'University of Tokyo' },
        { name: 'Dr. Amara Osei', affiliation: 'University of Oxford' },
        { name: 'Prof. Henrik Lindholm', affiliation: 'KTH Royal Institute' },
        { name: 'Dr. Sofia Morales', affiliation: 'MIT CSAIL' },
      ]
    );
    const board2 = generateFrostBoard(
      'did:cairn:jvsroverlayjournal00002',
      'Journal of Verifiable Systems Research',
      3,
      [
        { name: 'Prof. Marcus Chen', affiliation: 'Stanford University' },
        { name: 'Dr. Claire Beaumont', affiliation: 'CNRS / ENS Paris' },
        { name: 'Prof. Priya Ramanathan', affiliation: 'TU Delft' },
        { name: 'Dr. Lukas Weber', affiliation: 'Max Planck Institute' },
        { name: 'Prof. Naomi Brooks', affiliation: 'University of Toronto' },
      ]
    );
    this.boards.set(board1.journalDid, board1);
    this.boards.set(board2.journalDid, board2);

    // 2. Seed researcher identities (and rotate one key to demonstrate seq=1 key chain)
    const alice = this.createIdentity({
      displayName: 'Dr. Maya Subramanian',
      affiliation: 'MIT Computer Science & AI Laboratory',
      role: 'author',
      orcid: '0000-0002-1825-0097',
      dnsDomain: 'csail.mit.edu',
    });
    this.rotateIdentity(alice.did, false); // Routine active_pk rotation -> seq=1

    const bob = this.createIdentity({
      displayName: 'Prof. Jonas Lindqvist',
      affiliation: 'ETH Zürich Systems Group',
      role: 'author',
      orcid: '0000-0003-4190-8821',
      dnsDomain: 'inf.ethz.ch',
    });
    const clara = this.createIdentity({
      displayName: 'Dr. Farah Al-Mansoor',
      affiliation: 'University of Cambridge',
      role: 'author',
      orcid: '0000-0001-9942-3318',
      dnsDomain: 'cl.cam.ac.uk',
    });
    const rev1 = this.createIdentity({
      displayName: 'Dr. Matteo Rossi',
      affiliation: 'EPFL Lausanne',
      role: 'reviewer',
      orcid: '0000-0002-7741-5520',
      dnsDomain: 'epfl.ch',
    });
    const rev2 = this.createIdentity({
      displayName: 'Prof. Hannah Park',
      affiliation: 'National University of Singapore',
      role: 'reviewer',
      orcid: '0000-0004-1208-6432',
      dnsDomain: 'comp.nus.edu.sg',
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const day = 86400;

    // 3. Seed Paper 1: Fully certified, de-anonymized camera-ready with BEP-52 dataset (High Impact, cs.DC)
    const p1 = this.submitBlindPaper({
      title: 'Sequential Dependent-Block Proofs of Retrievability for Consortium Research Archives',
      abstract:
        'We analyze latency-bounded sequential Merkle-chained Proofs of Retrievability (PoR-Chain) across geographically sharded university library clusters. By coupling 16 KiB BEP-52 leaf granularity with witness-cosigned RFC 6962 Transparency Log seeds, our construction detects 5% block attrition with 99.995% confidence over three daily epochs while defeating WAN proxy outsourcing at q = 64.',
      manuscriptBody:
        'Section 1. Introduction.\nPreserving open scientific corpora requires verifiable local residency guarantees without prohibitive bandwidth overhead. Unlike static random sampling, dependent-block chaining binds step i to SHA-256(CAIRN-POR-STEP-v1 || 0x00 || h_{i-1} || B_{i-1}), preventing pipelined remote retrieval across inter-campus RTTs.\n\nSection 2. Experimental Evaluation.\nAcross 16 consortium racks spanning US, EU, and APAC ASNs, local NVMe verification completes in 11.4 ms median versus >2,560 ms for proxied WAN adversaries.',
      field: 'Distributed Systems & Cryptography',
      discipline: 'Computer Science',
      archiveCode: 'cs',
      topic: 'Distributed, Parallel, and Cluster Computing',
      subjectClass: 'cs.DC',
      baseCitationCount: 144,
      createdAt: nowSec - 18 * day,
      authorDids: [alice.did, bob.did],
      licenseSpdx: 'CC-BY-4.0',
      rrsStatement:
        'For the purpose of open access, the authors have applied a CC-BY-4.0 public copyright licence to any Author Accepted Manuscript version arising from this submission (cOAlition S Rights Retention).',
      includeDataset: {
        name: 'por-chain-telemetry-traces-2026.tar.zst',
        sizeBytes: 4_820_140_032,
      },
    });
    this.openReviewPool(p1.id, board1.journalDid, 3, [1, 2, 4]);
    this.submitBlindReview({
      paperId: p1.id,
      inviteeId: 'referee-alpha',
      reviewerDid: rev1.did,
      reviewText:
        'Theorem 3 cleanly closes the proxy-outsourcing gap left by parallel PoR audits. The 16 KiB BEP-52 block alignment is an elegant systems unification: a single Merkle tree serves both BitTorrent v2 dataset swarms and daily library storage proofs.',
      scores: { novelty: 910, soundness: 940, clarity: 880 },
      includeTenureCredit: true,
    });
    this.submitBlindReview({
      paperId: p1.id,
      inviteeId: 'referee-beta',
      reviewerDid: rev2.did,
      reviewText:
        'Strong theoretical bounds and realistic ASN/country HRW placement analysis. Minor suggestion: clarify the witness gossip convergence window when two consecutive daily epochs fail during planned library maintenance.',
      scores: { novelty: 870, soundness: 920, clarity: 900 },
      includeTenureCredit: true,
    });
    this.submitBlindReview({
      paperId: p1.id,
      inviteeId: 'referee-gamma',
      reviewText:
        'Verified all bandwidth calculations: 1 MiB/day per node for q = 64 chained 16 KiB leaves is negligible on 1 Gbps research backbones. Recommend acceptance.',
      scores: { novelty: 890, soundness: 950, clarity: 860 },
      includeTenureCredit: false,
    });
    this.certifyWithFrost({
      paperId: p1.id,
      journalDid: board1.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 3, 5],
      rationaleText:
        'Unanimous support across three RFC 9474 verified anonymous referees. Accepted into Volume 11 (2026) under 3-of-5 FROST quorum.',
      volume: 'Vol. 11, Issue 4 (2026)',
    });
    this.deAnonymizePaper(p1.id);

    this.certifyWithFrost({
      paperId: p1.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [2, 3, 4],
      rationaleText:
        'Independent reproducibility & artifact evaluation badge awarded by Journal of Verifiable Systems Research on identical content-addressed PaperBundle CID.',
      volume: 'Reproducibility Track 2026',
    });

    // 4. Seed Paper 2: High consensus mean (Popularity leader), cs.CR
    const p2 = this.submitBlindPaper({
      title: 'Zero-Hosting Overlay Journals via RFC 9474 Blind Tickets and FROST Board Quorums',
      abstract:
        'We resolve the double-blind verification paradox in decentralized peer review by combining per-submission RSABSSA-SHA384-PSS-Randomized blind reviewer tickets with RFC 9591 FROST threshold editorial signatures. Reviewers achieve information-theoretic m-anonymity even against curious handling editors while retaining selective zero-leakage tenure credit proofs.',
      manuscriptBody:
        'Section 1. The Verification Paradox.\nSigning reviews with persistent researcher DIDs exposes junior referees to retaliation; unsigned reviews permit automated Sybil stuffing. Per-submission RSA blind keys bound inside board-signed ReviewPoolAnnounce records eliminate both failure modes.',
      field: 'Applied Cryptography',
      discipline: 'Computer Science',
      archiveCode: 'cs',
      topic: 'Cryptography and Security',
      subjectClass: 'cs.CR',
      baseCitationCount: 92,
      createdAt: nowSec - 9 * day,
      authorDids: [clara.did],
      licenseSpdx: 'CC-BY-4.0',
      rrsStatement: 'Published under cOAlition S Rights Retention Strategy (CC-BY-4.0).',
      citations: [p1.cameraReadyCid!],
    });
    this.openReviewPool(p2.id, board2.journalDid, 3, [1, 2, 5]);
    this.submitBlindReview({
      paperId: p2.id,
      inviteeId: 'referee-1',
      reviewerDid: rev1.did,
      reviewText:
        'Zeroizing sk_blind immediately after issuing m tickets cleanly prevents post-hoc ticket minting. The OMUF reduction in Theorem 2 is tight and well-written.',
      scores: { novelty: 950, soundness: 960, clarity: 940 },
      includeTenureCredit: true,
    });
    this.submitBlindReview({
      paperId: p2.id,
      inviteeId: 'referee-2',
      reviewerDid: rev2.did,
      reviewText:
        'Excellent practical deployment story. Combining FROST(3-of-5) with standard RFC 8032 verification means lightweight browser Service Workers require zero threshold-specific verification code.',
      scores: { novelty: 930, soundness: 950, clarity: 940 },
      includeTenureCredit: true,
    });
    this.certifyWithFrost({
      paperId: p2.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 2, 4],
      rationaleText:
        'Certified under 3-of-5 FROST threshold quorum. Clean cryptographic design with direct interoperability with OpenSSL/WebCrypto.',
      volume: 'Vol. 4, Issue 2 (2026)',
    });
    this.deAnonymizePaper(p2.id);

    // 5. Seed Paper 3: Active Double-Blind Submission currently under review (1 of 3 tickets claimed), cs.PL
    const p3 = this.submitBlindPaper({
      title: 'Deterministic IPLD DAG-CBOR Canonicalization for Cross-Language Scientific Reproducibility',
      abstract:
        'Non-canonical JSON serialization and UnixFS protobuf trees cause hash divergence across Python, Rust, and TypeScript research pipelines. We specify a strict float-free RFC 8949 DAG-CBOR profile with fixed-point telemetry scores and Tag 42 CIDv1 linking that achieves bit-exact digest parity across heterogeneous runtimes.',
      manuscriptBody:
        'Section 1. Problem Statement.\nFloating-point NaN payloads, negative zero, and arbitrary map key ordering break deterministic signing across languages. Enforcing shortest-integer CBOR and length-first UTF-8 key sorting eliminates cross-implementation signature failures.',
      field: 'Protocol Engineering',
      discipline: 'Computer Science',
      archiveCode: 'cs',
      topic: 'Programming Languages',
      subjectClass: 'cs.PL',
      baseCitationCount: 11,
      createdAt: nowSec - 2 * day,
      authorDids: [bob.did, clara.did],
      licenseSpdx: 'CC-BY-4.0',
      rrsStatement: 'Author Accepted Manuscript licensed CC-BY-4.0 under Institutional Rights Retention.',
      citations: [p1.cameraReadyCid!],
    });
    this.openReviewPool(p3.id, board1.journalDid, 3, [2, 3, 4]);
    this.submitBlindReview({
      paperId: p3.id,
      inviteeId: 'referee-slot-1',
      reviewerDid: rev1.did,
      reviewText:
        'Eliminating IEEE 754 floats in favor of fixed-point 0..1000 integers avoids an entire class of canonicalization bugs. Conformance vectors are crisp.',
      scores: { novelty: 840, soundness: 960, clarity: 910 },
      includeTenureCredit: true,
    });

    // 6. Seed Paper 4: Controversial (highest review variance) AND highest median quality! cs.CR
    const p4 = this.submitBlindPaper({
      title: 'Post-Quantum Lattice Signatures for Multi-Century Institutional Archival Sealing',
      abstract:
        'We propose a hybrid ML-DSA-87 and stateless hash-based signature envelope designed for 200-year bibliographic permanence. While our key-evolution construction eliminates harvest-now-decrypt-later forgery risks, it increases per-bundle certificate overhead by 14.2 KiB and departs from standard RFC 8032 browser verification.',
      manuscriptBody:
        'Section 1. Long-Horizon Archival Threat Model.\nResearch libraries commit to preserving scholarly records across multi-decade cryptographic transitions. We benchmark hybrid lattice-hash witness cosigning on commodity archive servers.',
      field: 'Post-Quantum Cryptography',
      discipline: 'Computer Science',
      archiveCode: 'cs',
      topic: 'Cryptography and Security',
      subjectClass: 'cs.CR',
      baseCitationCount: 67,
      createdAt: nowSec - 5 * day,
      authorDids: [alice.did],
      licenseSpdx: 'CC-BY-4.0',
      citations: [p2.cameraReadyCid!],
    });
    this.openReviewPool(p4.id, board1.journalDid, 3, [1, 3, 5]);
    this.submitBlindReview({
      paperId: p4.id,
      inviteeId: 'pq-ref-1',
      reviewerDid: rev1.did,
      reviewText:
        'Landmark treatment of multi-century cryptographic agility for open repositories. The stateless hash-tree fallback is rock solid.',
      scores: { novelty: 980, soundness: 970, clarity: 960 },
      includeTenureCredit: true,
    });
    this.submitBlindReview({
      paperId: p4.id,
      inviteeId: 'pq-ref-2',
      reviewerDid: rev2.did,
      reviewText:
        'Over-engineered for near-term consortium gateways: 14 KiB certificates bloat gossip synchronization and lattice parameter choices remain unsettled.',
      scores: { novelty: 450, soundness: 410, clarity: 390 },
      includeTenureCredit: true,
    });
    this.submitBlindReview({
      paperId: p4.id,
      inviteeId: 'pq-ref-3',
      reviewText:
        'Strongly support publication despite the lively debate on payload size. Storage cost is negligible compared to PDFs and datasets.',
      scores: { novelty: 970, soundness: 960, clarity: 950 },
      includeTenureCredit: false,
    });
    this.certifyWithFrost({
      paperId: p4.id,
      journalDid: board1.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 2, 5],
      rationaleText:
        'Accepted following editorial deliberation on polarized referee reports; dissent is permanently preserved alongside the camera-ready record.',
      volume: 'Vol. 11, Issue 4 (2026)',
    });
    this.deAnonymizePaper(p4.id);

    // 7. Seed Paper 5: Computer Science / Networking (cs.NI) — newest manuscript
    const p5 = this.submitBlindPaper({
      title: 'ASN-Diverse Rendezvous Sharding Under Regional Fiber Cuts and BGP Hijacks',
      abstract:
        'Highest Random Weight (HRW) placement across autonomous systems guarantees deterministic content location without central trackers. We evaluate worst-case availability under simultaneous submarine cable cuts and show that k=12 ASN-distinct replicas maintain 99.9994% gateway reachability.',
      manuscriptBody:
        'Section 1. Topology Diversity.\nPinning rings concentrated inside two hyperscale cloud providers fail catastrophically during correlated routing incidents. We formalize ASN-stratified HRW scoring.',
      field: 'Network Resilience',
      discipline: 'Computer Science',
      archiveCode: 'cs',
      topic: 'Networking and Internet Architecture',
      subjectClass: 'cs.NI',
      baseCitationCount: 28,
      createdAt: nowSec - 1 * day,
      authorDids: [bob.did],
      licenseSpdx: 'CC-BY-4.0',
      citations: [p1.cameraReadyCid!],
    });
    this.openReviewPool(p5.id, board2.journalDid, 3, [1, 3, 4]);
    this.submitBlindReview({
      paperId: p5.id,
      inviteeId: 'ni-ref-1',
      reviewText:
        'Practical BGP replay measurements across 16 university ASNs validate the HRW diversity constraint convincingly.',
      scores: { novelty: 880, soundness: 910, clarity: 890 },
    });
    this.submitBlindReview({
      paperId: p5.id,
      inviteeId: 'ni-ref-2',
      reviewText:
        'Clear methodology and crisp failure curves. Would appreciate an appendix covering IPv6 prefix aggregation.',
      scores: { novelty: 850, soundness: 890, clarity: 870 },
    });
    this.certifyWithFrost({
      paperId: p5.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [2, 4, 5],
      rationaleText: 'Accepted into Network & Archival Infrastructure track.',
      volume: 'Vol. 4, Issue 3 (2026)',
    });
    this.deAnonymizePaper(p5.id);

    // 8. Seed Paper 6: Mathematics / Combinatorics (math.CO)
    const p6 = this.submitBlindPaper({
      title: 'Tight Lower Bounds for Expander-Graph Sampling in Merkle Audit Forests',
      abstract:
        'We establish an optimal spectral gap bound linking sequential block-audit query length q to adversarial erasure thresholds in balanced binary Merkle forests. Our combinatorial proof sharpens prior probabilistic estimates by a factor of 1.38x.',
      manuscriptBody:
        'Section 1. Combinatorial Formulation.\nModeling dependent-block PoR queries as a random walk on a Cayley expander yields sharp concentration inequalities without idealized random oracle heuristics.',
      field: 'Combinatorics',
      discipline: 'Mathematics',
      archiveCode: 'math',
      topic: 'Combinatorics',
      subjectClass: 'math.CO',
      baseCitationCount: 118,
      createdAt: nowSec - 42 * day,
      authorDids: [clara.did, alice.did],
      licenseSpdx: 'CC0-1.0',
    });
    this.openReviewPool(p6.id, board1.journalDid, 3, [1, 2, 3]);
    this.submitBlindReview({
      paperId: p6.id,
      inviteeId: 'math-ref-1',
      reviewText:
        'Theorem 4.2 is a jewel of spectral combinatorics. All edge cases for non-power-of-two leaf counts are handled cleanly.',
      scores: { novelty: 940, soundness: 960, clarity: 890 },
    });
    this.submitBlindReview({
      paperId: p6.id,
      inviteeId: 'math-ref-2',
      reviewText:
        'Rigorous, self-contained proof. Tightness construction in Section 5 is especially illuminating.',
      scores: { novelty: 920, soundness: 950, clarity: 900 },
    });
    this.certifyWithFrost({
      paperId: p6.id,
      journalDid: board1.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 2, 3],
      rationaleText: 'Unanimous recommendation for publication in Discrete Cryptographic Analysis.',
      volume: 'Vol. 11, Issue 3 (2026)',
    });
    this.deAnonymizePaper(p6.id);

    // 9. Seed Paper 7: Physics / Computational Physics (physics.comp-ph) — polarized reviews
    const p7 = this.submitBlindPaper({
      title: 'Bit-Reproducible Symplectic Integrators on Heterogeneous GPU Architectures',
      abstract:
        'Floating-point fused multiply-add reordering breaks bitwise reproducibility across GPU vendors in long-horizon N-body simulations. We present a fixed-point compensated symplectic integrator achieving bit-exact trajectory digests across three accelerator families at a 17% throughput cost.',
      manuscriptBody:
        'Section 1. Motivation.\nContent-addressed scientific archives lose verifiability when identical source code yields divergent simulation outputs across hardware generations.',
      field: 'Computational Physics',
      discipline: 'Physics',
      archiveCode: 'physics',
      topic: 'Computational Physics',
      subjectClass: 'physics.comp-ph',
      baseCitationCount: 54,
      createdAt: nowSec - 31 * day,
      authorDids: [bob.did],
      licenseSpdx: 'CC-BY-4.0',
    });
    this.openReviewPool(p7.id, board2.journalDid, 3, [1, 2, 3]);
    this.submitBlindReview({
      paperId: p7.id,
      inviteeId: 'phys-ref-1',
      reviewText:
        'Crucial contribution to verifiable computational physics. Energy conservation drift remains bounded over 10^8 steps.',
      scores: { novelty: 900, soundness: 910, clarity: 880 },
    });
    this.submitBlindReview({
      paperId: p7.id,
      inviteeId: 'phys-ref-2',
      reviewText:
        'A 17% throughput penalty is unacceptable for exascale molecular dynamics runs where statistical ensemble equivalence suffices.',
      scores: { novelty: 520, soundness: 580, clarity: 610 },
    });
    this.certifyWithFrost({
      paperId: p7.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 3, 5],
      rationaleText: 'Accepted with open reviewer debate on reproducibility vs. peak FLOP trade-offs.',
      volume: 'Vol. 4, Issue 1 (2026)',
    });
    this.deAnonymizePaper(p7.id);

    // 10. Seed Paper 8: Quantitative Biology / Biomolecules (q-bio.BM)
    const p8 = this.submitBlindPaper({
      title: 'Content-Addressed Cryo-EM Density Maps for Open Structural Proteomics',
      abstract:
        'Multi-terabyte cryo-electron microscopy reconstructions suffer from silent bit-rot and broken supplemental links within five years of publication. Using 16 KiB BEP-52 Merkle trees over MRC volume shards, we demonstrate streaming browser verification and partial-slice downloads without re-hosting full archives.',
      manuscriptBody:
        'Section 1. Structural Data Longevity.\nBy separating immutable raw density maps from peer-reviewed atomic coordinate overlays, structural biologists can independently validate refinements against original micrographs.',
      field: 'Structural Biology',
      discipline: 'Quantitative Biology',
      archiveCode: 'q-bio',
      topic: 'Biomolecules',
      subjectClass: 'q-bio.BM',
      baseCitationCount: 83,
      createdAt: nowSec - 24 * day,
      authorDids: [alice.did, clara.did],
      licenseSpdx: 'CC-BY-4.0',
    });
    this.openReviewPool(p8.id, board2.journalDid, 3, [2, 3, 5]);
    this.submitBlindReview({
      paperId: p8.id,
      inviteeId: 'bio-ref-1',
      reviewText:
        'Immediate practical value for PDB and EMDB mirrors. Partial-slice Merkle proofs cut verification bandwidth by 99.4%.',
      scores: { novelty: 890, soundness: 930, clarity: 920 },
    });
    this.submitBlindReview({
      paperId: p8.id,
      inviteeId: 'bio-ref-2',
      reviewText:
        'Well-engineered open data benchmark with reproducible MRC shard scripts.',
      scores: { novelty: 860, soundness: 900, clarity: 910 },
    });
    this.certifyWithFrost({
      paperId: p8.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 2, 3],
      rationaleText: 'Endorsed for Open Scientific Data & Reproducibility track.',
      volume: 'Vol. 4, Issue 2 (2026)',
    });
    this.deAnonymizePaper(p8.id);

    // 11. Seed Paper 9: Statistics / Machine Learning (stat.ML) — polarized reviews
    const p9 = this.submitBlindPaper({
      title: 'Calibration Stability of Blind Peer-Review Aggregators Under Strategic Score Inflation',
      abstract:
        'We analyze median, trimmed-mean, and variance-penalized rankers over double-blind referee scorecards when a minority coalition attempts strategic ballot stuffing. Median rankers achieve breakdown point 0.5 while mean rankers amplify outlier polarization.',
      manuscriptBody:
        'Section 1. Statistical Robustness in Peer Review.\nComparing empirical score distributions across 14,000 conference submissions reveals heavy-tailed reviewer disagreement that favors median quality metrics alongside explicit controversy indicators.',
      field: 'Statistical Learning Theory',
      discipline: 'Statistics',
      archiveCode: 'stat',
      topic: 'Machine Learning',
      subjectClass: 'stat.ML',
      baseCitationCount: 41,
      createdAt: nowSec - 12 * day,
      authorDids: [clara.did],
      licenseSpdx: 'CC-BY-4.0',
    });
    this.openReviewPool(p9.id, board1.journalDid, 3, [2, 4, 5]);
    this.submitBlindReview({
      paperId: p9.id,
      inviteeId: 'stat-ref-1',
      reviewText:
        'Timely theoretical analysis with clear finite-sample concentration bounds for median vs. mean aggregation.',
      scores: { novelty: 870, soundness: 890, clarity: 900 },
    });
    this.submitBlindReview({
      paperId: p9.id,
      inviteeId: 'stat-ref-2',
      reviewText:
        'Synthetic collusion model simplifies real conference bidding dynamics too aggressively.',
      scores: { novelty: 560, soundness: 620, clarity: 690 },
    });
    this.submitBlindReview({
      paperId: p9.id,
      inviteeId: 'stat-ref-3',
      reviewText:
        'Solid empirical validation on open review corpora; minor notation cleanup requested.',
      scores: { novelty: 840, soundness: 860, clarity: 850 },
    });
    this.certifyWithFrost({
      paperId: p9.id,
      journalDid: board1.journalDid,
      decision: 'ACCEPT',
      signerIds: [2, 3, 5],
      rationaleText: 'Accepted into Statistical Foundations of Open Evaluation.',
      volume: 'Vol. 11, Issue 4 (2026)',
    });
    this.deAnonymizePaper(p9.id);

    // 12. Seed Paper 10: Economics / Theoretical Economics (econ.TH)
    const p10 = this.submitBlindPaper({
      title: 'Incentive-Compatible Consortium Funding for Public-Good Research Repositories',
      abstract:
        'University libraries face a classic free-rider dilemma when maintaining replicated open-access archives. We model daily Proof-of-Retrievability compliance as an observable public signal and prove that proportional consortium governance yields a unique truthful storage equilibrium.',
      manuscriptBody:
        'Section 1. Mechanism Design for Academic Infrastructure.\nWhen cryptographic audit logs eliminate hidden shirking, library coalitions transition from fragile voluntary grants to self-enforcing reciprocal pinning agreements.',
      field: 'Mechanism Design',
      discipline: 'Economics',
      archiveCode: 'econ',
      topic: 'Theoretical Economics',
      subjectClass: 'econ.TH',
      baseCitationCount: 35,
      createdAt: nowSec - 6 * day,
      authorDids: [alice.did, bob.did],
      licenseSpdx: 'CC-BY-4.0',
    });
    this.openReviewPool(p10.id, board2.journalDid, 3, [1, 4, 5]);
    this.submitBlindReview({
      paperId: p10.id,
      inviteeId: 'econ-ref-1',
      reviewText:
        'Crisp game-theoretic model directly grounded in measurable storage audit penalties. Proposition 2 is particularly insightful.',
      scores: { novelty: 900, soundness: 880, clarity: 930 },
    });
    this.submitBlindReview({
      paperId: p10.id,
      inviteeId: 'econ-ref-2',
      reviewText:
        'Compelling bridge between mechanism design and library consortium economics.',
      scores: { novelty: 880, soundness: 870, clarity: 910 },
    });
    this.certifyWithFrost({
      paperId: p10.id,
      journalDid: board2.journalDid,
      decision: 'ACCEPT',
      signerIds: [1, 2, 5],
      rationaleText: 'Certified under 3-of-5 FROST threshold quorum.',
      volume: 'Vol. 4, Issue 3 (2026)',
    });
    this.deAnonymizePaper(p10.id);
  }

  /** Serialize clean, JSON-safe snapshot of node state for the web UI */
  getPublicSnapshot() {
    const sth = this.log.signedTreeHead();
    const allPapers = Array.from(this.papers.values());
    const incomingCitationCounts = new Map<string, number>();
    for (const p of allPapers) {
      for (const citedCid of p.citations) {
        incomingCitationCounts.set(citedCid, (incomingCitationCounts.get(citedCid) ?? 0) + 1);
      }
    }

    const papers = allPapers.map((p) => {
      const targetCid = CID.fromString(p.cameraReadyCid ?? p.blindSubCid);
      const hrwReplicas = hrwAssignShards(targetCid.raw, this.libraries, 12);
      const incomingFromCairn =
        (p.cameraReadyCid ? incomingCitationCounts.get(p.cameraReadyCid) ?? 0 : 0) +
        (incomingCitationCounts.get(p.blindSubCid) ?? 0);
      return {
        id: p.id,
        title: p.title,
        abstract: p.abstract,
        manuscriptBody: p.manuscriptBody,
        field: p.field,
        discipline: p.discipline,
        archiveCode: p.archiveCode,
        topic: p.topic,
        subjectClass: p.subjectClass,
        citationCount: p.baseCitationCount + incomingFromCairn,
        licenseSpdx: p.licenseSpdx,
        rrsStatement: p.rrsStatement,
        stage: p.stage,
        bundleCid: p.bundleCid,
        pdfRootCid: p.pdfRootCid,
        pdfSize: p.pdfSize,
        bep52RootHex: p.bep52RootHex,
        datasetArtifact: p.datasetArtifact,
        blindSubCid: p.blindSubCid,
        cameraReadyCid: p.cameraReadyCid,
        authorCommitHex: p.authorCommitHex,
        revealedAuthors: p.revealedAuthors,
        deAnonCid: p.deAnonCid,
        deAnonVerified: p.deAnonVerified,
        pool: p.pool
          ? {
              poolCid: p.pool.poolCid,
              journalDid: p.pool.journalDid,
              journalName: p.pool.journalName,
              mode: p.pool.mode,
              poolSize: p.pool.poolSize,
              claimedCount: p.pool.claimedCount,
              zeroized: p.pool.zeroized,
              pkBlindDerPrefix: p.pool.pkBlindDerHex.slice(0, 48),
              deadline: p.pool.deadline,
              logIndex: p.pool.logIndex,
            }
          : undefined,
        reviews: p.reviews.map((r) => ({
          reviewCid: r.reviewCid,
          poolCid: r.poolCid,
          submissionCid: r.submissionCid,
          pkEphHex: r.pkEphHex,
          ticketPrefixHex: r.ticketPrefixHex,
          ticketSigPrefix: r.ticketSigHex.slice(0, 40),
          bodyCid: r.bodyCid,
          reviewText: r.reviewText,
          scores: r.scores,
          creditCommitHex: r.creditCommitHex,
          hasPrivateCredit: Boolean(r.privateCreditSecret),
          creditOpened: r.creditOpened,
          openedReviewer: r.creditOpened ? r.privateCreditSecret : undefined,
          ts: r.ts,
          verified: r.verified,
          verifyStatus: r.verifyStatus,
          logIndex: r.logIndex,
        })),
        decisions: p.decisions,
        revisions: p.revisions,
        citations: p.citations,
        createdAt: p.createdAt,
        hrwReplicas: hrwReplicas.map((r) => ({
          peerId: r.peerId,
          institution: r.institution,
          asn: r.asn,
          country: r.country,
          weightHex: r.weightHex,
        })),
      };
    });

    const identities = Array.from(this.identities.values()).map((id) => ({
      did: id.did,
      displayName: id.displayName,
      affiliation: id.affiliation,
      role: id.role,
      orcid: id.orcid,
      dnsDomain: id.dnsDomain,
      activePkHex: id.activeKey.publicKeyRaw.toString('hex'),
      recoveryPkHex: id.recoveryKey.publicKeyRaw.toString('hex'),
      chainLength: id.docs.length,
      chainValid: verifyIdentityChain(id.docs.map((d) => d.doc)).valid,
      history: id.docs.map((d) => ({
        seq: d.doc.seq,
        cidStr: d.cidStr,
        prevCidStr: d.doc.prev?.toString(),
        activePkHex: d.doc.active_pk.toString('hex'),
        rotatedBy: d.rotatedBy,
        ts: d.doc.ts,
      })),
    }));

    const boards = Array.from(this.boards.values()).map((b) => ({
      journalDid: b.journalDid,
      journalName: b.journalName,
      threshold: b.threshold,
      totalMembers: b.totalMembers,
      groupPublicKeyHex: b.groupPublicKey.toString('hex'),
      participants: b.participants.map((p) => ({
        id: p.id,
        name: p.name,
        affiliation: p.affiliation,
        publicShareHex: p.publicShare.toString('hex'),
      })),
    }));

    const totalPinnedBytes = Array.from(this.blocks.values()).reduce((sum, b) => sum + b.length, 0);
    const totalPorBlocks = this.porFiles.reduce((sum, f) => sum + f.chunks.length, 0);

    return {
      node: {
        peerId: this.peerId,
        pinnedBlockCount: this.blocks.size,
        totalPinnedBytes,
        totalPorBlocks,
        porEpoch: this.porEpoch,
        openLicenses: Array.from(OPEN_LICENSES),
      },
      sth: {
        log_id: sth.log_id,
        tree_size: sth.tree_size,
        ts: sth.ts,
        root_hash: sth.root_hash.toString('hex'),
        sig: sth.sig.toString('hex'),
        cosigs: Object.fromEntries(Object.entries(sth.cosigs).map(([k, v]) => [k, v.toString('hex')])),
      },
      witnesses: this.witnessInfo,
      logEntries: this.log.metadata,
      boards,
      identities,
      libraries: this.libraries,
      papers,
    };
  }
}
