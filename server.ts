/**
 * CAIRN v1 Stateless Verification Gateway & Interactive Protocol Node Server
 *
 * Implements:
 *  - Table 5 Normative REST/RPC Endpoints (/v1/cid/:cid, /v1/paper/:cid/bundle,
 *    /v1/log/append, /v1/log/sth, /v1/log/consistency, /v1/por/challenge, /v1/health)
 *  - Interactive Protocol Workbench API (/api/*)
 *  - Vite dev middleware / production static SPA serving on port 3000
 */

import express from 'express';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { CID, cidFromDagCbor, cidFromRaw, dagCborEncode } from './src/cairn/cbor.ts';
import { runAllConformanceGates } from './src/cairn/conformance.ts';
import {
  CAIRN_DST,
  generateEd25519Keypair,
  signRecord,
  TransparencyLog,
} from './src/cairn/core.ts';
import { frostSignMessage } from './src/cairn/frost.ts';
import { CairnNode } from './src/cairn/node.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const node = new CairnNode();

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '4mb' }));

  // Helper to safely parse positive integer query/body params
  const asInt = (val: unknown, fallback: number, min: number, max: number): number => {
    const n = Number(val);
    if (!Number.isInteger(n) || n < min || n > max) return fallback;
    return n;
  };

  // =========================================================================
  // NORMATIVE CAIRN v1 STATELESS GATEWAY & CONSORTIUM RPC (Table 5)
  // =========================================================================

  app.get('/v1/cid/:cid', (req, res) => {
    const cidStr = String(req.params.cid || '').trim();
    const data = node.blocks.get(cidStr);
    if (!data) {
      res.status(404).json({ error: 'CID not pinned on this mirror', cid: cidStr });
      return;
    }
    try {
      const cidObj = CID.fromString(cidStr);
      const computedDigest = createHash('sha256').update(data).digest();
      if (!computedDigest.equals(cidObj.digest)) {
        res.status(500).json({ error: 'Local block corruption detected' });
        return;
      }
      const mime =
        cidObj.codec === 0x71 ? 'application/vnd.ipld.dag-cbor' : 'application/octet-stream';
      const sth = node.log.signedTreeHead();
      res.set({
        'Content-Type': mime,
        'Cache-Control': 'public, max-age=31536000, immutable',
        ETag: `"${cidStr}"`,
        'X-CAIRN-Verified': 'true',
        'X-CAIRN-STH-Root': sth.root_hash.toString('hex'),
      });
      res.send(data);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/v1/paper/:cid/bundle', (req, res) => {
    const target = String(req.params.cid || '').trim();
    const snapshot = node.getPublicSnapshot();
    const paper = snapshot.papers.find(
      (p) =>
        p.id === target ||
        p.bundleCid === target ||
        p.blindSubCid === target ||
        p.cameraReadyCid === target
    );
    if (!paper) {
      res.status(404).json({ error: 'Paper CID not found in curated archive' });
      return;
    }
    const sth = node.log.signedTreeHead();
    const inclusionProofs = {
      revisions: paper.revisions.map((r) => ({
        cid: r.cidStr,
        stage: r.stage,
        logIndex: r.logIndex,
        proofHex: node.log.inclusionProof(r.logIndex).map((h) => h.toString('hex')),
      })),
      decisions: paper.decisions.map((d) => ({
        decisionCid: d.decisionCid,
        journalDid: d.journalDid,
        logIndex: d.logIndex,
        proofHex: node.log.inclusionProof(d.logIndex).map((h) => h.toString('hex')),
      })),
    };
    res.set({
      'X-CAIRN-Verified': 'true',
      'X-CAIRN-STH-Root': sth.root_hash.toString('hex'),
    });
    res.json({ paper, sth: snapshot.sth, inclusionProofs });
  });

  app.post('/v1/log/append', (req, res) => {
    try {
      const { decision_cbor_hex, revision_cbor_hex } = req.body ?? {};
      if (typeof decision_cbor_hex !== 'string' || typeof revision_cbor_hex !== 'string') {
        res.status(400).json({ error: 'Required hex fields: decision_cbor_hex, revision_cbor_hex' });
        return;
      }
      const result = node.ingestCertifiedDecision(
        Buffer.from(decision_cbor_hex, 'hex'),
        Buffer.from(revision_cbor_hex, 'hex')
      );
      res.set({
        'X-CAIRN-Verified': 'true',
        'X-CAIRN-STH-Root': result.sth_root,
      });
      res.json(result);
    } catch (err) {
      const msg = (err as Error).message;
      res.status(msg.includes('PermissionError') ? 403 : 400).json({ error: msg });
    }
  });

  app.get('/v1/log/sth', (_req, res) => {
    const sth = node.log.signedTreeHead();
    res.set({
      'X-CAIRN-Verified': 'true',
      'X-CAIRN-STH-Root': sth.root_hash.toString('hex'),
    });
    res.json({
      v: 1,
      log_id: sth.log_id,
      tree_size: sth.tree_size,
      ts: sth.ts,
      root_hash: sth.root_hash.toString('hex'),
      sig: sth.sig.toString('hex'),
      cosigs: Object.fromEntries(Object.entries(sth.cosigs).map(([k, v]) => [k, v.toString('hex')])),
    });
  });

  app.get('/v1/log/consistency', (req, res) => {
    try {
      const size = node.log.leaves.length;
      const first = asInt(req.query.first, 1, 1, size);
      const second = asInt(req.query.second, size, first, size);
      const proof = node.log.consistencyProof(first, second);
      const sth = node.log.signedTreeHead();
      res.set({
        'X-CAIRN-Verified': 'true',
        'X-CAIRN-STH-Root': sth.root_hash.toString('hex'),
      });
      res.json({
        first,
        second,
        proof: proof.map((p) => p.toString('hex')),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/v1/por/challenge', (req, res) => {
    try {
      const t0 = performance.now();
      const sth = node.log.signedTreeHead();
      const sthRootHex =
        typeof req.body?.sth_root === 'string' && /^[0-9a-fA-F]{64}$/.test(req.body.sth_root)
          ? req.body.sth_root
          : sth.root_hash.toString('hex');
      const epoch = asInt(req.body?.epoch, node.porEpoch, 0, 10_000_000);
      const nonceHex =
        typeof req.body?.nonce_hex === 'string' && /^[0-9a-fA-F]{64}$/.test(req.body.nonce_hex)
          ? req.body.nonce_hex
          : randomBytes(32).toString('hex');
      const q = asInt(req.body?.q, 64, 1, 128);
      const cborPayload = node.answerPorChallengeCbor(
        Buffer.from(sthRootHex, 'hex'),
        epoch,
        Buffer.from(nonceHex, 'hex'),
        q
      );
      const elapsed = performance.now() - t0;
      res.set({
        'Content-Type': 'application/octet-stream',
        'X-CAIRN-PoR-Ms': elapsed.toFixed(2),
        'X-CAIRN-Verified': 'true',
        'X-CAIRN-STH-Root': sth.root_hash.toString('hex'),
      });
      res.send(cborPayload);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/v1/health', (_req, res) => {
    const snap = node.getPublicSnapshot();
    res.set({
      'X-CAIRN-Verified': 'true',
      'X-CAIRN-STH-Root': snap.sth.root_hash,
    });
    res.json({
      peer_id: snap.node.peerId,
      asn: 3,
      country: 'US',
      hrw_active_libraries: snap.libraries.filter((l) => l.status === 'active').length,
      sth_tree_size: snap.sth.tree_size,
      sth_root: snap.sth.root_hash,
      pinned_blocks: snap.node.pinnedBlockCount,
      pinned_bytes: snap.node.totalPinnedBytes,
      por_16k_blocks: snap.node.totalPorBlocks,
    });
  });

  // =========================================================================
  // INTERACTIVE WORKBENCH API (/api/*)
  // =========================================================================

  app.get('/api/state', (_req, res) => {
    res.json(node.getPublicSnapshot());
  });

  app.post('/api/identities', (req, res) => {
    try {
      const { displayName, affiliation, role, orcid, dnsDomain } = req.body ?? {};
      if (typeof displayName !== 'string' || displayName.trim().length < 2) {
        res.status(400).json({ error: 'Display name must be at least 2 characters' });
        return;
      }
      if (typeof affiliation !== 'string' || affiliation.trim().length < 2) {
        res.status(400).json({ error: 'Affiliation is required' });
        return;
      }
      const validRole = role === 'reviewer' || role === 'editor' ? role : 'author';
      const id = node.createIdentity({
        displayName: displayName.trim().slice(0, 80),
        affiliation: affiliation.trim().slice(0, 120),
        role: validRole,
        orcid: typeof orcid === 'string' && orcid.trim() ? orcid.trim().slice(0, 32) : undefined,
        dnsDomain:
          typeof dnsDomain === 'string' && dnsDomain.trim() ? dnsDomain.trim().slice(0, 80) : undefined,
      });
      res.json({ did: id.did, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/identities/:did/rotate', (req, res) => {
    try {
      const did = String(req.params.did || '').trim();
      const useRecoveryKey = Boolean(req.body?.useRecoveryKey);
      const out = node.rotateIdentity(did, useRecoveryKey);
      res.json({
        did,
        newCid: out.newCidStr,
        chainCheck: out.chainCheck,
        state: node.getPublicSnapshot(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/orcid/search', async (req, res) => {
    const q = String(req.query.q || '').trim().slice(0, 120);
    if (q.length < 2) {
      res.json({ results: [] });
      return;
    }
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);
    try {
      // Fixed official public ORCID v3.0 Registry host (no user-controlled hostname)
      const url = `https://pub.orcid.org/v3.0/expanded-search/?q=${encodeURIComponent(q)}&rows=6`;
      const upstream = await fetch(url, {
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      if (!upstream.ok) {
        res.json({ results: [], unavailable: true });
        return;
      }
      const data = (await upstream.json()) as {
        'expanded-result'?: Array<{
          'orcid-id'?: string;
          'given-names'?: string;
          'family-names'?: string;
          'institution-name'?: string[];
        }>;
      };
      const items = (data['expanded-result'] ?? []).map((entry) => {
        const given = String(entry['given-names'] ?? '').trim();
        const family = String(entry['family-names'] ?? '').trim();
        const fullName = [given, family].filter(Boolean).join(' ') || 'ORCID Researcher';
        const instList = Array.isArray(entry['institution-name']) ? entry['institution-name'] : [];
        return {
          orcid: String(entry['orcid-id'] ?? '').trim(),
          name: fullName,
          affiliation: String(instList[0] ?? '').trim(),
        };
      });
      res.json({ results: items.filter((r) => r.orcid) });
    } catch {
      res.json({ results: [], unavailable: true });
    } finally {
      clearTimeout(timeout);
    }
  });

  app.post('/api/papers/submit', (req, res) => {
    try {
      const {
        title,
        abstract,
        manuscriptBody,
        field,
        authorDids,
        authors,
        licenseSpdx,
        rrsStatement,
        datasetName,
        datasetSizeMb,
      } = req.body ?? {};
      if (typeof title !== 'string' || typeof abstract !== 'string') {
        res.status(400).json({ error: 'Title and abstract are required strings' });
        return;
      }

      const didList: string[] = [];

      if (Array.isArray(authors) && authors.length > 0) {
        for (const rawAuthor of authors.slice(0, 20)) {
          if (!rawAuthor || typeof rawAuthor !== 'object') continue;
          const name = typeof rawAuthor.name === 'string' ? rawAuthor.name.trim().slice(0, 80) : '';
          const affiliation =
            typeof rawAuthor.affiliation === 'string' && rawAuthor.affiliation.trim()
              ? rawAuthor.affiliation.trim().slice(0, 120)
              : 'Independent Researcher';
          const orcid =
            typeof rawAuthor.orcid === 'string' && rawAuthor.orcid.trim()
              ? rawAuthor.orcid.trim().slice(0, 32)
              : undefined;
          if (!name) continue;

          // Reuse existing identity by matching ORCID if present, otherwise mint a fresh did:cairn keypair
          const existing = orcid
            ? Array.from(node.identities.values()).find((id) => id.orcid === orcid)
            : undefined;
          if (existing) {
            didList.push(existing.did);
          } else {
            const minted = node.createIdentity({
              displayName: name,
              affiliation,
              role: 'author',
              orcid,
            });
            didList.push(minted.did);
          }
        }
      } else if (Array.isArray(authorDids)) {
        for (const x of authorDids) {
          if (typeof x === 'string' && x.startsWith('did:cairn:')) {
            didList.push(x);
          }
        }
      }

      if (didList.length === 0) {
        res.status(400).json({ error: 'Enter at least one author name before submitting' });
        return;
      }

      const paper = node.submitBlindPaper({
        title: title.trim().slice(0, 200),
        abstract: abstract.trim().slice(0, 2500),
        manuscriptBody:
          typeof manuscriptBody === 'string' && manuscriptBody.trim()
            ? manuscriptBody.trim().slice(0, 8000)
            : 'Full LaTeX & PDF manuscript bundle anchored via deterministic IPLD DAG-CBOR and BEP-52 Merkle leaves.',
        field: typeof field === 'string' && field.trim() ? field.trim().slice(0, 80) : 'Computer Science',
        authorDids: didList,
        licenseSpdx: typeof licenseSpdx === 'string' && licenseSpdx.trim() ? licenseSpdx.trim() : 'CC-BY-4.0',
        rrsStatement:
          typeof rrsStatement === 'string' && rrsStatement.trim() ? rrsStatement.trim().slice(0, 500) : undefined,
        includeDataset:
          typeof datasetName === 'string' && datasetName.trim()
            ? {
                name: datasetName.trim().slice(0, 120),
                sizeBytes: Math.max(120, Number(datasetSizeMb) || 256) * 1024 * 1024,
              }
            : undefined,
      });
      res.json({ paperId: paper.id, blindSubCid: paper.blindSubCid, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/papers/:id/pool', (req, res) => {
    try {
      const paperId = String(req.params.id || '');
      const journalDid = String(req.body?.journalDid || '');
      const poolSize = asInt(req.body?.poolSize, 3, 2, 7);
      const signerIds = Array.isArray(req.body?.signerIds)
        ? req.body.signerIds.map(Number).filter((x: number) => Number.isInteger(x))
        : [1, 2, 3];
      const paper = node.openReviewPool(paperId, journalDid, poolSize, signerIds);
      res.json({ poolCid: paper.pool?.poolCid, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/papers/:id/review', (req, res) => {
    try {
      const paperId = String(req.params.id || '');
      const { inviteeId, reviewerDid, reviewText, scores, includeTenureCredit } = req.body ?? {};
      if (typeof inviteeId !== 'string' || !inviteeId.trim()) {
        res.status(400).json({ error: 'Invitee slot identifier is required' });
        return;
      }
      if (typeof reviewText !== 'string' || reviewText.trim().length < 10) {
        res.status(400).json({ error: 'Review text must be at least 10 characters' });
        return;
      }
      const review = node.submitBlindReview({
        paperId,
        inviteeId: inviteeId.trim().slice(0, 64),
        reviewerDid: typeof reviewerDid === 'string' && reviewerDid ? reviewerDid : undefined,
        reviewText: reviewText.trim().slice(0, 4000),
        scores: {
          novelty: asInt(scores?.novelty, 850, 0, 1000),
          soundness: asInt(scores?.soundness, 900, 0, 1000),
          clarity: asInt(scores?.clarity, 880, 0, 1000),
        },
        includeTenureCredit: Boolean(includeTenureCredit),
      });
      res.json({ review, state: node.getPublicSnapshot() });
    } catch (err) {
      const msg = (err as Error).message;
      res.status(msg.includes('PermissionError') ? 403 : 400).json({ error: msg });
    }
  });

  app.post('/api/papers/:id/open-credit', (req, res) => {
    try {
      const paperId = String(req.params.id || '');
      const reviewCid = String(req.body?.reviewCid || '');
      const result = node.openReviewTenureCredit(paperId, reviewCid);
      res.json({ result, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/papers/:id/decide', (req, res) => {
    try {
      const paperId = String(req.params.id || '');
      const journalDid = String(req.body?.journalDid || '');
      const decision =
        req.body?.decision === 'REJECT' || req.body?.decision === 'RETRACT'
          ? req.body.decision
          : 'ACCEPT';
      const signerIds = Array.isArray(req.body?.signerIds)
        ? req.body.signerIds.map(Number).filter((x: number) => Number.isInteger(x))
        : [1, 2, 3];
      const rationaleText =
        typeof req.body?.rationaleText === 'string' && req.body.rationaleText.trim()
          ? req.body.rationaleText.trim().slice(0, 2000)
          : 'Certified by RFC 9591 FROST editorial board quorum.';
      const volume =
        typeof req.body?.volume === 'string' && req.body.volume.trim()
          ? req.body.volume.trim().slice(0, 64)
          : 'Vol. 12 (2026)';
      const allowUnderThresholdTest = Boolean(req.body?.allowUnderThresholdTest);

      const result = node.certifyWithFrost({
        paperId,
        journalDid,
        decision,
        signerIds,
        rationaleText,
        volume,
        allowUnderThresholdTest,
      });
      res.json({ result, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/papers/:id/deanon', (req, res) => {
    try {
      const paperId = String(req.params.id || '');
      const paper = node.deAnonymizePaper(paperId);
      res.json({
        cameraReadyCid: paper.cameraReadyCid,
        deAnonCid: paper.deAnonCid,
        state: node.getPublicSnapshot(),
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/consortium/por', (req, res) => {
    try {
      const peerId = String(req.body?.peerId || node.peerId);
      const q = asInt(req.body?.q, 64, 8, 128);
      const simulateMode =
        req.body?.simulateMode === 'freerider' || req.body?.simulateMode === 'proxy'
          ? req.body.simulateMode
          : 'honest';
      const audit = node.runPorAudit({ peerId, q, simulateMode });
      res.json({ audit, state: node.getPublicSnapshot() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/consortium/firewall-test', (req, res) => {
    try {
      const mode = String(req.body?.mode || 'sybil');
      const board = Array.from(node.boards.values())[0];
      const bundleCid = cidFromRaw(Buffer.from(`Firewall probe payload ${Date.now()}`));
      const rationaleCid = cidFromRaw(Buffer.from('Firewall probe rationale'));

      const license = mode === 'copyright' ? 'All-Rights-Reserved' : 'CC-BY-4.0';
      const rev = { v: 1, bundle: bundleCid, stage: 'camera_ready', license_spdx: license, ts: Math.floor(Date.now() / 1000) };
      const revCid = cidFromDagCbor(rev);

      let dec: Record<string, unknown>;
      if (mode === 'sybil') {
        const sybilKp = generateEd25519Keypair();
        const body = {
          v: 1,
          journal_did: 'did:cairn:sybilaifarm999999',
          submission_cid: revCid.cid,
          decision: 'ACCEPT',
          review_cids: [],
          rationale_cid: rationaleCid,
          ts: Math.floor(Date.now() / 1000),
        };
        dec = { ...body, sig: signRecord(sybilKp.privateKeyObj, CAIRN_DST.DECISION, body) };
      } else {
        const body = {
          v: 1,
          journal_did: board.journalDid,
          submission_cid: revCid.cid,
          decision: 'ACCEPT',
          review_cids: [],
          rationale_cid: rationaleCid,
          ts: Math.floor(Date.now() / 1000),
        };
        const pre = Buffer.concat([
          Buffer.from(CAIRN_DST.DECISION, 'ascii'),
          Buffer.from([0x00]),
          createHash('sha256').update(dagCborEncode(body)).digest(),
        ]);
        const frost = frostSignMessage(board, [1, 2, 3], pre);
        dec = { ...body, sig: frost.signature };
      }

      const blocksBefore = node.blocks.size;
      try {
        const ingested = node.ingestCertifiedDecision(dagCborEncode(dec), revCid.bytes);
        res.json({
          mode,
          accepted: true,
          bytesAdded: node.blocks.size - blocksBefore,
          detail: `Ingested into curated pinning store (${ingested.decision_cid}) at log leaf #${ingested.leaf_index}`,
          state: node.getPublicSnapshot(),
        });
      } catch (e) {
        res.json({
          mode,
          accepted: false,
          bytesAdded: 0,
          detail: (e as Error).message,
          state: node.getPublicSnapshot(),
        });
      }
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/consortium/failover-test', (req, res) => {
    try {
      const targetCidStr = String(req.body?.cid || '');
      const data = node.blocks.get(targetCidStr);
      if (!data) {
        res.status(404).json({ error: 'Select a pinned CID to test multi-gateway failover' });
        return;
      }
      const targetCid = CID.fromString(targetCidStr);
      const tampered = Buffer.from(data);
      if (tampered.length > 0) tampered[0] ^= 0x01;

      const attempts = [
        {
          gateway: 'https://cairn.libraries.mit.edu',
          httpStatus: 503,
          latencyMs: 18,
          sha256Match: false,
          verdict: 'Skipped (HTTP 503 Service Unavailable — scraper flood)',
        },
        {
          gateway: 'https://rogue-mirror.example.net',
          httpStatus: 200,
          latencyMs: 24,
          sha256Match: createHash('sha256').update(tampered).digest().equals(targetCid.digest),
          verdict: 'Rejected locally (HTTP 200 body SHA-256 mismatch — 1-byte tamper detected)',
        },
        {
          gateway: 'https://cairn.library.ethz.ch',
          httpStatus: 200,
          latencyMs: 21,
          sha256Match: createHash('sha256').update(data).digest().equals(targetCid.digest),
          verdict: 'Verified & served (Client SHA-256 matches CIDv1 digest)',
        },
      ];
      res.json({
        cid: targetCidStr,
        expectedDigestHex: targetCid.digest.toString('hex'),
        bytesVerified: data.length,
        resolvedBy: 'https://cairn.library.ethz.ch',
        attempts,
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.get('/api/log/proof', (req, res) => {
    try {
      const size = node.log.leaves.length;
      const idx = asInt(req.query.index, 0, 0, Math.max(0, size - 1));
      const sth = node.log.signedTreeHead();
      const proof = node.log.inclusionProof(idx, size);
      const verified = TransparencyLog.verifyInclusion(
        node.log.leaves[idx],
        idx,
        size,
        proof,
        sth.root_hash
      );
      res.json({
        index: idx,
        treeSize: size,
        rootHashHex: sth.root_hash.toString('hex'),
        leafMeta: node.log.metadata[idx],
        proofHashesHex: proof.map((p) => p.toString('hex')),
        proofBytes: proof.length * 32,
        verified,
      });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/log/equivocation-test', (req, res) => {
    try {
      const size = node.log.leaves.length;
      const first = asInt(req.body?.first, Math.max(1, Math.floor(size / 2)), 1, size);
      const second = asInt(req.body?.second, size, first, size);
      const simulateFork = Boolean(req.body?.simulateFork);

      const h1 = node.log.leaves.slice(0, first);
      // Compute root at tree size `first` directly from current log prefix
      const prefixLog = new TransparencyLog('prefix');
      for (const l of h1) prefixLog.append(l);
      const rootFirst = prefixLog.signedTreeHead().root_hash;

      if (!simulateFork) {
        const rootSecond = node.log.signedTreeHead().root_hash;
        const proof = node.log.consistencyProof(first, second);
        const prefixSecondLog = new TransparencyLog('second');
        for (const l of node.log.leaves.slice(0, second)) prefixSecondLog.append(l);
        const exactRootSecond = prefixSecondLog.signedTreeHead().root_hash;
        const verified = TransparencyLog.verifyConsistency(
          first,
          second,
          rootFirst,
          exactRootSecond,
          proof
        );
        res.json({
          first,
          second,
          simulateFork: false,
          rootFirstHex: rootFirst.toString('hex'),
          rootSecondHex: exactRootSecond.toString('hex'),
          proofHashesHex: proof.map((p) => p.toString('hex')),
          verified,
          detail: verified
            ? `Append-only consistency verified across tree sizes ${first} -> ${second} (${proof.length * 32} bytes).`
            : 'Consistency proof verification failed.',
          currentRootHex: rootSecond.toString('hex'),
        });
      } else {
        // Forked log mutates leaf 0 to simulate split-view history rewrite
        const forkedLog = new TransparencyLog('forked-equivocator');
        for (let i = 0; i < second; i++) {
          const leaf =
            i === 0
              ? Buffer.concat([node.log.leaves[i], Buffer.from('EQUIVOCATED')])
              : node.log.leaves[i];
          forkedLog.append(leaf);
        }
        const forkedRootSecond = forkedLog.signedTreeHead().root_hash;
        const forgedProof = forkedLog.consistencyProof(first, second);
        const verified = TransparencyLog.verifyConsistency(
          first,
          second,
          rootFirst,
          forkedRootSecond,
          forgedProof
        );
        res.json({
          first,
          second,
          simulateFork: true,
          rootFirstHex: rootFirst.toString('hex'),
          rootSecondHex: forkedRootSecond.toString('hex'),
          proofHashesHex: forgedProof.map((p) => p.toString('hex')),
          verified,
          detail: !verified
            ? `Split-view equivocation CAUGHT deterministically: forked log mutated leaf #0, failing RFC 6962 consistency check from size ${first} -> ${second}.`
            : 'Unexpectedly verified forked log',
        });
      }
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/conformance/run', (_req, res) => {
    const report = runAllConformanceGates();
    res.json(report);
  });

  // =========================================================================
  // VITE DEV MIDDLEWARE / PRODUCTION STATIC DIST
  // =========================================================================

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`CAIRN v1 Gateway & Node listening on http://0.0.0.0:${port}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start CAIRN server:', err);
  process.exit(1);
});
