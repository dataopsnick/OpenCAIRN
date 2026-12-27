export interface NodeSummary {
  peerId: string;
  pinnedBlockCount: number;
  totalPinnedBytes: number;
  totalPorBlocks: number;
  porEpoch: number;
  openLicenses: string[];
}

export interface SignedTreeHeadDTO {
  log_id: string;
  tree_size: number;
  ts: number;
  root_hash: string;
  sig: string;
  cosigs: Record<string, string>;
}

export interface WitnessDTO {
  id: string;
  institution: string;
  pkHex: string;
}

export interface LogEntryDTO {
  index: number;
  recordType: string;
  cidStr: string;
  summary: string;
  ts: number;
  leafHashHex: string;
}

export interface BoardParticipantDTO {
  id: number;
  name: string;
  affiliation: string;
  publicShareHex: string;
}

export interface BoardDTO {
  journalDid: string;
  journalName: string;
  threshold: number;
  totalMembers: number;
  groupPublicKeyHex: string;
  participants: BoardParticipantDTO[];
}

export interface IdentityHistoryDTO {
  seq: number;
  cidStr: string;
  prevCidStr?: string;
  activePkHex: string;
  rotatedBy: 'genesis' | 'active_pk' | 'recovery_pk';
  ts: number;
}

export interface IdentityDTO {
  did: string;
  displayName: string;
  affiliation: string;
  role: 'author' | 'reviewer' | 'editor';
  orcid?: string;
  dnsDomain?: string;
  activePkHex: string;
  recoveryPkHex: string;
  chainLength: number;
  chainValid: boolean;
  history: IdentityHistoryDTO[];
}

export interface LibraryDTO {
  peerId: string;
  institution: string;
  asn: number;
  country: string;
  gatewayUrl: string;
  status: 'active' | 'degraded';
  consecutiveFailures: number;
  lastPorMs: number | null;
}

export interface ReviewDTO {
  reviewCid: string;
  poolCid: string;
  submissionCid: string;
  pkEphHex: string;
  ticketPrefixHex: string;
  ticketSigPrefix: string;
  bodyCid: string;
  reviewText: string;
  scores: { novelty: number; soundness: number; clarity: number };
  creditCommitHex?: string;
  hasPrivateCredit: boolean;
  creditOpened?: boolean;
  openedReviewer?: { reviewerDid: string; reviewerName: string; saltHex: string };
  ts: number;
  verified: boolean;
  verifyStatus: string;
  logIndex: number;
}

export interface DecisionDTO {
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

export interface PaperDTO {
  id: string;
  title: string;
  abstract: string;
  manuscriptBody: string;
  field: string;
  discipline: string;
  archiveCode: string;
  topic: string;
  subjectClass: string;
  citationCount: number;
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
    pkBlindDerPrefix: string;
    deadline: number;
    logIndex: number;
  };
  reviews: ReviewDTO[];
  decisions: DecisionDTO[];
  revisions: Array<{
    cidStr: string;
    parentCid?: string;
    stage: string;
    ts: number;
    logIndex: number;
  }>;
  citations: string[];
  createdAt: number;
  hrwReplicas: Array<{
    peerId: string;
    institution: string;
    asn: number;
    country: string;
    weightHex: string;
  }>;
}

export interface CairnStateSnapshot {
  node: NodeSummary;
  sth: SignedTreeHeadDTO;
  witnesses: WitnessDTO[];
  logEntries: LogEntryDTO[];
  boards: BoardDTO[];
  identities: IdentityDTO[];
  libraries: LibraryDTO[];
  papers: PaperDTO[];
}

export interface GateCheckDetail {
  label: string;
  passed: boolean;
  evidence: string;
}

export interface ConformanceGateResult {
  gate: number;
  name: string;
  specRef: string;
  passed: boolean;
  elapsedMs: number;
  summary: string;
  checks: GateCheckDetail[];
}

export interface ConformanceReport {
  timestamp: number;
  allPassed: boolean;
  passedCount: number;
  totalCount: number;
  totalElapsedMs: number;
  gates: ConformanceGateResult[];
}
