import { useState } from 'react';
import {
  CheckCircle2,
  AlertCircle,
  KeyRound,
  RotateCw,
  ShieldCheck,
  ChevronDown,
  ChevronRight,
  Search,
  Plus,
  X,
} from 'lucide-react';
import type { CairnStateSnapshot } from '../types/cairn';

interface AuthorEntry {
  id: string;
  name: string;
  affiliation: string;
  orcid: string;
}

interface OrcidResult {
  orcid: string;
  name: string;
  affiliation: string;
}

interface LifecycleViewProps {
  state: CairnStateSnapshot;
  initialPaperId?: string;
  initialStep?: 1 | 2 | 3 | 4 | 5;
  onRefresh: (newState: CairnStateSnapshot) => void;
}

export function LifecycleView({
  state,
  initialPaperId,
  initialStep = 2,
  onRefresh,
}: LifecycleViewProps) {
  const defaultActivePaper =
    initialPaperId ??
    state.papers.find((p) => p.stage !== 'camera_ready')?.id ??
    state.papers[0]?.id ??
    '';

  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(initialStep);
  const [activePaperId, setActivePaperId] = useState<string>(defaultActivePaper);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [expandedDid, setExpandedDid] = useState<string | null>(null);

  // Keychain form
  const [idName, setIdName] = useState('');
  const [idAffil, setIdAffil] = useState('');
  const [idRole, setIdRole] = useState<'author' | 'reviewer' | 'editor'>('author');
  const [idOrcid, setIdOrcid] = useState('');
  const [idDns, setIdDns] = useState('');

  // Blind submission form
  const [title, setTitle] = useState('');
  const [field, setField] = useState('Applied Cryptography');
  const [abstractText, setAbstractText] = useState('');
  const [manuscriptBody, setManuscriptBody] = useState('');
  const [authors, setAuthors] = useState<AuthorEntry[]>([
    { id: 'author-1', name: '', affiliation: '', orcid: '' },
  ]);
  const [orcidQuery, setOrcidQuery] = useState('');
  const [orcidResults, setOrcidResults] = useState<OrcidResult[]>([]);
  const [orcidSearching, setOrcidSearching] = useState(false);
  const [orcidMessage, setOrcidMessage] = useState<string | null>(null);
  const [licenseSpdx, setLicenseSpdx] = useState('CC-BY-4.0');
  const [datasetName, setDatasetName] = useState('');
  const [datasetSizeMb, setDatasetSizeMb] = useState('256');

  // Blind review form
  const [poolBoardDid, setPoolBoardDid] = useState(state.boards[0]?.journalDid ?? '');
  const [poolSize, setPoolSize] = useState(3);
  const [inviteeSlot, setInviteeSlot] = useState('referee-slot-2');
  const [reviewerDid, setReviewerDid] = useState(
    state.identities.find((i) => i.role === 'reviewer')?.did ?? state.identities[0]?.did ?? ''
  );
  const [reviewText, setReviewText] = useState(
    'The methodology is rigorous, the experimental evaluation is reproducible, and the writing is clear throughout.'
  );
  const [scoreNovelty, setScoreNovelty] = useState(880);
  const [scoreSoundness, setScoreSoundness] = useState(930);
  const [scoreClarity, setScoreClarity] = useState(900);
  const [includeCredit, setIncludeCredit] = useState(true);

  // Editorial board sign-off
  const [frostBoardDid, setFrostBoardDid] = useState(state.boards[0]?.journalDid ?? '');
  const [frostSigners, setFrostSigners] = useState<number[]>([1, 2, 3]);
  const [frostDecision, setFrostDecision] = useState<'ACCEPT' | 'REJECT' | 'RETRACT'>('ACCEPT');
  const [frostVolume, setFrostVolume] = useState('Vol. 12, Issue 1 (2026)');
  const [frostRationale, setFrostRationale] = useState(
    'Verified referee reports unanimously support publication in this issue.'
  );
  const [showTranscript, setShowTranscript] = useState(false);
  const [frostTranscript, setFrostTranscript] = useState<{
    verified: boolean;
    message: string;
    groupCommitmentHex: string;
    challengeHex: string;
    signerIds: number[];
    threshold: number;
  } | null>(null);

  const activePaper = state.papers.find((p) => p.id === activePaperId) ?? state.papers[0];
  const selectedFrostBoard =
    state.boards.find((b) => b.journalDid === frostBoardDid) ?? state.boards[0];

  const notify = (kind: 'success' | 'error', text: string) => setFeedback({ kind, text });

  const handleCreateIdentity = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/identities', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          displayName: idName,
          affiliation: idAffil,
          role: idRole,
          orcid: idOrcid,
          dnsDomain: idDns,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      setIdName('');
      setIdAffil('');
      setIdOrcid('');
      setIdDns('');
      notify('success', `Signing key created and anchored in the public audit log (${data.did}).`);
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRotateIdentity = async (did: string, useRecoveryKey: boolean) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/identities/${encodeURIComponent(did)}/rotate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ useRecoveryKey }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      notify(
        'success',
        useRecoveryKey
          ? 'Key recovered using offline backup key and verified across the full key chain.'
          : 'Active signing key rotated cleanly while preserving your permanent researcher identity.'
      );
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitPaper = async (e: React.FormEvent) => {
    e.preventDefault();
    const validAuthors = authors
      .map((a) => ({
        name: a.name.trim(),
        affiliation: a.affiliation.trim(),
        orcid: a.orcid.trim(),
      }))
      .filter((a) => a.name.length > 0);
    if (validAuthors.length === 0) {
      notify('error', 'Please enter at least one author name before submitting.');
      return;
    }
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/papers/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title,
          abstract: abstractText,
          manuscriptBody,
          field,
          authors: validAuthors,
          licenseSpdx,
          rrsStatement: `Author Accepted Manuscript licensed ${licenseSpdx} under cOAlition S Rights Retention.`,
          datasetName: datasetName.trim() || undefined,
          datasetSizeMb: Number(datasetSizeMb) || 256,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      setActivePaperId(data.paperId);
      setTitle('');
      setAbstractText('');
      setManuscriptBody('');
      setDatasetName('');
      setAuthors([{ id: `author-${Date.now()}`, name: '', affiliation: '', orcid: '' }]);
      setOrcidQuery('');
      setOrcidResults([]);
      setOrcidMessage(null);
      notify(
        'success',
        'Manuscript submitted anonymously. Your author list is cryptographically sealed until acceptance.'
      );
      setStep(3);
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleOpenPool = async () => {
    if (!activePaper) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/papers/${encodeURIComponent(activePaper.id)}/pool`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          journalDid: poolBoardDid,
          poolSize,
          signerIds: [1, 2, 3],
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      notify('success', `Blind invitation pool opened for ${poolSize} referees.`);
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activePaper) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/papers/${encodeURIComponent(activePaper.id)}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteeId: inviteeSlot,
          reviewerDid: includeCredit ? reviewerDid : undefined,
          reviewText,
          scores: {
            novelty: scoreNovelty,
            soundness: scoreSoundness,
            clarity: scoreClarity,
          },
          includeTenureCredit: includeCredit,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      const nextNum = (activePaper.reviews.length + 2).toString();
      setInviteeSlot(`referee-slot-${nextNum}`);
      notify(
        'success',
        'Anonymous peer review verified and published. Your identity remains unlinkable to the report.'
      );
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleFrostCertify = async (allowUnderThresholdTest: boolean) => {
    if (!activePaper || !selectedFrostBoard) return;
    setBusy(true);
    setFeedback(null);
    setFrostTranscript(null);
    try {
      const res = await fetch(`/api/papers/${encodeURIComponent(activePaper.id)}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          journalDid: selectedFrostBoard.journalDid,
          decision: frostDecision,
          signerIds: frostSigners,
          rationaleText: frostRationale,
          volume: frostVolume,
          allowUnderThresholdTest,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      const r = data.result;
      setFrostTranscript({
        verified: r.verified,
        message: r.verified
          ? `Threshold signature verified (${r.transcript.signerIds.length} of ${selectedFrostBoard.totalMembers} editors).`
          : `Rejected: ${r.transcript.signerIds.length} signatures cannot meet the board threshold of ${selectedFrostBoard.threshold}.`,
        groupCommitmentHex: r.transcript.groupCommitmentHex,
        challengeHex: r.transcript.challengeHex,
        signerIds: r.transcript.signerIds,
        threshold: r.transcript.threshold,
      });
      if (r.verified) {
        notify('success', `Editorial decision (${frostDecision}) signed and recorded in the audit log.`);
      } else {
        notify(
          'error',
          `Quorum not reached: ${frostSigners.length} editors cannot produce a valid board signature (at least ${selectedFrostBoard.threshold} required).`
        );
      }
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDeAnon = async () => {
    if (!activePaper) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch(`/api/papers/${encodeURIComponent(activePaper.id)}/deanon`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      onRefresh(data.state);
      notify(
        'success',
        'Author identities unsealed, verified against the original submission seal, and preserved across the library network.'
      );
    } catch (err) {
      notify('error', (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleOrcidSearch = async () => {
    const q = orcidQuery.trim();
    if (q.length < 2) {
      setOrcidResults([]);
      setOrcidMessage('Enter at least 2 characters (name or ORCID iD) to search.');
      return;
    }
    setOrcidSearching(true);
    setOrcidMessage(null);
    try {
      const res = await fetch(`/api/orcid/search?q=${encodeURIComponent(q)}`);
      const data = await res.json();
      const list: OrcidResult[] = Array.isArray(data.results) ? data.results : [];
      setOrcidResults(list);
      if (data.unavailable) {
        setOrcidMessage('ORCID registry lookup is unavailable right now — enter author details manually below.');
      } else if (list.length === 0) {
        setOrcidMessage('No ORCID records matched that query — you can enter details manually below.');
      }
    } catch {
      setOrcidMessage('ORCID lookup could not complete — enter author details manually below.');
    } finally {
      setOrcidSearching(false);
    }
  };

  const addAuthorFromOrcid = (item: OrcidResult) => {
    setAuthors((prev) => {
      // Fill the first blank row if present; otherwise append a new co-author row
      const blankIdx = prev.findIndex((a) => !a.name.trim() && !a.orcid.trim());
      if (blankIdx >= 0) {
        return prev.map((a, i) =>
          i === blankIdx
            ? { ...a, name: item.name, affiliation: item.affiliation, orcid: item.orcid }
            : a
        );
      }
      return [
        ...prev,
        {
          id: `author-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          name: item.name,
          affiliation: item.affiliation,
          orcid: item.orcid,
        },
      ];
    });
    setOrcidResults([]);
    setOrcidQuery('');
    setOrcidMessage(null);
  };

  const updateAuthorField = (id: string, fieldKey: 'name' | 'affiliation' | 'orcid', value: string) => {
    setAuthors((prev) => prev.map((a) => (a.id === id ? { ...a, [fieldKey]: value } : a)));
  };

  const addCoAuthorRow = () => {
    setAuthors((prev) => [
      ...prev,
      {
        id: `author-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name: '',
        affiliation: '',
        orcid: '',
      },
    ]);
  };

  const removeAuthorRow = (id: string) => {
    setAuthors((prev) => (prev.length > 1 ? prev.filter((a) => a.id !== id) : prev));
  };

  const toggleFrostSigner = (id: number) => {
    setFrostSigners((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id].sort((a, b) => a - b)
    );
  };

  const steps: Array<{ id: 1 | 2 | 3 | 4 | 5; label: string }> = [
    { id: 1, label: 'Keychain' },
    { id: 2, label: 'Submit Paper' },
    { id: 3, label: 'Peer Review' },
    { id: 4, label: 'Editorial Sign-Off' },
    { id: 5, label: 'Publish Final' },
  ];

  const inputClass =
    'w-full text-[14px] bg-white border border-black/[0.12] rounded-xl px-3.5 py-2.5 text-[#1D1D1F] placeholder:text-[#86868B] focus:outline-none focus:ring-2 focus:ring-[#0071E3]/25 focus:border-[#0071E3]';

  return (
    <div className="space-y-8">
      {/* Header & Step Segmented Bar */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="space-y-2">
          <h1 className="text-3xl sm:text-[36px] font-semibold text-[#1D1D1F] leading-tight">
            Publishing &amp; Keychain
          </h1>
          <p className="text-[15px] text-[#6E6E73]">
            Manage researcher signing keys, submit anonymized manuscripts, and sign editorial decisions.
          </p>
        </div>

        {step >= 3 && (
          <div className="flex items-center gap-3">
            <label htmlFor="active-paper-select" className="text-[12px] font-medium text-[#6E6E73] whitespace-nowrap">
              Manuscript
            </label>
            <select
              id="active-paper-select"
              value={activePaper?.id ?? ''}
              onChange={(e) => {
                setActivePaperId(e.target.value);
                setFrostTranscript(null);
              }}
              className="text-[13px] bg-white border border-black/[0.12] rounded-xl px-3.5 py-2 text-[#1D1D1F] max-w-xs truncate focus:outline-none focus:ring-2 focus:ring-[#0071E3]/25"
            >
              {state.papers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.title.slice(0, 52)}
                </option>
              ))}
            </select>
          </div>
        )}
      </section>

      {/* Apple Segmented Navigation */}
      <div className="inline-flex flex-wrap items-center gap-0.5 p-1 bg-black/[0.06] rounded-xl">
        {steps.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => {
              setStep(s.id);
              setFeedback(null);
            }}
            className={`px-4 py-1.5 text-[13px] font-medium rounded-[9px] transition-all whitespace-nowrap shrink-0 cursor-pointer ${
              step === s.id
                ? 'bg-white text-[#1D1D1F] shadow-xs'
                : 'text-[#6E6E73] hover:text-[#1D1D1F]'
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>

      {feedback && (
        <div
          className={`flex items-start gap-2.5 px-4 py-3.5 rounded-xl text-[13px] border ${
            feedback.kind === 'success'
              ? 'bg-[#1D8A4E]/[0.07] border-[#1D8A4E]/20 text-[#1D1D1F]'
              : 'bg-[#D70015]/[0.06] border-[#D70015]/20 text-[#D70015]'
          }`}
        >
          {feedback.kind === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-[#1D8A4E] shrink-0 mt-0.5" />
          ) : (
            <AlertCircle className="w-4 h-4 text-[#D70015] shrink-0 mt-0.5" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      {/* 1. GPG KEYCHAIN STYLE IDENTITY MANAGER */}
      {step === 1 && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-7 bg-white rounded-2xl border border-black/[0.07] overflow-hidden">
            <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#1D1D1F]">
                <KeyRound className="w-4 h-4 text-[#6E6E73]" />
                <span>Researcher Signing Keys</span>
              </div>
              <span className="text-[12px] text-[#6E6E73] tabular-nums">
                {state.identities.length} verified keys
              </span>
            </div>

            <div className="divide-y divide-black/[0.06]">
              {state.identities.map((id) => {
                const isExpanded = expandedDid === id.did;
                return (
                  <div key={id.did} className="p-5 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="text-[15px] font-semibold text-[#1D1D1F]">{id.displayName}</div>
                        <div className="text-[13px] text-[#6E6E73]">
                          {id.affiliation}
                          {id.orcid ? ` · ORCID ${id.orcid}` : ''}
                        </div>
                      </div>
                      <div className="text-right text-[12px]">
                        <div className="font-medium text-[#1D8A4E]">
                          {id.chainValid ? 'Trusted & Valid' : 'Invalid'}
                        </div>
                        <div className="text-[#86868B] tabular-nums">
                          Key generation {id.chainLength}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                      <button
                        type="button"
                        onClick={() => setExpandedDid(isExpanded ? null : id.did)}
                        className="inline-flex items-center gap-1 text-[12px] font-medium text-[#0071E3] hover:underline cursor-pointer"
                      >
                        {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        <span>{isExpanded ? 'Hide key details' : 'Show key fingerprint & history'}</span>
                      </button>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleRotateIdentity(id.did, false)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] transition-colors cursor-pointer disabled:opacity-50"
                        >
                          <RotateCw className="w-3 h-3" />
                          <span>Rotate Key</span>
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleRotateIdentity(id.did, true)}
                          className="px-3 py-1.5 text-[12px] font-medium text-[#6E6E73] hover:text-[#1D1D1F] transition-colors cursor-pointer disabled:opacity-50"
                        >
                          Recover Backup
                        </button>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="bg-[#F5F5F7] rounded-xl p-4 space-y-2 text-[12px]">
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-[#6E6E73]">Permanent ID</span>
                          <span className="font-mono text-[#1D1D1F]">{id.did}</span>
                        </div>
                        {id.dnsDomain && (
                          <div className="flex flex-wrap justify-between gap-2">
                            <span className="text-[#6E6E73]">Institutional DNS</span>
                            <span className="font-mono text-[#1D1D1F]">_cairn.{id.dnsDomain}</span>
                          </div>
                        )}
                        <div className="pt-2 border-t border-black/[0.06] space-y-1 font-mono text-[11px] text-[#6E6E73]">
                          {id.history.map((h) => (
                            <div key={h.cidStr} className="flex justify-between gap-2">
                              <span>
                                Rev {h.seq} ({h.rotatedBy === 'genesis' ? 'Created' : h.rotatedBy === 'active_pk' ? 'Routine rotation' : 'Backup recovery'})
                              </span>
                              <span>{h.activePkHex.slice(0, 16)}…</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <form
            onSubmit={handleCreateIdentity}
            className="lg:col-span-5 bg-white rounded-2xl border border-black/[0.07] p-6 sm:p-7 space-y-5"
          >
            <div className="space-y-1">
              <h2 className="text-[18px] font-semibold text-[#1D1D1F]">New Signing Key</h2>
              <p className="text-[13px] text-[#6E6E73] leading-relaxed">
                Creates an Ed25519 signing key paired with an offline recovery key so you never lose
                your scholarly identity if a device is replaced.
              </p>
            </div>

            <div className="space-y-3.5">
              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Full Name</label>
                <input
                  type="text"
                  required
                  value={idName}
                  onChange={(e) => setIdName(e.target.value)}
                  placeholder="Dr. Ada Lovelace"
                  className={inputClass}
                />
              </div>
              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Institution</label>
                <input
                  type="text"
                  required
                  value={idAffil}
                  onChange={(e) => setIdAffil(e.target.value)}
                  placeholder="University of Oxford"
                  className={inputClass}
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Role</label>
                  <select
                    value={idRole}
                    onChange={(e) => setIdRole(e.target.value as 'author' | 'reviewer' | 'editor')}
                    className={inputClass}
                  >
                    <option value="author">Author</option>
                    <option value="reviewer">Reviewer</option>
                    <option value="editor">Editor</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">ORCID</label>
                  <input
                    type="text"
                    value={idOrcid}
                    onChange={(e) => setIdOrcid(e.target.value)}
                    placeholder="0000-0002-1234-5678"
                    className={inputClass}
                  />
                </div>
              </div>
              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                  Department Domain (Optional)
                </label>
                <input
                  type="text"
                  value={idDns}
                  onChange={(e) => setIdDns(e.target.value)}
                  placeholder="cs.ox.ac.uk"
                  className={inputClass}
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Creating Key…' : 'Create Signing Key'}
            </button>
          </form>
        </div>
      )}

      {/* 2. SUBMIT PAPER */}
      {step === 2 && (
        <form
          onSubmit={handleSubmitPaper}
          className="bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-10 max-w-3xl space-y-6"
        >
          <div className="space-y-1.5">
            <h2 className="text-[22px] font-semibold text-[#1D1D1F]">Submit an Anonymous Manuscript</h2>
            <p className="text-[14px] text-[#6E6E73] leading-relaxed">
              Your co-author list is sealed cryptographically during double-blind peer review and
              revealed automatically once accepted by an editorial board.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="sm:col-span-2">
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Title</label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Reproducible Verification for Global Climate Checkpoints"
                className={inputClass}
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Discipline</label>
              <input
                type="text"
                value={field}
                onChange={(e) => setField(e.target.value)}
                className={inputClass}
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Open-Access License
              </label>
              <select
                value={licenseSpdx}
                onChange={(e) => setLicenseSpdx(e.target.value)}
                className={inputClass}
              >
                {state.node.openLicenses.map((lic) => (
                  <option key={lic} value={lic}>
                    {lic}
                  </option>
                ))}
              </select>
            </div>

            <div className="sm:col-span-2">
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Abstract</label>
              <textarea
                required
                rows={3}
                value={abstractText}
                onChange={(e) => setAbstractText(e.target.value)}
                placeholder="Summarize the research problem, method, and key findings…"
                className={inputClass}
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Manuscript Notes (Anonymized)
              </label>
              <textarea
                rows={3}
                value={manuscriptBody}
                onChange={(e) => setManuscriptBody(e.target.value)}
                placeholder="Omit author names and grant numbers for double-blind review…"
                className={inputClass}
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Companion Dataset (Optional)
              </label>
              <input
                type="text"
                value={datasetName}
                onChange={(e) => setDatasetName(e.target.value)}
                placeholder="experiment-data-2026.tar.zst"
                className={inputClass}
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Dataset Size (MB)
              </label>
              <input
                type="number"
                min={120}
                value={datasetSizeMb}
                onChange={(e) => setDatasetSizeMb(e.target.value)}
                className={`${inputClass} tabular-nums`}
              />
            </div>
          </div>

          <div className="space-y-4 pt-1">
            <div className="space-y-1">
              <label className="block text-[12px] font-medium text-[#6E6E73]">
                Sealed Authors &amp; Co-Authors (Hidden from referees until acceptance)
              </label>
              <p className="text-[12px] text-[#86868B]">
                Search the ORCID registry or enter each author manually below.
              </p>
            </div>

            {/* ORCID Registry Search */}
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 text-[#86868B] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="search"
                    value={orcidQuery}
                    onChange={(e) => setOrcidQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleOrcidSearch();
                      }
                    }}
                    placeholder="Search ORCID by researcher name or 0000-0000-0000-0000…"
                    aria-label="Search ORCID registry"
                    className="w-full pl-9 pr-3.5 py-2 text-[13px] bg-[#F5F5F7] border border-black/[0.08] rounded-xl text-[#1D1D1F] placeholder:text-[#86868B] focus:outline-none focus:bg-white focus:ring-2 focus:ring-[#0071E3]/25 focus:border-[#0071E3]"
                  />
                </div>
                <button
                  type="button"
                  onClick={handleOrcidSearch}
                  disabled={orcidSearching}
                  className="px-4 py-2 text-[13px] font-medium text-[#1D1D1F] bg-[#F5F5F7] border border-black/[0.08] rounded-xl hover:bg-black/[0.08] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                >
                  {orcidSearching ? 'Searching…' : 'Search ORCID'}
                </button>
              </div>

              {orcidMessage && (
                <p className="text-[12px] text-[#6E6E73]">{orcidMessage}</p>
              )}

              {orcidResults.length > 0 && (
                <div className="bg-white border border-black/[0.1] rounded-xl divide-y divide-black/[0.06] overflow-hidden">
                  {orcidResults.map((item) => (
                    <div
                      key={item.orcid}
                      className="px-4 py-2.5 flex items-center justify-between gap-3 text-[13px] hover:bg-[#F5F5F7]/70"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[#1D1D1F] truncate">{item.name}</div>
                        <div className="text-[12px] text-[#6E6E73] truncate">
                          {item.affiliation ? `${item.affiliation} · ` : ''}
                          <span className="font-mono tabular-nums">{item.orcid}</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => addAuthorFromOrcid(item)}
                        className="px-3 py-1 text-[12px] font-medium text-[#0071E3] bg-[#0071E3]/[0.08] rounded-full hover:bg-[#0071E3]/[0.15] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Add
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Editable Author / Co-Author Input Rows */}
            <div className="space-y-3">
              {authors.map((author, idx) => (
                <div
                  key={author.id}
                  className="bg-[#F5F5F7]/70 border border-black/[0.07] rounded-xl p-4 space-y-3"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium text-[#6E6E73]">
                      {idx === 0 ? 'Primary Author' : `Co-Author ${idx}`}
                    </span>
                    {idx > 0 && (
                      <button
                        type="button"
                        onClick={() => removeAuthorRow(author.id)}
                        className="inline-flex items-center gap-1 text-[12px] text-[#6E6E73] hover:text-[#D70015] transition-colors cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                        <span>Remove</span>
                      </button>
                    )}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <input
                      type="text"
                      required={idx === 0}
                      value={author.name}
                      onChange={(e) => updateAuthorField(author.id, 'name', e.target.value)}
                      placeholder="Full Name"
                      aria-label={idx === 0 ? 'Primary author full name' : `Co-author ${idx} full name`}
                      className={inputClass}
                    />
                    <input
                      type="text"
                      value={author.affiliation}
                      onChange={(e) => updateAuthorField(author.id, 'affiliation', e.target.value)}
                      placeholder="Institution / Affiliation"
                      aria-label={idx === 0 ? 'Primary author affiliation' : `Co-author ${idx} affiliation`}
                      className={inputClass}
                    />
                    <input
                      type="text"
                      value={author.orcid}
                      onChange={(e) => updateAuthorField(author.id, 'orcid', e.target.value)}
                      placeholder="ORCID iD (optional)"
                      aria-label={idx === 0 ? 'Primary author ORCID' : `Co-author ${idx} ORCID`}
                      className={`${inputClass} font-mono tabular-nums`}
                    />
                  </div>
                </div>
              ))}
            </div>

            <div>
              <button
                type="button"
                onClick={addCoAuthorRow}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-[13px] font-medium text-[#0071E3] bg-[#0071E3]/[0.08] rounded-full hover:bg-[#0071E3]/[0.14] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{authors.length === 1 ? 'Add Co-Author' : 'Add another Co-Author'}</span>
              </button>
            </div>
          </div>

          <div className="pt-2">
            <button
              type="submit"
              disabled={busy || !authors.some((a) => a.name.trim().length > 0)}
              className="px-6 py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Sealing & Submitting…' : 'Submit Anonymously'}
            </button>
          </div>
        </form>
      )}

      {/* 3. PEER REVIEW */}
      {step === 3 && activePaper && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 bg-white rounded-2xl border border-black/[0.07] p-6 space-y-5">
            <div className="space-y-1">
              <h2 className="text-[18px] font-semibold text-[#1D1D1F]">Blind Review Invitations</h2>
              <p className="text-[13px] text-[#6E6E73] leading-relaxed">
                Each invited referee receives a one-time blind credential. Even handling editors
                cannot trace which referee authored which report.
              </p>
            </div>

            {!activePaper.pool ? (
              <div className="space-y-4">
                <div>
                  <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                    Editorial Board
                  </label>
                  <select
                    value={poolBoardDid}
                    onChange={(e) => setPoolBoardDid(e.target.value)}
                    className={inputClass}
                  >
                    {state.boards.map((b) => (
                      <option key={b.journalDid} value={b.journalDid}>
                        {b.journalName}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                    Number of Invited Referees
                  </label>
                  <input
                    type="number"
                    min={2}
                    max={7}
                    value={poolSize}
                    onChange={(e) => setPoolSize(Number(e.target.value))}
                    className={`${inputClass} tabular-nums`}
                  />
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleOpenPool}
                  className="w-full py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer disabled:opacity-50"
                >
                  {busy ? 'Preparing Invitations…' : 'Open Blind Review Pool'}
                </button>
              </div>
            ) : (
              <dl className="divide-y divide-black/[0.06] text-[13px]">
                <div className="py-3 flex justify-between gap-2">
                  <dt className="text-[#6E6E73]">Editorial Board</dt>
                  <dd className="font-medium text-[#1D1D1F] text-right">{activePaper.pool.journalName}</dd>
                </div>
                <div className="py-3 flex justify-between gap-2">
                  <dt className="text-[#6E6E73]">Reports Submitted</dt>
                  <dd className="font-medium tabular-nums text-[#1D1D1F]">
                    {activePaper.pool.claimedCount} of {activePaper.pool.poolSize}
                  </dd>
                </div>
                <div className="py-3 flex justify-between gap-2">
                  <dt className="text-[#6E6E73]">Invitation Key</dt>
                  <dd className={activePaper.pool.zeroized ? 'text-[#1D8A4E] font-medium' : 'text-[#0071E3] font-medium'}>
                    {activePaper.pool.zeroized ? 'Destroyed (Pool Full)' : 'Active'}
                  </dd>
                </div>
              </dl>
            )}
          </div>

          <form
            onSubmit={handleSubmitReview}
            className="lg:col-span-7 bg-white rounded-2xl border border-black/[0.07] p-6 sm:p-7 space-y-5"
          >
            <div className="space-y-1">
              <h2 className="text-[18px] font-semibold text-[#1D1D1F]">Submit Anonymous Report</h2>
              <p className="text-[13px] text-[#6E6E73]">
                Claims one blind invitation slot, signs your report with a disposable key, and
                publishes without linking your name.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                  Invitation Slot ID
                </label>
                <input
                  type="text"
                  required
                  value={inviteeSlot}
                  onChange={(e) => setInviteeSlot(e.target.value)}
                  className={inputClass}
                />
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                  Private Tenure Receipt Identity
                </label>
                <select
                  value={reviewerDid}
                  onChange={(e) => setReviewerDid(e.target.value)}
                  disabled={!includeCredit}
                  className={`${inputClass} disabled:opacity-50`}
                >
                  {state.identities.map((id) => (
                    <option key={id.did} value={id.did}>
                      {id.displayName}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <label className="flex items-center gap-2.5 text-[13px] text-[#1D1D1F] cursor-pointer">
              <input
                type="checkbox"
                checked={includeCredit}
                onChange={(e) => setIncludeCredit(e.target.checked)}
                className="accent-[#0071E3]"
              />
              <span>Keep a private cryptographic receipt so I can prove referee service for tenure</span>
            </label>

            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Referee Evaluation
              </label>
              <textarea
                required
                rows={3}
                value={reviewText}
                onChange={(e) => setReviewText(e.target.value)}
                className={inputClass}
              />
            </div>

            <div className="grid grid-cols-3 gap-5 pt-1">
              <div>
                <div className="flex justify-between text-[12px] mb-1.5 tabular-nums">
                  <span className="text-[#6E6E73]">Novelty</span>
                  <span className="font-semibold text-[#1D1D1F]">{(scoreNovelty / 100).toFixed(1)}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1000}
                  step={10}
                  value={scoreNovelty}
                  onChange={(e) => setScoreNovelty(Number(e.target.value))}
                  className="w-full accent-[#0071E3]"
                />
              </div>
              <div>
                <div className="flex justify-between text-[12px] mb-1.5 tabular-nums">
                  <span className="text-[#6E6E73]">Soundness</span>
                  <span className="font-semibold text-[#1D1D1F]">{(scoreSoundness / 100).toFixed(1)}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1000}
                  step={10}
                  value={scoreSoundness}
                  onChange={(e) => setScoreSoundness(Number(e.target.value))}
                  className="w-full accent-[#0071E3]"
                />
              </div>
              <div>
                <div className="flex justify-between text-[12px] mb-1.5 tabular-nums">
                  <span className="text-[#6E6E73]">Clarity</span>
                  <span className="font-semibold text-[#1D1D1F]">{(scoreClarity / 100).toFixed(1)}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1000}
                  step={10}
                  value={scoreClarity}
                  onChange={(e) => setScoreClarity(Number(e.target.value))}
                  className="w-full accent-[#0071E3]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="submit"
                disabled={busy || !activePaper.pool}
                className="px-5 py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer disabled:opacity-50"
              >
                {busy ? 'Signing Blind Report…' : 'Submit Anonymous Review'}
              </button>
              <button
                type="button"
                onClick={() => setStep(4)}
                className="px-5 py-2.5 text-[14px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] cursor-pointer"
              >
                Next: Editorial Sign-Off
              </button>
            </div>
          </form>
        </div>
      )}

      {/* 4. EDITORIAL BOARD QUORUM SIGN-OFF */}
      {step === 4 && activePaper && selectedFrostBoard && (
        <div className="bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-10 max-w-3xl space-y-6">
          <div className="space-y-1.5">
            <h2 className="text-[22px] font-semibold text-[#1D1D1F]">
              Multi-Editor Board Approval
            </h2>
            <p className="text-[14px] text-[#6E6E73] leading-relaxed">
              No single editor can accept or retract a paper alone. At least{' '}
              {selectedFrostBoard.threshold} of {selectedFrostBoard.totalMembers} board members must
              co-sign to produce a valid journal certificate.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Editorial Board
              </label>
              <select
                value={selectedFrostBoard.journalDid}
                onChange={(e) => setFrostBoardDid(e.target.value)}
                className={inputClass}
              >
                {state.boards.map((b) => (
                  <option key={b.journalDid} value={b.journalDid}>
                    {b.journalName} ({b.threshold} of {b.totalMembers} required)
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">Decision</label>
              <select
                value={frostDecision}
                onChange={(e) => setFrostDecision(e.target.value as 'ACCEPT' | 'REJECT' | 'RETRACT')}
                className={inputClass}
              >
                <option value="ACCEPT">Accept for Publication</option>
                <option value="REJECT">Decline Submission</option>
                <option value="RETRACT">Issue Formal Retraction</option>
              </select>
            </div>
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-[13px]">
              <span className="font-medium text-[#1D1D1F]">Select Co-Signing Editors</span>
              <span
                className={`font-medium tabular-nums ${
                  frostSigners.length >= selectedFrostBoard.threshold
                    ? 'text-[#1D8A4E]'
                    : 'text-[#D70015]'
                }`}
              >
                {frostSigners.length} of {selectedFrostBoard.threshold} required
              </span>
            </div>
            <div className="divide-y divide-black/[0.06] border border-black/[0.08] rounded-xl overflow-hidden">
              {selectedFrostBoard.participants.map((p) => (
                <label
                  key={p.id}
                  className="flex items-center justify-between gap-3 px-4 py-3 text-[13px] cursor-pointer hover:bg-[#F5F5F7]/70"
                >
                  <span className="flex items-center gap-3">
                    <input
                      type="checkbox"
                      checked={frostSigners.includes(p.id)}
                      onChange={() => toggleFrostSigner(p.id)}
                      className="accent-[#0071E3]"
                    />
                    <span className="font-medium text-[#1D1D1F]">{p.name}</span>
                  </span>
                  <span className="text-[#6E6E73]">{p.affiliation}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Issue / Volume
              </label>
              <input
                type="text"
                value={frostVolume}
                onChange={(e) => setFrostVolume(e.target.value)}
                className={inputClass}
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                Editorial Rationale
              </label>
              <input
                type="text"
                value={frostRationale}
                onChange={(e) => setFrostRationale(e.target.value)}
                className={inputClass}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              disabled={busy || frostSigners.length === 0}
              onClick={() => handleFrostCertify(frostSigners.length < selectedFrostBoard.threshold)}
              className="px-6 py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer disabled:opacity-50"
            >
              {busy
                ? 'Signing…'
                : frostSigners.length >= selectedFrostBoard.threshold
                  ? 'Sign Editorial Decision'
                  : `Test Under-Quorum Signing (${frostSigners.length} of ${selectedFrostBoard.threshold})`}
            </button>
            <button
              type="button"
              onClick={() => setStep(5)}
              className="px-5 py-2.5 text-[14px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] cursor-pointer"
            >
              Next: Publish Final
            </button>
          </div>

          {frostTranscript && (
            <div className="border-t border-black/[0.07] pt-4 space-y-2">
              <button
                type="button"
                onClick={() => setShowTranscript((v) => !v)}
                className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[#0071E3] hover:underline cursor-pointer"
              >
                {showTranscript ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                <span>{showTranscript ? 'Hide FROST signature transcript' : 'Inspect FROST signature transcript'}</span>
              </button>
              {showTranscript && (
                <div className="bg-[#F5F5F7] rounded-xl p-4 font-mono text-[11px] text-[#6E6E73] space-y-1.5 break-all">
                  <div className="font-sans text-[12px] font-medium text-[#1D1D1F]">{frostTranscript.message}</div>
                  <div>R: {frostTranscript.groupCommitmentHex}</div>
                  <div>c: {frostTranscript.challengeHex}</div>
                  <div>Quorum IDs: [{frostTranscript.signerIds.join(', ')}]</div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 5. PUBLISH FINAL & UNSEAL AUTHORS */}
      {step === 5 && activePaper && (
        <div className="bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-10 max-w-3xl space-y-6">
          <div className="space-y-1.5">
            <h2 className="text-[22px] font-semibold text-[#1D1D1F]">
              Unseal Authors &amp; Publish Camera-Ready Copy
            </h2>
            <p className="text-[14px] text-[#6E6E73] leading-relaxed">
              Reveals the sealed co-author identities, proves they match the original blind
              submission, and replicates the open-access manuscript across 12 university libraries.
            </p>
          </div>

          <dl className="divide-y divide-black/[0.06] border-t border-b border-black/[0.06] text-[13px]">
            <div className="py-3.5 flex justify-between gap-4">
              <dt className="text-[#6E6E73]">Manuscript</dt>
              <dd className="font-medium text-[#1D1D1F] text-right">{activePaper.title}</dd>
            </div>
            <div className="py-3.5 flex justify-between gap-4">
              <dt className="text-[#6E6E73]">License</dt>
              <dd className="font-medium text-[#1D8A4E]">{activePaper.licenseSpdx} (Approved Open Access)</dd>
            </div>
            <div className="py-3.5 flex justify-between gap-4">
              <dt className="text-[#6E6E73]">Editorial Endorsements</dt>
              <dd className="font-medium text-[#1D1D1F] tabular-nums">{activePaper.decisions.length}</dd>
            </div>
          </dl>

          {activePaper.stage === 'camera_ready' ? (
            <div className="bg-[#1D8A4E]/[0.07] rounded-xl p-5 flex items-start gap-3 text-[13px]">
              <ShieldCheck className="w-5 h-5 text-[#1D8A4E] shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div className="font-semibold text-[#1D1D1F]">
                  Published &amp; Preserved Across {activePaper.hrwReplicas.length} University Libraries
                </div>
                <div className="text-[#6E6E73]">
                  Authors unsealed and verified against the original anonymous submission.
                </div>
              </div>
            </div>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={handleDeAnon}
              className="px-6 py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors cursor-pointer disabled:opacity-50"
            >
              {busy ? 'Unsealing & Publishing…' : 'Unseal Authors & Publish Final'}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
