import { useState } from 'react';
import { CheckCircle2, XCircle, ShieldCheck, ChevronDown, ChevronRight } from 'lucide-react';
import type { CairnStateSnapshot } from '../types/cairn';

interface LogViewProps {
  state: CairnStateSnapshot;
}

interface InclusionProofResult {
  index: number;
  treeSize: number;
  rootHashHex: string;
  leafMeta: {
    index: number;
    recordType: string;
    cidStr: string;
    summary: string;
    leafHashHex: string;
  };
  proofHashesHex: string[];
  proofBytes: number;
  verified: boolean;
}

interface EquivocationResult {
  first: number;
  second: number;
  simulateFork: boolean;
  rootFirstHex: string;
  rootSecondHex: string;
  proofHashesHex: string[];
  verified: boolean;
  detail: string;
}

function friendlyRecordType(raw: string): string {
  switch (raw) {
    case 'IdentityDoc':
      return 'Signing Key';
    case 'ManuscriptRevision':
      return 'Manuscript';
    case 'ReviewPoolAnnounce':
      return 'Review Pool';
    case 'ReviewAttestation':
      return 'Peer Review';
    case 'EditorialDecision':
      return 'Board Decision';
    case 'DeAnonAttestation':
      return 'Author Unseal';
    default:
      return raw;
  }
}

export function LogView({ state }: LogViewProps) {
  const maxN = state.sth.tree_size;
  const [selectedLeaf, setSelectedLeaf] = useState<number>(Math.max(0, maxN - 1));
  const [incProof, setIncProof] = useState<InclusionProofResult | null>(null);
  const [incBusy, setIncBusy] = useState(false);
  const [showSthCrypto, setShowSthCrypto] = useState(false);

  const [firstSize, setFirstSize] = useState<number>(Math.max(1, Math.floor(maxN / 2)));
  const [secondSize, setSecondSize] = useState<number>(maxN);
  const [consResult, setConsResult] = useState<EquivocationResult | null>(null);
  const [consBusy, setConsBusy] = useState(false);

  const loadInclusionProof = async (idx: number) => {
    setSelectedLeaf(idx);
    setIncBusy(true);
    try {
      const res = await fetch(`/api/log/proof?index=${idx}`);
      const data = await res.json();
      if (res.ok) setIncProof(data);
    } finally {
      setIncBusy(false);
    }
  };

  const runConsistency = async (simulateFork: boolean) => {
    setConsBusy(true);
    try {
      const res = await fetch('/api/log/equivocation-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ first: firstSize, second: secondSize, simulateFork }),
      });
      const data = await res.json();
      if (res.ok) setConsResult(data);
    } finally {
      setConsBusy(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <section className="space-y-2 max-w-2xl">
        <h1 className="text-3xl sm:text-[36px] font-semibold text-[#1D1D1F] leading-tight">
          Public Audit Log
        </h1>
        <p className="text-[15px] text-[#6E6E73] leading-relaxed">
          An append-only transparency ledger co-signed by four university witnesses so no submission,
          review, or editorial decision can ever be altered silently.
        </p>
      </section>

      {/* Signed Checkpoint Card */}
      <section className="bg-white rounded-2xl border border-black/[0.07] p-7 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-[#1D8A4E] shrink-0" />
            <div>
              <div className="text-[15px] font-semibold text-[#1D1D1F]">
                Verified Ledger Checkpoint
              </div>
              <div className="text-[13px] text-[#6E6E73] tabular-nums">
                {state.sth.tree_size} immutable entries · Co-signed by {state.witnesses.length}{' '}
                independent university libraries
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowSthCrypto((v) => !v)}
            className="inline-flex items-center gap-1 text-[12px] font-medium text-[#0071E3] hover:underline cursor-pointer"
          >
            {showSthCrypto ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            <span>{showSthCrypto ? 'Hide root fingerprint' : 'Inspect root fingerprint'}</span>
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          {state.witnesses.map((w) => (
            <div key={w.id} className="bg-[#F5F5F7] rounded-xl px-4 py-3 text-[12px]">
              <div className="font-medium text-[#1D1D1F]">{w.institution}</div>
              <div className="text-[#1D8A4E] mt-0.5">Witness Signed</div>
            </div>
          ))}
        </div>

        {showSthCrypto && (
          <div className="bg-[#F5F5F7] rounded-xl p-4 font-mono text-[11px] text-[#6E6E73] space-y-1.5 break-all">
            <div>
              <span className="text-[#1D1D1F] font-medium">Root Hash:</span> {state.sth.root_hash}
            </div>
            <div>
              <span className="text-[#1D1D1F] font-medium">Signature:</span> {state.sth.sig}
            </div>
          </div>
        )}
      </section>

      {/* Split Activity Ledger + Proof Inspector */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-white rounded-2xl border border-black/[0.07] overflow-hidden">
          <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between">
            <h2 className="text-[15px] font-semibold text-[#1D1D1F]">Recent Activity</h2>
            <span className="text-[12px] text-[#6E6E73] tabular-nums">
              {state.logEntries.length} records
            </span>
          </div>
          <div className="max-h-[440px] overflow-y-auto divide-y divide-black/[0.06]">
            {[...state.logEntries].reverse().map((entry) => {
              const isSelected = incProof?.index === entry.index;
              return (
                <button
                  key={entry.index}
                  type="button"
                  onClick={() => loadInclusionProof(entry.index)}
                  className={`w-full text-left px-6 py-3.5 text-[13px] transition-colors cursor-pointer block ${
                    isSelected ? 'bg-[#0071E3]/[0.06]' : 'hover:bg-[#F5F5F7]/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-0.5">
                    <span className="font-medium text-[#1D1D1F]">
                      {friendlyRecordType(entry.recordType)}
                    </span>
                    <span className="text-[12px] text-[#86868B] tabular-nums">
                      Entry #{entry.index}
                    </span>
                  </div>
                  <div className="text-[#6E6E73] text-[12px] truncate">{entry.summary}</div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-5 bg-white rounded-2xl border border-black/[0.07] p-6 space-y-4">
          <h3 className="text-[15px] font-semibold text-[#1D1D1F]">Inclusion Proof</h3>
          {incBusy ? (
            <div className="text-[13px] text-[#6E6E73]">Verifying Merkle proof…</div>
          ) : incProof ? (
            <div className="space-y-4 text-[13px]">
              <div className="bg-[#1D8A4E]/[0.07] rounded-xl p-4 flex items-center justify-between">
                <span className="font-semibold text-[#1D8A4E]">
                  {incProof.verified ? 'Cryptographically Verified' : 'Verification Failed'}
                </span>
                <span className="text-[12px] text-[#6E6E73] tabular-nums">
                  {incProof.proofBytes} bytes
                </span>
              </div>
              <div className="text-[13px] text-[#1D1D1F]">{incProof.leafMeta.summary}</div>
              <div className="bg-[#F5F5F7] rounded-xl p-4 font-mono text-[11px] text-[#6E6E73] space-y-1">
                <div className="font-sans text-[12px] font-medium text-[#1D1D1F] mb-1.5">
                  Audit Path ({incProof.proofHashesHex.length} hashes)
                </div>
                {incProof.proofHashesHex.map((h, i) => (
                  <div key={h + i} className="truncate">
                    {i + 1}. {h}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-4 text-[13px] text-[#6E6E73]">
              <p className="leading-relaxed">
                Select any entry on the left to compute a compact cryptographic proof showing it is
                permanently locked into the signed checkpoint.
              </p>
              <button
                type="button"
                onClick={() => loadInclusionProof(selectedLeaf)}
                className="px-4 py-2 text-[13px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer"
              >
                Verify Latest Entry
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Append-Only History Verification */}
      <section className="bg-white rounded-2xl border border-black/[0.07] p-7 space-y-5">
        <div className="space-y-1">
          <h2 className="text-[18px] font-semibold text-[#1D1D1F]">
            History Consistency &amp; Tamper Detection
          </h2>
          <p className="text-[13px] text-[#6E6E73] leading-relaxed">
            Compare any earlier ledger size with the current checkpoint to confirm no historical
            entries were rewritten, or simulate a forked log to see tampering caught instantly.
          </p>
        </div>

        <div className="flex flex-wrap items-end gap-4">
          <div>
            <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
              Earlier Size
            </label>
            <input
              type="number"
              min={1}
              max={maxN}
              value={firstSize}
              onChange={(e) => setFirstSize(Math.min(maxN, Math.max(1, Number(e.target.value))))}
              className="w-24 text-[13px] bg-white border border-black/[0.12] rounded-xl px-3 py-2 tabular-nums"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
              Current Size
            </label>
            <input
              type="number"
              min={firstSize}
              max={maxN}
              value={secondSize}
              onChange={(e) => setSecondSize(Math.min(maxN, Math.max(firstSize, Number(e.target.value))))}
              className="w-24 text-[13px] bg-white border border-black/[0.12] rounded-xl px-3 py-2 tabular-nums"
            />
          </div>
          <button
            type="button"
            disabled={consBusy}
            onClick={() => runConsistency(false)}
            className="px-4 py-2 text-[13px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer disabled:opacity-50"
          >
            Verify Consistency
          </button>
          <button
            type="button"
            disabled={consBusy}
            onClick={() => runConsistency(true)}
            className="px-4 py-2 text-[13px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] cursor-pointer disabled:opacity-50"
          >
            Simulate History Tampering
          </button>
        </div>

        {consResult && (
          <div
            className={`p-4 rounded-xl text-[13px] flex items-start gap-2.5 ${
              consResult.verified
                ? 'bg-[#1D8A4E]/[0.07] text-[#1D1D1F]'
                : 'bg-[#D70015]/[0.06] text-[#D70015]'
            }`}
          >
            {consResult.verified ? (
              <CheckCircle2 className="w-4 h-4 text-[#1D8A4E] shrink-0 mt-0.5" />
            ) : (
              <XCircle className="w-4 h-4 text-[#D70015] shrink-0 mt-0.5" />
            )}
            <span>{consResult.detail}</span>
          </div>
        )}
      </section>
    </div>
  );
}
