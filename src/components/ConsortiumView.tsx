import { useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  ShieldCheck,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import type { CairnStateSnapshot } from '../types/cairn';

interface ConsortiumViewProps {
  state: CairnStateSnapshot;
  onRefresh: (newState: CairnStateSnapshot) => void;
}

interface PorAuditResult {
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
  sampleSteps: Array<{
    step: number;
    blockIndex: number;
    proofDepth: number;
    blockSha256Prefix: string;
  }>;
}

interface FirewallResult {
  mode: string;
  accepted: boolean;
  bytesAdded: number;
  detail: string;
}

interface FailoverResult {
  cid: string;
  bytesVerified: number;
  resolvedBy: string;
  attempts: Array<{
    gateway: string;
    httpStatus: number;
    latencyMs: number;
    sha256Match: boolean;
    verdict: string;
  }>;
}

const SCALING_MODELS = [
  {
    id: 'cs',
    scope: 'Computer Science & Math (400k papers/yr)',
    globalRaw: '2.0 TB',
    perLibraryShard: '48 GB / yr',
    dailyAudit: '1.0 MB',
    rackCost: '~$350 / yr',
  },
  {
    id: 'stm',
    scope: 'All Global Science & Medicine (5M papers/yr)',
    globalRaw: '25.0 TB',
    perLibraryShard: '600 GB / yr',
    dailyAudit: '1.0 MB',
    rackCost: '~$900 / yr',
  },
  {
    id: 'full',
    scope: 'All Global Science + 250 TB Open Datasets',
    globalRaw: '275.0 TB',
    perLibraryShard: '6.6 TB / yr',
    dailyAudit: '1.0 MB',
    rackCost: '~$1,450 / yr',
  },
];

export function ConsortiumView({ state, onRefresh }: ConsortiumViewProps) {
  const [selectedPeer, setSelectedPeer] = useState(state.libraries[0]?.peerId ?? 'mit-lib-cairn-01');
  const [simMode, setSimMode] = useState<'honest' | 'freerider' | 'proxy'>('honest');
  const [porBusy, setPorBusy] = useState(false);
  const [porResult, setPorResult] = useState<PorAuditResult | null>(null);
  const [showPorDetails, setShowPorDetails] = useState(false);

  const [fwBusy, setFwBusy] = useState(false);
  const [fwResult, setFwResult] = useState<FirewallResult | null>(null);

  const [failoverCid, setFailoverCid] = useState(
    state.papers[0]?.cameraReadyCid ?? state.papers[0]?.blindSubCid ?? ''
  );
  const [failoverBusy, setFailoverBusy] = useState(false);
  const [failoverResult, setFailoverResult] = useState<FailoverResult | null>(null);

  const runPor = async () => {
    setPorBusy(true);
    try {
      const res = await fetch('/api/consortium/por', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ peerId: selectedPeer, q: 64, simulateMode: simMode }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      setPorResult(data.audit);
      onRefresh(data.state);
    } finally {
      setPorBusy(false);
    }
  };

  const runFirewall = async (mode: 'sybil' | 'copyright' | 'valid') => {
    setFwBusy(true);
    try {
      const res = await fetch('/api/consortium/firewall-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = await res.json();
      setFwResult(data);
      if (data.state) onRefresh(data.state);
    } finally {
      setFwBusy(false);
    }
  };

  const runFailover = async () => {
    if (!failoverCid) return;
    setFailoverBusy(true);
    try {
      const res = await fetch('/api/consortium/failover-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cid: failoverCid }),
      });
      const data = await res.json();
      setFailoverResult(data);
    } finally {
      setFailoverBusy(false);
    }
  };

  const activeLibs = state.libraries.filter((l) => l.status === 'active').length;

  return (
    <div className="space-y-10">
      {/* Calm Masthead */}
      <section className="space-y-6">
        <div className="space-y-2 max-w-2xl">
          <h1 className="text-3xl sm:text-[36px] font-semibold text-[#1D1D1F] leading-tight">
            University Library Network
          </h1>
          <p className="text-[15px] text-[#6E6E73] leading-relaxed">
            Participating research libraries preserve every approved publication across 12
            independent jurisdictions and undergo daily local storage verification.
          </p>
        </div>

        {/* Clean 4-Column Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-white rounded-2xl border border-black/[0.07] p-5">
            <div className="text-[26px] font-semibold tabular-nums text-[#1D1D1F]">
              {activeLibs} of {state.libraries.length}
            </div>
            <div className="text-[12px] text-[#6E6E73] mt-1">Active Research Libraries</div>
          </div>
          <div className="bg-white rounded-2xl border border-black/[0.07] p-5">
            <div className="text-[26px] font-semibold tabular-nums text-[#1D1D1F]">12 copies</div>
            <div className="text-[12px] text-[#6E6E73] mt-1">Redundancy per Paper</div>
          </div>
          <div className="bg-white rounded-2xl border border-black/[0.07] p-5">
            <div className="text-[26px] font-semibold tabular-nums text-[#1D8A4E]">99.9999999999%</div>
            <div className="text-[12px] text-[#6E6E73] mt-1">Annual Preservation Durability</div>
          </div>
          <div className="bg-white rounded-2xl border border-black/[0.07] p-5">
            <div className="text-[26px] font-semibold tabular-nums text-[#1D1D1F]">&lt; $1,450</div>
            <div className="text-[12px] text-[#6E6E73] mt-1">Annual Hardware Cost / Library</div>
          </div>
        </div>
      </section>

      {/* Storage Audit Panel */}
      <section className="bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-8 space-y-6">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-5 space-y-4">
            <div className="space-y-1">
              <h2 className="text-[20px] font-semibold text-[#1D1D1F]">Local Storage Audit</h2>
              <p className="text-[13px] text-[#6E6E73] leading-relaxed">
                Verifies that a library actually holds its assigned papers on local drives by
                challenging 64 sequential file blocks within a 500 ms response window.
              </p>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                  Library Mirror
                </label>
                <select
                  value={selectedPeer}
                  onChange={(e) => setSelectedPeer(e.target.value)}
                  className="w-full text-[13px] bg-white border border-black/[0.12] rounded-xl px-3.5 py-2.5 text-[#1D1D1F]"
                >
                  {state.libraries.map((lib) => (
                    <option key={lib.peerId} value={lib.peerId}>
                      {lib.institution} ({lib.country})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[12px] font-medium text-[#6E6E73] mb-1.5">
                  Test Scenario
                </label>
                <div className="inline-flex flex-wrap p-0.5 bg-black/[0.06] rounded-lg w-full">
                  {(
                    [
                      { id: 'honest', label: 'Normal Local' },
                      { id: 'freerider', label: 'Missing Block' },
                      { id: 'proxy', label: 'Remote Proxy' },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setSimMode(opt.id)}
                      className={`flex-1 px-2.5 py-1.5 text-[12px] font-medium rounded-[6px] transition-all whitespace-nowrap cursor-pointer ${
                        simMode === opt.id
                          ? 'bg-white text-[#1D1D1F] shadow-xs'
                          : 'text-[#6E6E73] hover:text-[#1D1D1F]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <button
              type="button"
              disabled={porBusy}
              onClick={runPor}
              className="w-full py-2.5 text-[14px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors cursor-pointer disabled:opacity-50"
            >
              {porBusy ? 'Auditing Local Storage…' : 'Run Storage Audit'}
            </button>
          </div>

          <div className="lg:col-span-7 space-y-4">
            {porResult ? (
              <div className="space-y-4">
                <div
                  className={`p-5 rounded-xl flex items-start gap-3 text-[13px] ${
                    porResult.ok
                      ? 'bg-[#1D8A4E]/[0.07] text-[#1D1D1F]'
                      : 'bg-[#D70015]/[0.06] text-[#D70015]'
                  }`}
                >
                  {porResult.ok ? (
                    <CheckCircle2 className="w-5 h-5 text-[#1D8A4E] shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="w-5 h-5 text-[#D70015] shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="font-semibold text-[14px]">
                      {porResult.ok
                        ? `${porResult.institution} passed local storage verification`
                        : `${porResult.institution} failed storage verification`}
                    </div>
                    <div className="text-[#6E6E73]">
                      Completed 64 sequential block proofs in{' '}
                      <span className="font-medium text-[#1D1D1F] tabular-nums">
                        {porResult.elapsedMs.toFixed(1)} ms
                      </span>{' '}
                      (limit {porResult.maxMs} ms).
                    </div>
                    {porResult.autoRepairTriggered && (
                      <div className="flex items-center gap-1.5 font-medium text-[#D70015] pt-1">
                        <AlertTriangle className="w-4 h-4 shrink-0" />
                        <span>
                          2 consecutive failures detected — library paused and backup mirror promoted
                          automatically.
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setShowPorDetails((v) => !v)}
                  className="inline-flex items-center gap-1 text-[12px] font-medium text-[#0071E3] hover:underline cursor-pointer"
                >
                  {showPorDetails ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  <span>{showPorDetails ? 'Hide technical audit log' : 'Inspect technical audit log'}</span>
                </button>

                {showPorDetails && (
                  <div className="bg-[#F5F5F7] rounded-xl p-4 space-y-2 text-[12px]">
                    <div className="font-mono text-[#6E6E73]">{porResult.status}</div>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 font-mono text-[11px] text-[#6E6E73] tabular-nums">
                      {porResult.sampleSteps.map((s) => (
                        <div key={s.step} className="bg-white rounded-lg p-2 border border-black/[0.05]">
                          Step #{s.step} · Blk {s.blockIndex}
                          <div className="text-[#86868B] truncate">{s.blockSha256Prefix}…</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="bg-[#F5F5F7] rounded-xl p-6 text-[13px] text-[#6E6E73] leading-relaxed">
                Select any university library and click <strong className="text-[#1D1D1F]">Run Storage Audit</strong> to
                test local residency, dropped-block detection, or remote proxy timeout enforcement.
                Failing twice automatically shifts replication to the next healthy library.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Security Safeguards Pair */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Ingestion Policy Filter */}
        <div className="bg-white rounded-2xl border border-black/[0.07] p-7 space-y-4">
          <div className="space-y-1">
            <h2 className="text-[18px] font-semibold text-[#1D1D1F]">
              Spam &amp; Copyright Firewall
            </h2>
            <p className="text-[13px] text-[#6E6E73] leading-relaxed">
              Libraries only store works signed by recognized editorial boards under approved
              open-access licenses. Unverified spam consumes zero storage.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={fwBusy}
              onClick={() => runFirewall('sybil')}
              className="px-3.5 py-1.5 text-[12px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] cursor-pointer disabled:opacity-50"
            >
              Test Spam Submission
            </button>
            <button
              type="button"
              disabled={fwBusy}
              onClick={() => runFirewall('copyright')}
              className="px-3.5 py-1.5 text-[12px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.09] cursor-pointer disabled:opacity-50"
            >
              Test Paywalled PDF
            </button>
            <button
              type="button"
              disabled={fwBusy}
              onClick={() => runFirewall('valid')}
              className="px-3.5 py-1.5 text-[12px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer disabled:opacity-50"
            >
              Test Approved Paper
            </button>
          </div>
          {fwResult && (
            <div
              className={`p-4 rounded-xl text-[13px] flex items-start gap-2.5 ${
                fwResult.accepted ? 'bg-[#1D8A4E]/[0.07]' : 'bg-[#F5F5F7]'
              }`}
            >
              <ShieldCheck
                className={`w-4 h-4 shrink-0 mt-0.5 ${
                  fwResult.accepted ? 'text-[#1D8A4E]' : 'text-[#0071E3]'
                }`}
              />
              <div className="space-y-0.5">
                <div className="font-semibold text-[#1D1D1F]">
                  {fwResult.accepted
                    ? 'Approved & Stored in Library Archive'
                    : 'Blocked Automatically (0 bytes stored)'}
                </div>
                <div className="text-[12px] text-[#6E6E73]">{fwResult.detail}</div>
              </div>
            </div>
          )}
        </div>

        {/* Automatic Mirror Failover */}
        <div className="bg-white rounded-2xl border border-black/[0.07] p-7 space-y-4">
          <div className="space-y-1">
            <h2 className="text-[18px] font-semibold text-[#1D1D1F]">
              Automatic Mirror Failover
            </h2>
            <p className="text-[13px] text-[#6E6E73] leading-relaxed">
              If a library server is overloaded or tampered with, your browser verifies the content
              fingerprint locally and silently switches to the next healthy mirror.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <select
              value={failoverCid}
              onChange={(e) => setFailoverCid(e.target.value)}
              className="flex-1 text-[13px] bg-white border border-black/[0.12] rounded-xl px-3.5 py-2 text-[#1D1D1F] truncate"
            >
              {state.papers.map((p) => {
                const cid = p.cameraReadyCid ?? p.blindSubCid;
                return (
                  <option key={cid} value={cid}>
                    {p.title.slice(0, 48)}
                  </option>
                );
              })}
            </select>
            <button
              type="button"
              disabled={failoverBusy || !failoverCid}
              onClick={runFailover}
              className="px-4 py-2 text-[13px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              {failoverBusy ? 'Testing…' : 'Test Failover'}
            </button>
          </div>

          {failoverResult && (
            <div className="divide-y divide-black/[0.06] bg-[#F5F5F7] rounded-xl overflow-hidden text-[12px]">
              {failoverResult.attempts.map((a) => (
                <div key={a.gateway} className="px-4 py-3 flex items-start justify-between gap-3">
                  <div>
                    <div className="font-medium text-[#1D1D1F]">{a.gateway.replace('https://', '')}</div>
                    <div className="text-[#6E6E73] mt-0.5">{a.verdict}</div>
                  </div>
                  <span
                    className={`font-medium whitespace-nowrap shrink-0 tabular-nums ${
                      a.sha256Match ? 'text-[#1D8A4E]' : 'text-[#D70015]'
                    }`}
                  >
                    {a.sha256Match ? 'Verified' : `HTTP ${a.httpStatus}`}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Library Directory */}
      <section className="bg-white rounded-2xl border border-black/[0.07] overflow-hidden">
        <div className="px-6 py-4 border-b border-black/[0.06] flex items-center justify-between">
          <h2 className="text-[16px] font-semibold text-[#1D1D1F]">Participating Libraries</h2>
          <span className="text-[12px] text-[#6E6E73] tabular-nums">
            {state.libraries.length} global mirrors
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead>
              <tr className="border-b border-black/[0.06] text-[12px] text-[#6E6E73]">
                <th className="py-3 px-6 font-medium">Institution</th>
                <th className="py-3 px-4 font-medium">Region</th>
                <th className="py-3 px-4 font-medium text-right">Last Audit</th>
                <th className="py-3 px-6 font-medium text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-black/[0.05]">
              {state.libraries.map((lib) => (
                <tr key={lib.peerId} className="hover:bg-[#F5F5F7]/60 transition-colors">
                  <td className="py-3 px-6 font-medium text-[#1D1D1F]">{lib.institution}</td>
                  <td className="py-3 px-4 text-[#6E6E73] tabular-nums">
                    {lib.country} · AS{lib.asn}
                  </td>
                  <td className="py-3 px-4 text-right tabular-nums text-[#6E6E73]">
                    {lib.lastPorMs !== null ? `${lib.lastPorMs.toFixed(1)} ms` : '—'}
                  </td>
                  <td className="py-3 px-6 text-right font-medium">
                    <span className={lib.status === 'active' ? 'text-[#1D8A4E]' : 'text-[#D70015]'}>
                      {lib.status === 'active' ? 'Healthy' : 'Repairing'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Institutional Economics Table */}
      <section className="bg-white rounded-2xl border border-black/[0.07] overflow-hidden">
        <div className="px-6 py-4 border-b border-black/[0.06]">
          <h2 className="text-[16px] font-semibold text-[#1D1D1F]">
            Global Operating Cost Estimate (500-Library Consortium)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead>
              <tr className="border-b border-black/[0.06] text-[12px] text-[#6E6E73]">
                <th className="py-3 px-6 font-medium">Annual Literature Scope</th>
                <th className="py-3 px-4 font-medium text-right">Global Volume</th>
                <th className="py-3 px-4 font-medium text-right">Storage / Library</th>
                <th className="py-3 px-4 font-medium text-right">Daily Audit Traffic</th>
                <th className="py-3 px-6 font-medium text-right">Est. Cost / Library</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-black/[0.05] tabular-nums">
              {SCALING_MODELS.map((row) => (
                <tr key={row.id} className="hover:bg-[#F5F5F7]/60">
                  <td className="py-3.5 px-6 font-medium text-[#1D1D1F]">{row.scope}</td>
                  <td className="py-3.5 px-4 text-right text-[#6E6E73]">{row.globalRaw}</td>
                  <td className="py-3.5 px-4 text-right text-[#1D1D1F]">{row.perLibraryShard}</td>
                  <td className="py-3.5 px-4 text-right text-[#6E6E73]">{row.dailyAudit}</td>
                  <td className="py-3.5 px-6 text-right font-semibold text-[#1D8A4E]">{row.rackCost}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
