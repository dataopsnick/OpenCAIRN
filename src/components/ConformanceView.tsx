import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  Play,
  ChevronDown,
  ChevronRight,
  ShieldCheck,
} from 'lucide-react';
import type { CairnStateSnapshot, ConformanceReport } from '../types/cairn';

interface ConformanceViewProps {
  state: CairnStateSnapshot;
}

interface EndpointProbeResult {
  endpoint: string;
  status: number;
  elapsedMs: number;
  headers: Record<string, string>;
  bodyPreview: string;
}

const HUMAN_GATE_TITLES: Record<number, { title: string; subtitle: string }> = {
  1: {
    title: 'Deterministic Packaging & File Integrity',
    subtitle: 'Ensures identical content fingerprints across devices and catches single-bit file changes.',
  },
  2: {
    title: 'Signature Strictness & Board Quorum Security',
    subtitle: 'Blocks forged signatures, cross-purpose replays, and under-quorum editorial decisions.',
  },
  3: {
    title: 'Double-Blind Anonymity & Review Quotas',
    subtitle: 'Protects author and reviewer privacy while blocking unauthorized or replayed review ballots.',
  },
  4: {
    title: 'Append-Only Audit Log & Fork Detection',
    subtitle: 'Verifies Merkle inclusion and immediately detects any attempt to rewrite history.',
  },
  5: {
    title: 'Library Storage Audits & Proxy Detection',
    subtitle: 'Confirms local drive residency and catches missing blocks or remote proxy delays.',
  },
  6: {
    title: 'Spam Quarantine & Open-License Firewall',
    subtitle: 'Blocks unverified spam and proprietary files before a single byte is stored.',
  },
  7: {
    title: 'Automatic Mirror Failover & Tamper Recovery',
    subtitle: 'Skips overloaded or corrupted servers and recovers authentic bytes from healthy mirrors.',
  },
};

export function ConformanceView({ state }: ConformanceViewProps) {
  const [report, setReport] = useState<ConformanceReport | null>(null);
  const [running, setRunning] = useState(false);
  const [expandedGate, setExpandedGate] = useState<number | null>(null);
  const [showApiInspector, setShowApiInspector] = useState(false);
  const [probe, setProbe] = useState<EndpointProbeResult | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);

  const runSuite = async () => {
    setRunning(true);
    try {
      const res = await fetch('/api/conformance/run', { method: 'POST' });
      const data = await res.json();
      if (res.ok) setReport(data);
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    runSuite();
  }, []);

  const probeEndpoint = async (
    label: string,
    url: string,
    method: 'GET' | 'POST' = 'GET',
    body?: Record<string, unknown>
  ) => {
    setProbeBusy(true);
    const t0 = performance.now();
    try {
      const res = await fetch(url, {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
      const elapsedMs = Number((performance.now() - t0).toFixed(1));
      const headers: Record<string, string> = {};
      for (const h of [
        'content-type',
        'cache-control',
        'etag',
        'x-cairn-verified',
        'x-cairn-sth-root',
        'x-cairn-por-ms',
      ]) {
        const v = res.headers.get(h);
        if (v) headers[h] = v;
      }
      const ct = res.headers.get('content-type') ?? '';
      let bodyPreview = '';
      if (ct.includes('application/json')) {
        const json = await res.json();
        bodyPreview = JSON.stringify(json, null, 2).slice(0, 1200);
      } else {
        const buf = await res.arrayBuffer();
        const bytes = new Uint8Array(buf);
        const hexHead = Array.from(bytes.slice(0, 40))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        bodyPreview = `Binary payload (${bytes.byteLength} bytes)\n${hexHead}…`;
      }
      setProbe({
        endpoint: `${method} ${label}`,
        status: res.status,
        elapsedMs,
        headers,
        bodyPreview,
      });
    } finally {
      setProbeBusy(false);
    }
  };

  const sampleCid = state.papers[0]?.cameraReadyCid ?? state.papers[0]?.blindSubCid ?? '';

  return (
    <div className="space-y-8">
      {/* Apple Diagnostics Hero Banner */}
      <section className="bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-9 flex flex-col md:flex-row md:items-center justify-between gap-6">
        <div className="flex items-start gap-4">
          <div className="w-11 h-11 rounded-2xl bg-[#1D8A4E]/[0.1] flex items-center justify-center shrink-0 mt-0.5">
            <ShieldCheck className="w-6 h-6 text-[#1D8A4E]" />
          </div>
          <div className="space-y-1">
            <h1 className="text-2xl sm:text-[28px] font-semibold text-[#1D1D1F]">
              {report
                ? report.allPassed
                  ? `All ${report.totalCount} Security Safeguards Verified`
                  : `${report.passedCount} of ${report.totalCount} Checks Passed`
                : 'Running Cryptographic Self-Test…'}
            </h1>
            <p className="text-[14px] text-[#6E6E73]">
              {report
                ? `Live cryptographic verification completed in ${report.totalElapsedMs} ms on this node.`
                : 'Checking canonical encoding, signatures, blind credentials, audit logs, and mirror failover.'}
            </p>
          </div>
        </div>

        <button
          type="button"
          disabled={running}
          onClick={runSuite}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-[13px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{running ? 'Verifying…' : 'Run Self-Test'}</span>
        </button>
      </section>

      {/* Clean Apple Settings-Style Diagnostic Rows */}
      <section className="bg-white rounded-2xl border border-black/[0.07] overflow-hidden divide-y divide-black/[0.06]">
        {!report ? (
          <div className="p-10 text-center text-[14px] text-[#6E6E73]">
            Generating test keys and running all seven verification gates…
          </div>
        ) : (
          report.gates.map((gate) => {
            const copy = HUMAN_GATE_TITLES[gate.gate];
            const isOpen = expandedGate === gate.gate;
            return (
              <div key={gate.gate}>
                <button
                  type="button"
                  onClick={() => setExpandedGate(isOpen ? null : gate.gate)}
                  className="w-full text-left px-6 py-4.5 flex items-center justify-between gap-4 hover:bg-[#F5F5F7]/60 transition-colors cursor-pointer"
                >
                  <div className="flex items-start gap-3.5">
                    {gate.passed ? (
                      <CheckCircle2 className="w-5 h-5 text-[#1D8A4E] shrink-0 mt-0.5" />
                    ) : (
                      <XCircle className="w-5 h-5 text-[#D70015] shrink-0 mt-0.5" />
                    )}
                    <div>
                      <div className="text-[15px] font-medium text-[#1D1D1F]">
                        {copy?.title ?? gate.name}
                      </div>
                      <div className="text-[13px] text-[#6E6E73] mt-0.5">
                        {copy?.subtitle ?? gate.summary}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-[12px] text-[#86868B] tabular-nums hidden sm:inline">
                      {gate.elapsedMs} ms
                    </span>
                    <span
                      className={`text-[13px] font-medium ${
                        gate.passed ? 'text-[#1D8A4E]' : 'text-[#D70015]'
                      }`}
                    >
                      {gate.passed ? 'Passed' : 'Failed'}
                    </span>
                    {isOpen ? (
                      <ChevronDown className="w-4 h-4 text-[#86868B]" />
                    ) : (
                      <ChevronRight className="w-4 h-4 text-[#86868B]" />
                    )}
                  </div>
                </button>

                {isOpen && (
                  <div className="px-6 pb-5 pt-1 bg-[#F5F5F7]/70 space-y-2.5">
                    <div className="text-[12px] text-[#6E6E73]">{gate.specRef}</div>
                    <div className="divide-y divide-black/[0.06] bg-white rounded-xl border border-black/[0.06]">
                      {gate.checks.map((chk) => (
                        <div
                          key={chk.label}
                          className="px-4 py-3 flex flex-col sm:flex-row sm:items-baseline justify-between gap-2 text-[12px]"
                        >
                          <span className="text-[#1D1D1F] font-medium">
                            <span
                              className={`mr-2 ${
                                chk.passed ? 'text-[#1D8A4E]' : 'text-[#D70015]'
                              }`}
                            >
                              {chk.passed ? '✓' : '✕'}
                            </span>
                            {chk.label}
                          </span>
                          <span className="font-mono text-[11px] text-[#6E6E73] truncate max-w-md">
                            {chk.evidence}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>

      {/* Collapsible Developer Gateway Inspector */}
      <section className="bg-white rounded-2xl border border-black/[0.07] overflow-hidden">
        <button
          type="button"
          onClick={() => setShowApiInspector((v) => !v)}
          className="w-full px-6 py-4 flex items-center justify-between text-left hover:bg-[#F5F5F7]/60 transition-colors cursor-pointer"
        >
          <div>
            <div className="text-[15px] font-semibold text-[#1D1D1F]">
              Developer Gateway Endpoints
            </div>
            <div className="text-[13px] text-[#6E6E73]">
              Inspect raw HTTP responses and immutable cache headers from this node&apos;s REST API
            </div>
          </div>
          {showApiInspector ? (
            <ChevronDown className="w-4 h-4 text-[#86868B]" />
          ) : (
            <ChevronRight className="w-4 h-4 text-[#86868B]" />
          )}
        </button>

        {showApiInspector && (
          <div className="border-t border-black/[0.06] p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-5 divide-y divide-black/[0.06]">
              {[
                { label: '/v1/health', url: '/v1/health', method: 'GET' as const },
                { label: '/v1/log/sth', url: '/v1/log/sth', method: 'GET' as const },
                {
                  label: `/v1/log/consistency?first=1&second=${state.sth.tree_size}`,
                  url: `/v1/log/consistency?first=1&second=${state.sth.tree_size}`,
                  method: 'GET' as const,
                },
                {
                  label: '/v1/cid/{cid}',
                  url: `/v1/cid/${encodeURIComponent(sampleCid)}`,
                  method: 'GET' as const,
                },
                {
                  label: '/v1/por/challenge',
                  url: '/v1/por/challenge',
                  method: 'POST' as const,
                  body: { epoch: state.node.porEpoch, q: 64 },
                },
              ].map((ep) => (
                <button
                  key={ep.label}
                  type="button"
                  disabled={probeBusy}
                  onClick={() => probeEndpoint(ep.label, ep.url, ep.method, ep.body)}
                  className="w-full text-left py-3 flex items-center justify-between gap-2 font-mono text-[12px] text-[#0071E3] hover:underline cursor-pointer"
                >
                  <span className="truncate">
                    {ep.method} {ep.label}
                  </span>
                  <span className="text-[#86868B] font-sans shrink-0">Test</span>
                </button>
              ))}
            </div>

            <div className="lg:col-span-7 bg-[#F5F5F7] rounded-xl p-4 space-y-3 text-[12px]">
              {probe ? (
                <>
                  <div className="flex items-center justify-between font-mono">
                    <span className="font-medium text-[#1D1D1F]">{probe.endpoint}</span>
                    <span className="text-[#1D8A4E] tabular-nums">
                      HTTP {probe.status} · {probe.elapsedMs} ms
                    </span>
                  </div>
                  <pre className="bg-white rounded-lg border border-black/[0.06] p-3 font-mono text-[11px] text-[#1D1D1F] overflow-x-auto max-h-64 whitespace-pre-wrap break-all">
                    {probe.bodyPreview}
                  </pre>
                </>
              ) : (
                <div className="text-[#6E6E73]">
                  Select any endpoint on the left to inspect its live HTTP response.
                </div>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
