import { useEffect, useState } from 'react';
import { ArchiveView } from './components/ArchiveView';
import { ConformanceView } from './components/ConformanceView';
import { ConsortiumView } from './components/ConsortiumView';
import { LifecycleView } from './components/LifecycleView';
import { LogView } from './components/LogView';
import type { CairnStateSnapshot } from './types/cairn';

type TabKey = 'archive' | 'lifecycle' | 'consortium' | 'log' | 'conformance';

export default function App() {
  const [tab, setTab] = useState<TabKey>('archive');
  const [state, setState] = useState<CairnStateSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [lifecycleContext, setLifecycleContext] = useState<{
    paperId?: string;
    step: 1 | 2 | 3 | 4 | 5;
  }>({ step: 2 });

  const fetchState = async () => {
    try {
      const res = await fetch('/api/state');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: CairnStateSnapshot = await res.json();
      setState(data);
      setLoadError(null);
    } catch (err) {
      setLoadError((err as Error).message);
    }
  };

  useEffect(() => {
    fetchState();
  }, []);

  const navItems: Array<{ key: TabKey; label: string }> = [
    { key: 'archive', label: 'Library' },
    { key: 'lifecycle', label: 'Publish' },
    { key: 'consortium', label: 'Network' },
    { key: 'log', label: 'Audit Log' },
    { key: 'conformance', label: 'Diagnostics' },
  ];

  const handleOpenSubmit = () => {
    setLifecycleContext({ step: 2 });
    setTab('lifecycle');
  };

  const handleOpenLifecycleForPaper = (paperId: string) => {
    setLifecycleContext({ paperId, step: 3 });
    setTab('lifecycle');
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#F5F5F7] text-[#1D1D1F]">
      {/* Translucent Apple-style 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 bg-white/85 backdrop-blur-xl border-b border-black/[0.08]">
        <div className="max-w-[1200px] mx-auto px-5 sm:px-8 h-14 flex items-center justify-between gap-8">
          {/* Zone 1: Single clean wordmark */}
          <button
            type="button"
            onClick={() => setTab('archive')}
            className="text-[17px] font-semibold tracking-[-0.02em] text-[#1D1D1F] whitespace-nowrap shrink-0 cursor-pointer"
          >
            CAIRN
          </button>

          {/* Zone 2: 5 crisp single-line nav links */}
          <nav aria-label="Primary" className="hidden md:flex items-center gap-7 text-[13px] font-medium">
            {navItems.map((item) => {
              const active = tab === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setTab(item.key)}
                  className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'text-[#1D1D1F] font-semibold'
                      : 'text-[#6E6E73] hover:text-[#1D1D1F]'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handleOpenSubmit}
              className="px-4 py-1.5 text-[13px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] active:scale-[0.99] transition-all whitespace-nowrap shrink-0 cursor-pointer"
            >
              Submit Paper
            </button>
          </div>
        </div>

        {/* Compact Mobile Navigation */}
        <div className="md:hidden border-t border-black/[0.06] px-5 py-2 flex items-center gap-5 overflow-x-auto text-xs font-medium">
          {navItems.map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => setTab(item.key)}
              className={`whitespace-nowrap shrink-0 cursor-pointer ${
                tab === item.key ? 'text-[#0071E3] font-semibold' : 'text-[#6E6E73]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1200px] w-full mx-auto px-5 sm:px-8 py-10 sm:py-12">
        {loadError ? (
          <div className="bg-white border border-black/[0.08] rounded-2xl p-8 max-w-md mx-auto text-center space-y-4">
            <h2 className="text-lg font-semibold text-[#1D1D1F]">Unable to reach local CAIRN node</h2>
            <p className="text-sm text-[#6E6E73]">{loadError}</p>
            <button
              type="button"
              onClick={fetchState}
              className="px-5 py-2 text-sm font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] cursor-pointer"
            >
              Try Again
            </button>
          </div>
        ) : !state ? (
          <div className="space-y-6 max-w-3xl">
            <div className="h-9 w-80 bg-black/[0.05] rounded-lg" />
            <div className="h-5 w-full max-w-lg bg-black/[0.04] rounded-md" />
            <div className="h-80 w-full bg-white rounded-2xl border border-black/[0.06]" />
          </div>
        ) : (
          <>
            {tab === 'archive' && (
              <ArchiveView
                state={state}
                onRefresh={setState}
                onOpenLifecycleForPaper={handleOpenLifecycleForPaper}
              />
            )}
            {tab === 'lifecycle' && (
              <LifecycleView
                key={`${lifecycleContext.paperId ?? 'new'}-${lifecycleContext.step}`}
                state={state}
                initialPaperId={lifecycleContext.paperId}
                initialStep={lifecycleContext.step}
                onRefresh={setState}
              />
            )}
            {tab === 'consortium' && <ConsortiumView state={state} onRefresh={setState} />}
            {tab === 'log' && <LogView state={state} />}
            {tab === 'conformance' && <ConformanceView state={state} />}
          </>
        )}
      </main>

      {/* Quiet Apple-style Footer */}
      <footer className="border-t border-black/[0.08] mt-16">
        <div className="max-w-[1200px] mx-auto px-5 sm:px-8 py-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-[#6E6E73]">
          <div>CAIRN Open Research Network · Reference implementation of the CAIRN protocol specification</div>
          <div className="flex flex-wrap items-center gap-5">
            <a
              href="/paper/(preprint%20v0)%20paper.pdf"
              target="_blank"
              rel="noreferrer"
              className="text-[#0071E3] hover:underline font-medium transition-colors"
            >
              Read Paper (PDF)
            </a>
            <a
              href="https://github.com/dataopsnick/opencairn"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-[#1D1D1F] transition-colors"
            >
              Reference Code
            </a>
            <a href="/v1/health" target="_blank" rel="noreferrer" className="hover:text-[#1D1D1F] transition-colors">
              Node Health
            </a>
            <a href="/v1/log/sth" target="_blank" rel="noreferrer" className="hover:text-[#1D1D1F] transition-colors">
              Signed Checkpoint
            </a>
            <button
              type="button"
              onClick={() => setTab('conformance')}
              className="hover:text-[#1D1D1F] transition-colors cursor-pointer"
            >
              Self-Test Diagnostics
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
