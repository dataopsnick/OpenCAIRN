import { useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Copy,
  Check,
  ShieldCheck,
  Lock,
  Unlock,
  Search,
  ExternalLink,
  FileText,
  ArrowUpRight,
  X,
} from 'lucide-react';
import type { CairnStateSnapshot, PaperDTO } from '../types/cairn';
import { ALPHABET, ARXIV_DISCIPLINES, ARXIV_TOPICS } from '../data/arxivTaxonomy';

interface ArchiveViewProps {
  state: CairnStateSnapshot;
  onRefresh: (newState: CairnStateSnapshot) => void;
  onOpenLifecycleForPaper: (paperId: string) => void;
}

interface ClientVerifyResult {
  cid: string;
  bytes: number;
  computedSha256Hex: string;
  matched: boolean;
  elapsedMs: number;
}

type SortKey =
  | 'chronological'
  | 'impact'
  | 'controversial'
  | 'quality'
  | 'popularity'
  | 'most_reviewed';

type BrowseAxis = 'discipline' | 'topic';

interface ReviewStats {
  count: number;
  mean: number;
  median: number;
  variance: number;
}

const SORT_OPTIONS: Array<{ value: SortKey; label: string }> = [
  { value: 'chronological', label: 'Chronological (newest to oldest)' },
  { value: 'impact', label: 'Impact (most to least citations)' },
  { value: 'controversial', label: 'Controversial (review score variance)' },
  { value: 'quality', label: 'Highest quality (median review score)' },
  { value: 'popularity', label: 'Popularity (mean review score)' },
  { value: 'most_reviewed', label: 'Most reviewed (peer review count)' },
];

const PAGE_SIZE = 4;

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

function decodeCidSha256Hex(cidStr: string): string {
  const clean = cidStr.slice(1).toLowerCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return out
    .slice(4, 36)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

function formatShortDate(tsSec: number): string {
  return new Date(tsSec * 1000).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function humanStage(stage: PaperDTO['stage']): string {
  switch (stage) {
    case 'camera_ready':
      return 'Published';
    case 'accepted_blind':
      return 'Accepted';
    case 'under_review':
      return 'In Peer Review';
    case 'blind_sub':
      return 'Submitted';
  }
}

function computeReviewStats(paper: PaperDTO): ReviewStats {
  const scores = paper.reviews.map(
    (r) => (r.scores.novelty + r.scores.soundness + r.scores.clarity) / 300
  );
  const count = scores.length;
  if (count === 0) {
    return { count: 0, mean: 0, median: 0, variance: 0 };
  }
  const mean = scores.reduce((acc, s) => acc + s, 0) / count;
  const sorted = [...scores].sort((a, b) => a - b);
  const mid = Math.floor(count / 2);
  const median = count % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const variance =
    scores.reduce((acc, s) => acc + (s - mean) * (s - mean), 0) / count;
  return { count, mean, median, variance };
}

function matchesLetter(text: string, code: string, letter: string): boolean {
  const l = letter.toLowerCase();
  return text.toLowerCase().startsWith(l) || code.toLowerCase().startsWith(l);
}

export function ArchiveView({
  state,
  onRefresh,
  onOpenLifecycleForPaper,
}: ArchiveViewProps) {
  const [filter, setFilter] = useState<'all' | 'camera_ready' | 'review'>('all');
  const [query, setQuery] = useState('');
  const [browseAxis, setBrowseAxis] = useState<BrowseAxis | null>(null);
  const [activeLetter, setActiveLetter] = useState<string | null>(null);
  const [selectedArchive, setSelectedArchive] = useState<string | null>(null);
  const [selectedSubjectClass, setSelectedSubjectClass] = useState<string | null>(null);
  const [sortBy, setSortBy] = useState<SortKey>('chronological');
  const [currentPage, setCurrentPage] = useState(1);

  const [selectedId, setSelectedId] = useState<string>(state.papers[0]?.id ?? '');
  const [showCertificate, setShowCertificate] = useState(false);
  const [showMirrors, setShowMirrors] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<ClientVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [creditLoadingCid, setCreditLoadingCid] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const readerRef = useRef<HTMLDivElement | null>(null);

  const statsByPaperId = useMemo(() => {
    const map = new Map<string, ReviewStats>();
    for (const p of state.papers) {
      map.set(p.id, computeReviewStats(p));
    }
    return map;
  }, [state.papers]);

  const disciplineLettersWithPapers = useMemo(() => {
    const set = new Set<string>();
    for (const p of state.papers) {
      if (p.discipline) set.add(p.discipline[0].toLowerCase());
      if (p.archiveCode) set.add(p.archiveCode[0].toLowerCase());
    }
    return set;
  }, [state.papers]);

  const topicLettersWithPapers = useMemo(() => {
    const set = new Set<string>();
    for (const p of state.papers) {
      if (p.topic) set.add(p.topic[0].toLowerCase());
    }
    return set;
  }, [state.papers]);

  const disciplineLettersInTaxonomy = useMemo(() => {
    const set = new Set<string>();
    for (const d of ARXIV_DISCIPLINES) {
      set.add(d.name[0].toLowerCase());
      set.add(d.archiveCode[0].toLowerCase());
    }
    return set;
  }, []);

  const topicLettersInTaxonomy = useMemo(() => {
    const set = new Set<string>();
    for (const t of ARXIV_TOPICS) {
      set.add(t.name[0].toLowerCase());
    }
    return set;
  }, []);

  const matchingDisciplinesForLetter = useMemo(() => {
    if (browseAxis !== 'discipline' || !activeLetter) return [];
    return ARXIV_DISCIPLINES.filter((d) => matchesLetter(d.name, d.archiveCode, activeLetter));
  }, [browseAxis, activeLetter]);

  const matchingTopicsForLetter = useMemo(() => {
    if (browseAxis !== 'topic' || !activeLetter) return [];
    return ARXIV_TOPICS.filter((t) => t.name.toLowerCase().startsWith(activeLetter));
  }, [browseAxis, activeLetter]);

  const subjectClassesForSelectedArchive = useMemo(() => {
    if (!selectedArchive) return [];
    return ARXIV_TOPICS.filter((t) => t.archiveCode === selectedArchive);
  }, [selectedArchive]);

  const resultsVisible = Boolean(
    activeLetter || selectedArchive || selectedSubjectClass || query.trim()
  );

  const filteredAndSortedPapers = useMemo(() => {
    const filtered = state.papers.filter((p) => {
      if (filter === 'camera_ready' && p.stage !== 'camera_ready') return false;
      if (filter === 'review' && p.stage === 'camera_ready') return false;

      if (selectedSubjectClass) {
        if (p.subjectClass !== selectedSubjectClass) return false;
      } else if (selectedArchive) {
        if (p.archiveCode !== selectedArchive) return false;
      } else if (browseAxis === 'discipline' && activeLetter) {
        if (!matchesLetter(p.discipline, p.archiveCode, activeLetter)) return false;
      } else if (browseAxis === 'topic' && activeLetter) {
        if (!p.topic.toLowerCase().startsWith(activeLetter)) return false;
      }

      if (query.trim()) {
        const q = query.toLowerCase();
        const hay = [
          p.title,
          p.field,
          p.discipline,
          p.archiveCode,
          p.topic,
          p.subjectClass,
          p.abstract,
          ...(p.revealedAuthors?.map((a) => `${a.name} ${a.affiliation}`) ?? []),
        ]
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      }
      return true;
    });

    return [...filtered].sort((a, b) => {
      const sa = statsByPaperId.get(a.id) ?? { count: 0, mean: 0, median: 0, variance: 0 };
      const sb = statsByPaperId.get(b.id) ?? { count: 0, mean: 0, median: 0, variance: 0 };
      switch (sortBy) {
        case 'chronological':
          return b.createdAt - a.createdAt;
        case 'impact':
          return b.citationCount - a.citationCount || b.createdAt - a.createdAt;
        case 'controversial':
          return sb.variance - sa.variance || sb.count - sa.count || b.createdAt - a.createdAt;
        case 'quality':
          return sb.median - sa.median || sb.mean - sa.mean || b.createdAt - a.createdAt;
        case 'popularity':
          return sb.mean - sa.mean || sb.median - sa.median || b.createdAt - a.createdAt;
        case 'most_reviewed':
          return sb.count - sa.count || sb.mean - sa.mean || b.createdAt - a.createdAt;
      }
    });
  }, [
    state.papers,
    filter,
    selectedSubjectClass,
    selectedArchive,
    browseAxis,
    activeLetter,
    query,
    sortBy,
    statsByPaperId,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSortedPapers.length / PAGE_SIZE));
  const safePage = Math.min(currentPage, totalPages);
  const pageStartIndex = (safePage - 1) * PAGE_SIZE;
  const paginatedPapers = filteredAndSortedPapers.slice(
    pageStartIndex,
    pageStartIndex + PAGE_SIZE
  );

  // Left reader list respects status & sort, or mirrors active results
  const sidebarPapers = resultsVisible ? filteredAndSortedPapers : [...state.papers]
    .filter((p) => {
      if (filter === 'camera_ready' && p.stage !== 'camera_ready') return false;
      if (filter === 'review' && p.stage === 'camera_ready') return false;
      return true;
    })
    .sort((a, b) => b.createdAt - a.createdAt);

  const selectedPaper =
    sidebarPapers.find((p) => p.id === selectedId) ??
    state.papers.find((p) => p.id === selectedId) ??
    sidebarPapers[0] ??
    state.papers[0];

  const handleSelectLetter = (axis: BrowseAxis, letter: string) => {
    if (browseAxis === axis && activeLetter === letter && !selectedArchive && !selectedSubjectClass) {
      setBrowseAxis(null);
      setActiveLetter(null);
      setCurrentPage(1);
      return;
    }
    setBrowseAxis(axis);
    setActiveLetter(letter);
    setSelectedArchive(null);
    setSelectedSubjectClass(null);
    setCurrentPage(1);
  };

  const handleSelectArchive = (archiveCode: string) => {
    if (selectedArchive === archiveCode && !selectedSubjectClass) {
      setSelectedArchive(null);
    } else {
      setSelectedArchive(archiveCode);
      setSelectedSubjectClass(null);
    }
    setCurrentPage(1);
  };

  const handleSelectSubjectClass = (archiveCode: string, subjectClass: string) => {
    if (selectedSubjectClass === subjectClass) {
      setSelectedSubjectClass(null);
    } else {
      setSelectedArchive(archiveCode);
      setSelectedSubjectClass(subjectClass);
    }
    setCurrentPage(1);
  };

  const handleClearSearchBrowse = () => {
    setBrowseAxis(null);
    setActiveLetter(null);
    setSelectedArchive(null);
    setSelectedSubjectClass(null);
    setQuery('');
    setCurrentPage(1);
  };

  const handleOpenPaper = (paperId: string, scrollToReader = false) => {
    setSelectedId(paperId);
    setVerifyResult(null);
    setShowCertificate(false);
    setShowMirrors(false);
    if (scrollToReader) {
      readerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleVerifyCidLocally = async (cidStr: string) => {
    setVerifying(true);
    setActionError(null);
    const t0 = performance.now();
    try {
      const res = await fetch(`/v1/cid/${encodeURIComponent(cidStr)}`);
      if (!res.ok) throw new Error(`Mirror returned HTTP ${res.status}`);
      const buf = await res.arrayBuffer();
      const digestBuf = await crypto.subtle.digest('SHA-256', buf);
      const computedHex = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      const expectedHex = decodeCidSha256Hex(cidStr);
      setVerifyResult({
        cid: cidStr,
        bytes: buf.byteLength,
        computedSha256Hex: computedHex,
        matched: computedHex === expectedHex,
        elapsedMs: Number((performance.now() - t0).toFixed(1)),
      });
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setVerifying(false);
    }
  };

  const handleRevealCredit = async (paperId: string, reviewCid: string) => {
    setCreditLoadingCid(reviewCid);
    setActionError(null);
    try {
      const res = await fetch(`/api/papers/${encodeURIComponent(paperId)}/open-credit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reviewCid }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not verify service receipt');
      onRefresh(data.state);
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setCreditLoadingCid(null);
    }
  };

  const activeArchiveObj = selectedArchive
    ? ARXIV_DISCIPLINES.find((d) => d.archiveCode === selectedArchive)
    : null;
  const activeTopicObj = selectedSubjectClass
    ? ARXIV_TOPICS.find((t) => t.subjectClass === selectedSubjectClass)
    : null;

  return (
    <div className="space-y-8">
      {/* Calm Apple Masthead + arXiv Archive / Subject Class Navigator */}
      <section className="space-y-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <h1 className="text-3xl sm:text-[40px] font-semibold text-[#1D1D1F] leading-[1.12]">
              Permanent, verifiable research.
            </h1>
            <p className="text-[15px] text-[#6E6E73] leading-relaxed">
              Open-access papers signed by university editorial boards, independently verified in your
              browser, and preserved across {state.libraries.filter((l) => l.status === 'active').length} research libraries.
            </p>
          </div>

          <aside
            aria-label="Reference protocol paper"
            className="bg-white/80 backdrop-blur-sm border border-black/[0.08] rounded-xl px-4 py-3 shrink-0 self-start md:self-end space-y-1"
          >
            <div className="text-[11px] font-medium text-[#6E6E73]">
              Reference Implementation · Preprint v0
            </div>
            <div className="flex items-center gap-3 text-[13px]">
              <a
                href="/paper/(preprint%20v0)%20paper.pdf"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 font-medium text-[#0071E3] hover:underline whitespace-nowrap"
              >
                <FileText className="w-3.5 h-3.5 shrink-0" />
                <span>Read the Paper (PDF)</span>
                <ArrowUpRight className="w-3.5 h-3.5 shrink-0 opacity-75" />
              </a>
              <span className="text-black/[0.18]" aria-hidden="true">·</span>
              <a
                href="https://github.com/dataopsnick/opencairn"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[#6E6E73] hover:text-[#1D1D1F] transition-colors whitespace-nowrap"
              >
                Code (GitHub)
              </a>
            </div>
          </aside>
        </div>

        {/* Search, arXiv Discipline / Topic A-Z Index & Unhidden Paginated Results */}
        <div className="bg-white rounded-2xl border border-black/[0.07] p-5 sm:p-6 space-y-4">
          {/* Top Search & Status Row */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-3.5 h-3.5 text-[#86868B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setCurrentPage(1);
                }}
                placeholder="Search title, author, archive (cs), or subject class (cs.CR)…"
                aria-label="Search manuscripts"
                className="w-full pl-8 pr-3 py-1.5 text-[13px] bg-[#F5F5F7] border border-black/[0.08] rounded-lg text-[#1D1D1F] placeholder:text-[#86868B] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071E3]/25 focus:border-[#0071E3] transition-colors"
              />
            </div>

            <div className="inline-flex items-center p-0.5 bg-black/[0.06] rounded-lg self-start sm:self-auto">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'camera_ready', label: 'Published' },
                  { id: 'review', label: 'In Review' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setFilter(opt.id);
                    setCurrentPage(1);
                  }}
                  className={`px-3 py-1 text-[12px] font-medium rounded-[6px] transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                    filter === opt.id
                      ? 'bg-white text-[#1D1D1F] shadow-xs'
                      : 'text-[#6E6E73] hover:text-[#1D1D1F]'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* arXiv Archive (discipline) & Subject Class (topic) A-Z Index */}
          <nav
            aria-label="Archive discipline and topic subject class index"
            className="pt-3 border-t border-black/[0.06] space-y-2"
          >
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-[13px]">
              <span className="font-mono text-[#6E6E73] w-[86px] shrink-0 select-none">
                discipline:
              </span>
              <div className="flex flex-wrap items-center gap-x-0.5 gap-y-1 font-mono">
                {ALPHABET.map((letter) => {
                  const isActive = browseAxis === 'discipline' && activeLetter === letter;
                  const hasPapers = disciplineLettersWithPapers.has(letter);
                  const hasTaxonomy = disciplineLettersInTaxonomy.has(letter);
                  return (
                    <a
                      key={`discipline-${letter}`}
                      href={`#discipline-${letter}`}
                      onClick={(e) => {
                        e.preventDefault();
                        handleSelectLetter('discipline', letter);
                      }}
                      aria-current={isActive ? 'true' : undefined}
                      title={
                        hasPapers
                          ? `Browse disciplines starting with "${letter.toUpperCase()}"`
                          : hasTaxonomy
                            ? `Browse archive taxonomy starting with "${letter.toUpperCase()}"`
                            : `Browse disciplines starting with "${letter.toUpperCase()}"`
                      }
                      className={`px-1.5 py-0.5 rounded transition-colors ${
                        isActive
                          ? 'bg-[#0071E3] text-white font-semibold'
                          : hasPapers
                            ? 'text-[#0071E3] font-medium hover:bg-[#0071E3]/[0.08]'
                            : hasTaxonomy
                              ? 'text-[#1D1D1F] hover:text-[#0071E3] hover:bg-black/[0.04]'
                              : 'text-[#A1A1A6] hover:text-[#1D1D1F] hover:bg-black/[0.04]'
                      }`}
                    >
                      {letter}
                    </a>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-[13px]">
              <span className="font-mono text-[#6E6E73] w-[86px] shrink-0 select-none">
                topic:
              </span>
              <div className="flex flex-wrap items-center gap-x-0.5 gap-y-1 font-mono">
                {ALPHABET.map((letter) => {
                  const isActive = browseAxis === 'topic' && activeLetter === letter;
                  const hasPapers = topicLettersWithPapers.has(letter);
                  const hasTaxonomy = topicLettersInTaxonomy.has(letter);
                  return (
                    <a
                      key={`topic-${letter}`}
                      href={`#topic-${letter}`}
                      onClick={(e) => {
                        e.preventDefault();
                        handleSelectLetter('topic', letter);
                      }}
                      aria-current={isActive ? 'true' : undefined}
                      title={`Browse subject classes starting with "${letter.toUpperCase()}"`}
                      className={`px-1.5 py-0.5 rounded transition-colors ${
                        isActive
                          ? 'bg-[#0071E3] text-white font-semibold'
                          : hasPapers
                            ? 'text-[#0071E3] font-medium hover:bg-[#0071E3]/[0.08]'
                            : hasTaxonomy
                              ? 'text-[#1D1D1F] hover:text-[#0071E3] hover:bg-black/[0.04]'
                              : 'text-[#A1A1A6] hover:text-[#1D1D1F] hover:bg-black/[0.04]'
                      }`}
                    >
                      {letter}
                    </a>
                  );
                })}
              </div>
            </div>
          </nav>

          {/* Unhidden Archive + Subject Class Drilldown & Paginated Search Results */}
          {resultsVisible && (
            <div className="pt-4 border-t border-black/[0.07] space-y-4">
              {/* Active Navigation Breadcrumb & Sort Control */}
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
                  <span className="font-semibold text-[#1D1D1F]">
                    {activeTopicObj
                      ? `${activeTopicObj.disciplineName} (${activeTopicObj.archiveCode}) › ${activeTopicObj.name} (${activeTopicObj.subjectClass})`
                      : activeArchiveObj
                        ? `${activeArchiveObj.name} (${activeArchiveObj.archiveCode})`
                        : browseAxis && activeLetter
                          ? `${browseAxis === 'discipline' ? 'Discipline (Archive)' : 'Topic (Subject Class)'}: ${activeLetter.toUpperCase()}`
                          : `Search: “${query.trim()}”`}
                  </span>
                  <span className="text-[#6E6E73] tabular-nums">
                    · {filteredAndSortedPapers.length}{' '}
                    {filteredAndSortedPapers.length === 1 ? 'result' : 'results'}
                  </span>
                  <button
                    type="button"
                    onClick={handleClearSearchBrowse}
                    className="inline-flex items-center gap-1 text-[12px] text-[#0071E3] hover:underline ml-1 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                    <span>Hide results</span>
                  </button>
                </div>

                <div className="flex items-center gap-2 text-[12px]">
                  <label htmlFor="archive-sort-select" className="text-[#6E6E73] whitespace-nowrap">
                    Sort by
                  </label>
                  <select
                    id="archive-sort-select"
                    value={sortBy}
                    onChange={(e) => {
                      setSortBy(e.target.value as SortKey);
                      setCurrentPage(1);
                    }}
                    className="bg-[#F5F5F7] border border-black/[0.1] rounded-lg px-2.5 py-1.5 text-[12px] font-medium text-[#1D1D1F] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0071E3]/25 focus:border-[#0071E3] cursor-pointer"
                  >
                    {SORT_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Matching Disciplines (Archives) for selected letter */}
              {browseAxis === 'discipline' && activeLetter && (
                <div className="bg-[#F5F5F7] rounded-xl px-4 py-3 space-y-2.5">
                  <div className="text-[12px] text-[#6E6E73]">
                    Archives matching “{activeLetter}”
                  </div>
                  {matchingDisciplinesForLetter.length === 0 ? (
                    <div className="text-[13px] text-[#6E6E73]">
                      No arXiv-style archives indexed under “{activeLetter.toUpperCase()}”.
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[13px]">
                      {matchingDisciplinesForLetter.map((d) => {
                        const count = state.papers.filter(
                          (p) => p.archiveCode === d.archiveCode
                        ).length;
                        const isChosen = selectedArchive === d.archiveCode;
                        return (
                          <button
                            key={d.archiveCode}
                            type="button"
                            onClick={() => handleSelectArchive(d.archiveCode)}
                            className={`text-left transition-colors cursor-pointer ${
                              isChosen
                                ? 'text-[#0071E3] font-semibold underline underline-offset-4'
                                : 'text-[#1D1D1F] hover:text-[#0071E3]'
                            }`}
                          >
                            <span>{d.name}</span>{' '}
                            <span className="font-mono text-[12px] text-[#6E6E73] tabular-nums">
                              ({d.archiveCode}, {count})
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {/* Subject Classes (Topics) inside the selected Archive */}
                  {selectedArchive && subjectClassesForSelectedArchive.length > 0 && (
                    <div className="pt-2.5 border-t border-black/[0.07] space-y-1.5">
                      <div className="text-[12px] text-[#6E6E73]">
                        Subject classes in{' '}
                        <span className="font-mono text-[#1D1D1F]">{selectedArchive}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px]">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedSubjectClass(null);
                            setCurrentPage(1);
                          }}
                          className={`cursor-pointer transition-colors ${
                            !selectedSubjectClass
                              ? 'text-[#0071E3] font-semibold underline underline-offset-4'
                              : 'text-[#6E6E73] hover:text-[#1D1D1F]'
                          }`}
                        >
                          All {selectedArchive}
                        </button>
                        {subjectClassesForSelectedArchive.map((t) => {
                          const count = state.papers.filter(
                            (p) => p.subjectClass === t.subjectClass
                          ).length;
                          const isChosen = selectedSubjectClass === t.subjectClass;
                          return (
                            <button
                              key={t.subjectClass}
                              type="button"
                              onClick={() =>
                                handleSelectSubjectClass(t.archiveCode, t.subjectClass)
                              }
                              className={`cursor-pointer transition-colors ${
                                isChosen
                                  ? 'text-[#0071E3] font-semibold underline underline-offset-4'
                                  : count > 0
                                    ? 'text-[#1D1D1F] hover:text-[#0071E3]'
                                    : 'text-[#86868B] hover:text-[#1D1D1F]'
                              }`}
                            >
                              <span className="font-mono">{t.subjectClass}</span> {t.name}{' '}
                              <span className="text-[#86868B] tabular-nums">({count})</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Matching Topics (Subject Classes) for selected letter */}
              {browseAxis === 'topic' && activeLetter && (
                <div className="bg-[#F5F5F7] rounded-xl px-4 py-3 space-y-2">
                  <div className="text-[12px] text-[#6E6E73]">
                    Subject classes matching “{activeLetter}”
                  </div>
                  {matchingTopicsForLetter.length === 0 ? (
                    <div className="text-[13px] text-[#6E6E73]">
                      No subject classes indexed under “{activeLetter.toUpperCase()}”.
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[13px]">
                      {matchingTopicsForLetter.map((t) => {
                        const count = state.papers.filter(
                          (p) => p.subjectClass === t.subjectClass
                        ).length;
                        const isChosen = selectedSubjectClass === t.subjectClass;
                        return (
                          <button
                            key={t.subjectClass}
                            type="button"
                            onClick={() =>
                              handleSelectSubjectClass(t.archiveCode, t.subjectClass)
                            }
                            className={`text-left transition-colors cursor-pointer ${
                              isChosen
                                ? 'text-[#0071E3] font-semibold underline underline-offset-4'
                                : count > 0
                                  ? 'text-[#1D1D1F] hover:text-[#0071E3]'
                                  : 'text-[#86868B] hover:text-[#1D1D1F]'
                            }`}
                          >
                            <span>{t.name}</span>{' '}
                            <span className="font-mono text-[12px] text-[#6E6E73] tabular-nums">
                              ({t.subjectClass}, {count})
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {/* Paginated Search Results List */}
              {paginatedPapers.length === 0 ? (
                <div className="py-6 text-center text-[13px] text-[#6E6E73]">
                  No archived manuscripts match this archive and subject class filter yet.
                </div>
              ) : (
                <div className="divide-y divide-black/[0.06] border-t border-b border-black/[0.06]">
                  {paginatedPapers.map((paper) => {
                    const stats = statsByPaperId.get(paper.id) ?? {
                      count: 0,
                      mean: 0,
                      median: 0,
                      variance: 0,
                    };
                    const isSelected = selectedPaper?.id === paper.id;
                    return (
                      <div
                        key={paper.id}
                        className={`py-4 flex flex-col gap-1.5 transition-colors ${
                          isSelected ? 'bg-[#0071E3]/[0.03] -mx-2 px-2 rounded-lg' : ''
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                          <div className="flex flex-wrap items-center gap-x-2 text-[#6E6E73]">
                            <span className="font-mono font-medium text-[#1D1D1F]">
                              {paper.subjectClass}
                            </span>
                            <span>
                              {paper.discipline} › {paper.topic}
                            </span>
                            <span>·</span>
                            <span className="tabular-nums">{formatShortDate(paper.createdAt)}</span>
                          </div>
                          <span
                            className={`font-medium ${
                              paper.stage === 'camera_ready'
                                ? 'text-[#1D8A4E]'
                                : 'text-[#0071E3]'
                            }`}
                          >
                            {humanStage(paper.stage)}
                          </span>
                        </div>

                        <button
                          type="button"
                          onClick={() => handleOpenPaper(paper.id, true)}
                          className="text-left font-paper text-[17px] font-medium text-[#1D1D1F] hover:text-[#0071E3] leading-snug transition-colors cursor-pointer"
                        >
                          {paper.title}
                        </button>

                        <div className="text-[12px] text-[#6E6E73]">
                          {paper.revealedAuthors
                            ? paper.revealedAuthors
                                .map((a) => `${a.name} (${a.affiliation})`)
                                .join(', ')
                            : 'Anonymous submission · Sealed until acceptance'}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-[#6E6E73] tabular-nums pt-0.5">
                          <span
                            className={
                              sortBy === 'impact' ? 'font-semibold text-[#1D1D1F]' : undefined
                            }
                          >
                            {paper.citationCount}{' '}
                            {paper.citationCount === 1 ? 'citation' : 'citations'}
                          </span>
                          <span>·</span>
                          <span
                            className={
                              sortBy === 'quality' ? 'font-semibold text-[#1D1D1F]' : undefined
                            }
                          >
                            Median {stats.count > 0 ? stats.median.toFixed(2) : '—'}
                          </span>
                          <span>·</span>
                          <span
                            className={
                              sortBy === 'popularity' ? 'font-semibold text-[#1D1D1F]' : undefined
                            }
                          >
                            Mean {stats.count > 0 ? stats.mean.toFixed(2) : '—'}
                          </span>
                          <span>·</span>
                          <span
                            className={
                              sortBy === 'controversial'
                                ? 'font-semibold text-[#1D1D1F]'
                                : undefined
                            }
                          >
                            Variance {stats.count > 0 ? stats.variance.toFixed(2) : '—'}
                          </span>
                          <span>·</span>
                          <span
                            className={
                              sortBy === 'most_reviewed'
                                ? 'font-semibold text-[#1D1D1F]'
                                : undefined
                            }
                          >
                            {stats.count} {stats.count === 1 ? 'review' : 'reviews'}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Pagination Controls */}
              {filteredAndSortedPapers.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-3 text-[12px] text-[#6E6E73]">
                  <span className="tabular-nums">
                    Showing {pageStartIndex + 1}–
                    {Math.min(pageStartIndex + PAGE_SIZE, filteredAndSortedPapers.length)} of{' '}
                    {filteredAndSortedPapers.length}{' '}
                    {filteredAndSortedPapers.length === 1 ? 'manuscript' : 'manuscripts'}
                  </span>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      disabled={safePage <= 1}
                      onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-black/[0.08] text-[#1D1D1F] hover:bg-[#F5F5F7] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" />
                      <span>Previous</span>
                    </button>

                    {Array.from({ length: totalPages }, (_, idx) => idx + 1).map((pageNum) => (
                      <button
                        key={pageNum}
                        type="button"
                        onClick={() => setCurrentPage(pageNum)}
                        aria-current={pageNum === safePage ? 'page' : undefined}
                        className={`min-w-[28px] px-2 py-1 rounded-md font-medium tabular-nums transition-colors cursor-pointer ${
                          pageNum === safePage
                            ? 'bg-[#0071E3] text-white'
                            : 'text-[#1D1D1F] hover:bg-[#F5F5F7]'
                        }`}
                      >
                        {pageNum}
                      </button>
                    ))}

                    <button
                      type="button"
                      disabled={safePage >= totalPages}
                      onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-black/[0.08] text-[#1D1D1F] hover:bg-[#F5F5F7] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors"
                    >
                      <span>Next</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Split-Pane Master-Detail Reader */}
      <div ref={readerRef} className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Manuscript List */}
        <aside className="lg:col-span-4 bg-white rounded-2xl border border-black/[0.07] overflow-hidden divide-y divide-black/[0.06]">
          {sidebarPapers.length === 0 ? (
            <div className="p-8 text-center text-sm text-[#6E6E73]">
              No matching manuscripts.
            </div>
          ) : (
            sidebarPapers.map((paper) => {
              const isSelected = selectedPaper?.id === paper.id;
              return (
                <button
                  key={paper.id}
                  type="button"
                  onClick={() => handleOpenPaper(paper.id)}
                  className={`w-full text-left p-5 transition-colors cursor-pointer block ${
                    isSelected ? 'bg-[#0071E3]/[0.06]' : 'bg-white hover:bg-[#F5F5F7]/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[12px] mb-1.5">
                    <span className="text-[#6E6E73] truncate">
                      <span className="font-mono text-[#1D1D1F]">{paper.subjectClass}</span> ·{' '}
                      {paper.topic}
                    </span>
                    <span
                      className={`font-medium whitespace-nowrap shrink-0 ${
                        paper.stage === 'camera_ready' ? 'text-[#1D8A4E]' : 'text-[#0071E3]'
                      }`}
                    >
                      {humanStage(paper.stage)}
                    </span>
                  </div>
                  <h3 className="font-paper text-[16px] font-medium text-[#1D1D1F] leading-snug mb-2">
                    {paper.title}
                  </h3>
                  <div className="text-[12px] text-[#6E6E73] truncate">
                    {paper.revealedAuthors
                      ? paper.revealedAuthors.map((a) => a.name).join(', ')
                      : 'Anonymous submission · Sealed until acceptance'}
                  </div>
                  <div className="mt-2.5 text-[12px] text-[#86868B] tabular-nums">
                    {paper.citationCount} citations · {paper.reviews.length}{' '}
                    {paper.reviews.length === 1 ? 'review' : 'reviews'} · {paper.licenseSpdx}
                  </div>
                </button>
              );
            })
          )}
        </aside>

        {/* Right Reading Sheet */}
        {selectedPaper && (
          <article className="lg:col-span-8 bg-white rounded-2xl border border-black/[0.07] p-7 sm:p-10 space-y-8">
            {actionError && (
              <div className="bg-[#D70015]/[0.06] border border-[#D70015]/20 text-[#D70015] px-4 py-3 rounded-xl text-[13px]">
                {actionError}
              </div>
            )}

            {/* GPG / Apple Notarization Verification Strip */}
            <div className="bg-[#F5F5F7] rounded-xl px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 text-[13px]">
                {selectedPaper.stage === 'camera_ready' ? (
                  <ShieldCheck className="w-4 h-4 text-[#1D8A4E] shrink-0" />
                ) : (
                  <Lock className="w-4 h-4 text-[#0071E3] shrink-0" />
                )}
                <span className="text-[#1D1D1F] font-medium">
                  {selectedPaper.stage === 'camera_ready'
                    ? 'Verified Open Publication'
                    : 'Double-Blind Peer Review Active'}
                </span>
                <span className="text-[#6E6E73] hidden sm:inline">
                  · Preserved across {selectedPaper.hrwReplicas.length} university libraries
                </span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() =>
                    handleVerifyCidLocally(selectedPaper.cameraReadyCid ?? selectedPaper.blindSubCid)
                  }
                  disabled={verifying}
                  className="px-3.5 py-1.5 text-[12px] font-medium text-[#1D1D1F] bg-white border border-black/[0.1] rounded-full hover:bg-black/[0.03] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                >
                  {verifying ? 'Checking…' : verifyResult?.matched ? 'Verified in Browser' : 'Verify Integrity'}
                </button>
                {selectedPaper.stage !== 'camera_ready' && (
                  <button
                    type="button"
                    onClick={() => onOpenLifecycleForPaper(selectedPaper.id)}
                    className="px-3.5 py-1.5 text-[12px] font-medium text-white bg-[#0071E3] rounded-full hover:bg-[#0077ED] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Continue Review
                  </button>
                )}
              </div>
            </div>

            {verifyResult && (
              <div
                className={`px-4 py-3 rounded-xl text-[13px] flex flex-wrap items-center justify-between gap-2 ${
                  verifyResult.matched
                    ? 'bg-[#1D8A4E]/[0.07] text-[#1D8A4E]'
                    : 'bg-[#D70015]/[0.07] text-[#D70015]'
                }`}
              >
                <span className="flex items-center gap-2 font-medium">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  {verifyResult.matched
                    ? `Authentic copy confirmed locally (${formatBytes(verifyResult.bytes)} verified in ${verifyResult.elapsedMs} ms)`
                    : 'Integrity check failed: content does not match fingerprint'}
                </span>
                <span className="font-mono text-[11px] opacity-80">
                  SHA-256 {verifyResult.computedSha256Hex.slice(0, 16)}…
                </span>
              </div>
            )}

            {/* Editorial Title & Author Block */}
            <header className="space-y-4 border-b border-black/[0.07] pb-7">
              <div className="text-[12px] font-medium text-[#6E6E73]">
                <span className="font-mono text-[#1D1D1F]">{selectedPaper.subjectClass}</span> ·{' '}
                {selectedPaper.discipline} › {selectedPaper.topic} · {selectedPaper.licenseSpdx}
                {selectedPaper.decisions[0]?.volume ? ` · ${selectedPaper.decisions[0].volume}` : ''}
              </div>

              <h2 className="font-paper text-2xl sm:text-[32px] font-medium text-[#1D1D1F] leading-[1.18]">
                {selectedPaper.title}
              </h2>

              {selectedPaper.revealedAuthors ? (
                <div className="space-y-1.5 pt-1">
                  {selectedPaper.revealedAuthors.map((author) => (
                    <div key={author.did} className="text-[14px] text-[#1D1D1F] flex flex-wrap items-baseline gap-x-2">
                      <span className="font-medium">{author.name}</span>
                      <span className="text-[#6E6E73]">{author.affiliation}</span>
                      {author.orcid && (
                        <span className="text-[12px] text-[#86868B] tabular-nums">
                          ORCID {author.orcid}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-[13px] text-[#6E6E73]">
                  Author identities are sealed with a cryptographic commitment and will be revealed
                  automatically upon editorial acceptance.
                </p>
              )}
            </header>

            {/* Readable Abstract & Excerpt */}
            <section className="space-y-4 max-w-[65ch]">
              <h3 className="text-[13px] font-semibold text-[#1D1D1F]">Abstract</h3>
              <p className="text-[15px] text-[#1D1D1F]/90 leading-[1.7]">{selectedPaper.abstract}</p>
              {selectedPaper.manuscriptBody && (
                <div className="pt-2 space-y-2">
                  <h4 className="text-[13px] font-semibold text-[#1D1D1F]">Manuscript Excerpt</h4>
                  <p className="text-[14px] text-[#6E6E73] leading-[1.7] whitespace-pre-line">
                    {selectedPaper.manuscriptBody}
                  </p>
                </div>
              )}
              {selectedPaper.rrsStatement && (
                <p className="text-[12px] text-[#86868B] pt-2 leading-relaxed">
                  {selectedPaper.rrsStatement}
                </p>
              )}
            </section>

            {/* Dataset Attachment if present */}
            {selectedPaper.datasetArtifact && (
              <section className="border-t border-black/[0.07] pt-6 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <div className="text-[13px] font-semibold text-[#1D1D1F]">
                    Attached Research Dataset
                  </div>
                  <div className="text-[13px] text-[#6E6E73] mt-0.5">
                    {selectedPaper.datasetArtifact.name} ·{' '}
                    {formatBytes(selectedPaper.datasetArtifact.sizeBytes)} · Peer-to-peer verified archive
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy('ds', selectedPaper.datasetArtifact!.infohashV2Hex)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px] font-medium text-[#1D1D1F] bg-[#F5F5F7] rounded-full hover:bg-black/[0.08] transition-colors cursor-pointer"
                >
                  {copiedKey === 'ds' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#1D8A4E]" />
                      <span>Copied Torrent Fingerprint</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5 text-[#6E6E73]" />
                      <span>Copy Dataset Fingerprint</span>
                    </>
                  )}
                </button>
              </section>
            )}

            {/* Editorial Board Endorsements */}
            <section className="border-t border-black/[0.07] pt-6 space-y-4">
              <h3 className="text-[15px] font-semibold text-[#1D1D1F]">
                Editorial Endorsements
              </h3>
              {selectedPaper.decisions.length === 0 ? (
                <p className="text-[13px] text-[#6E6E73]">
                  Awaiting editorial board quorum sign-off.
                </p>
              ) : (
                <div className="space-y-4">
                  {selectedPaper.decisions.map((dec) => (
                    <div
                      key={dec.decisionCid}
                      className="bg-[#F5F5F7] rounded-xl p-5 space-y-2"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-[14px] font-semibold text-[#1D1D1F]">
                          {dec.journalName}
                        </span>
                        <span className="text-[12px] font-medium text-[#1D8A4E]">
                          Accepted · Signed by {dec.signerIds.length} of {dec.totalMembers} editors
                        </span>
                      </div>
                      <p className="text-[13px] text-[#1D1D1F]/80 leading-relaxed">
                        {dec.rationaleText}
                      </p>
                      <div className="text-[12px] text-[#6E6E73]">
                        Endorsing editors: {dec.signerNames.join(', ')}
                        {dec.volume ? ` · ${dec.volume}` : ''}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Anonymous Peer Reviews */}
            <section className="border-t border-black/[0.07] pt-6 space-y-4">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[15px] font-semibold text-[#1D1D1F]">
                  Peer Reviews ({selectedPaper.reviews.length})
                </h3>
                {selectedPaper.pool && (
                  <span className="text-[12px] text-[#6E6E73]">
                    {selectedPaper.pool.claimedCount} of {selectedPaper.pool.poolSize} blind invitations submitted
                  </span>
                )}
              </div>

              {selectedPaper.reviews.length === 0 ? (
                <p className="text-[13px] text-[#6E6E73]">No referee reports submitted yet.</p>
              ) : (
                <div className="divide-y divide-black/[0.07]">
                  {selectedPaper.reviews.map((rev, idx) => (
                    <div key={rev.reviewCid} className="py-4 first:pt-0 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
                        <span className="font-medium text-[#1D1D1F]">
                          Referee {idx + 1} · Verified Anonymous Invitation
                        </span>
                        <span className="text-[12px] text-[#6E6E73] tabular-nums">
                          Novelty {(rev.scores.novelty / 100).toFixed(1)} · Soundness{' '}
                          {(rev.scores.soundness / 100).toFixed(1)} · Clarity{' '}
                          {(rev.scores.clarity / 100).toFixed(1)}
                        </span>
                      </div>
                      <p className="text-[14px] text-[#1D1D1F]/85 leading-relaxed">
                        {rev.reviewText}
                      </p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        {rev.creditOpened && rev.openedReviewer ? (
                          <span className="text-[#1D8A4E] font-medium">
                            Tenure service credit verified for {rev.openedReviewer.reviewerName}
                          </span>
                        ) : rev.hasPrivateCredit ? (
                          <button
                            type="button"
                            onClick={() => handleRevealCredit(selectedPaper.id, rev.reviewCid)}
                            disabled={creditLoadingCid === rev.reviewCid}
                            className="inline-flex items-center gap-1.5 text-[#0071E3] hover:underline cursor-pointer"
                          >
                            <Unlock className="w-3.5 h-3.5" />
                            <span>
                              {creditLoadingCid === rev.reviewCid
                                ? 'Verifying private receipt…'
                                : 'Verify private tenure credit receipt'}
                            </span>
                          </button>
                        ) : (
                          <span className="text-[#86868B]">Anonymous without service credit receipt</span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Progressive Disclosure: GPG-style Cryptographic Certificate & Mirror Details */}
            <section className="border-t border-black/[0.07] pt-5 space-y-3">
              <button
                type="button"
                onClick={() => setShowCertificate((v) => !v)}
                className="w-full flex items-center justify-between text-left py-1.5 text-[13px] font-medium text-[#1D1D1F] hover:text-[#0071E3] transition-colors cursor-pointer"
              >
                <span>Cryptographic Certificate &amp; Fingerprints</span>
                {showCertificate ? (
                  <ChevronDown className="w-4 h-4 text-[#86868B]" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-[#86868B]" />
                )}
              </button>

              {showCertificate && (
                <div className="bg-[#F5F5F7] rounded-xl p-5 space-y-3 text-[12px]">
                  <dl className="space-y-2.5">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <dt className="text-[#6E6E73]">Content Fingerprint (CIDv1)</dt>
                      <dd className="font-mono text-[#1D1D1F] flex items-center gap-2">
                        <span className="truncate max-w-xs">{selectedPaper.bundleCid}</span>
                        <button
                          type="button"
                          onClick={() => handleCopy('cid', selectedPaper.bundleCid)}
                          className="text-[#6E6E73] hover:text-[#1D1D1F] cursor-pointer"
                          aria-label="Copy CID"
                        >
                          {copiedKey === 'cid' ? <Check className="w-3.5 h-3.5 text-[#1D8A4E]" /> : <Copy className="w-3.5 h-3.5" />}
                        </button>
                      </dd>
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <dt className="text-[#6E6E73]">File Merkle Root (BEP-52)</dt>
                      <dd className="font-mono text-[#1D1D1F] truncate max-w-xs">
                        {selectedPaper.bep52RootHex}
                      </dd>
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <dt className="text-[#6E6E73]">Author Seal Commitment</dt>
                      <dd className="font-mono text-[#1D1D1F] truncate max-w-xs">
                        {selectedPaper.authorCommitHex}
                      </dd>
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                      <dt className="text-[#6E6E73]">Revisions Recorded</dt>
                      <dd className="font-mono text-[#1D1D1F] tabular-nums">
                        {selectedPaper.revisions.map((r, i) => `v${i + 1} (${r.stage})`).join(' → ')}
                      </dd>
                    </div>
                  </dl>
                  <div className="pt-2 border-t border-black/[0.06] flex items-center justify-between">
                    <span className="text-[#6E6E73]">Raw machine-verifiable bundle</span>
                    <a
                      href={`/v1/paper/${encodeURIComponent(selectedPaper.bundleCid)}/bundle`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[#0071E3] hover:underline font-medium"
                    >
                      <span>Open JSON Bundle</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                </div>
              )}

              <button
                type="button"
                onClick={() => setShowMirrors((v) => !v)}
                className="w-full flex items-center justify-between text-left py-1.5 text-[13px] font-medium text-[#1D1D1F] hover:text-[#0071E3] transition-colors cursor-pointer"
              >
                <span>University Library Mirrors ({selectedPaper.hrwReplicas.length} active copies)</span>
                {showMirrors ? (
                  <ChevronDown className="w-4 h-4 text-[#86868B]" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-[#86868B]" />
                )}
              </button>

              {showMirrors && (
                <div className="bg-[#F5F5F7] rounded-xl p-5 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-[12px]">
                  {selectedPaper.hrwReplicas.map((rep) => (
                    <div key={rep.peerId} className="flex items-center justify-between gap-2">
                      <span className="text-[#1D1D1F] truncate">{rep.institution}</span>
                      <span className="text-[#6E6E73] font-mono tabular-nums shrink-0">
                        {rep.country} · AS{rep.asn}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </article>
        )}
      </div>
    </div>
  );
}
