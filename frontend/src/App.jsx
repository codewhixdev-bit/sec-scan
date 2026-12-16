import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./App.css";
import AttackChainsView from "./components/AttackChainsView";
import AttackSurfaceMap from "./components/AttackSurfaceMap";
import BadgeModal from "./components/BadgeModal";
import CiGateModal from "./components/CiGateModal";
import CommandPalette from "./components/CommandPalette";
import CompareView from "./components/CompareView";
import ComplianceStrip from "./components/ComplianceStrip";
import DriftSparkline from "./components/DriftSparkline";
import SupplyChainPanel from "./components/SupplyChainPanel";
import TurnstileWidget from "./components/TurnstileWidget";
import VerifyReportModal from "./components/VerifyReportModal";
import { useIsMac } from "./hooks/useIsMac";
import {
  downloadHardeningPack,
  downloadJsonReport,
  downloadMarkdownReport,
} from "./utils/exportReport";
import { getRemediationPresets } from "./utils/remediationPresets";
import {
  buildExecutiveSummary,
  buildRedirectWaterfall,
  getGradeTone,
  getLetterGrade,
} from "./utils/scanInsights";

const API_URL =
  import.meta.env.VITE_API_URL ||
  (import.meta.env.DEV
    ? "http://localhost:8000"
    : "https://sec-scan-api.onrender.com");

const TURNSTILE_SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY || "";

const HISTORY_KEY = "sec_scan_history_v1";
const QUOTA_KEY = "sec_scan_quota_v1";
const DAILY_LIMIT = 5;

const PRESET_DOMAINS = [
  "cloudflare.com",
  "vercel.com",
  "github.com",
  "stripe.com",
];

const ENGINE_CAPABILITIES = [
  {
    id: "01",
    title: "Transport & PQC TLS",
    desc: "TLS 1.3, hybrid post-quantum key exchange, HTTP/3 & redirect waterfall.",
  },
  {
    id: "02",
    title: "Browser & Attack Chains",
    desc: "CSP, HSTS, CORS credential leaks & compound exploit correlation.",
  },
  {
    id: "03",
    title: "Email Spoofing Matrix",
    desc: "SPF lookup depth, DKIM selector discovery, DMARC & MTA-STS.",
  },
  {
    id: "04",
    title: "Supply Chain & Proofs",
    desc: "3rd-party script ASNs, secret leak recon & Ed25519 signed reports.",
  },
];

const SEVERITY_LABELS = {
  all: "All",
  critical: "Critical",
  warning: "Warning",
  info: "Secure",
};

function isSecureFinding(f) {
  return (
    f.status === "SECURE" ||
    (f.status !== "INFO" && f.severity === "info")
  );
}

function isInfoOnlyFinding(f) {
  return f.status === "INFO";
}

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function loadQuota() {
  try {
    const raw = localStorage.getItem(QUOTA_KEY);
    if (!raw) return { limit: DAILY_LIMIT, remaining: null, resetAt: null };
    const parsed = JSON.parse(raw);
    if (
      parsed.resetAt &&
      Number(parsed.resetAt) * 1000 <= Date.now()
    ) {
      return { limit: DAILY_LIMIT, remaining: null, resetAt: null };
    }
    return {
      limit: Number(parsed.limit) || DAILY_LIMIT,
      remaining:
        parsed.remaining !== undefined && parsed.remaining !== null
          ? Number(parsed.remaining)
          : null,
      resetAt: parsed.resetAt ? Number(parsed.resetAt) : null,
    };
  } catch {
    return { limit: DAILY_LIMIT, remaining: null, resetAt: null };
  }
}

function formatRelativeTime(isoString, referenceMs) {
  if (!isoString) return "Cached";
  const parsed = Date.parse(isoString);
  if (Number.isNaN(parsed)) return "Cached";
  const diffSec = Math.max(0, Math.floor((referenceMs - parsed) / 1000));
  if (diffSec < 60) return "Just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function saveQuota(nextQuota) {
  try {
    localStorage.setItem(QUOTA_KEY, JSON.stringify(nextQuota));
  } catch {
    // ignore storage quota errors
  }
}

function getInitialSharedDomain() {
  try {
    const params = new URLSearchParams(window.location.search);
    return params.get("domain")?.trim() || "";
  } catch {
    return "";
  }
}

function formatDuration(ms) {
  if (ms === undefined || ms === null) return "—";
  const num = Number(ms);
  if (Number.isNaN(num)) return "—";
  if (num < 1000) return `${Math.round(num)}ms`;
  return `${(num / 1000).toFixed(2)}s`;
}

function formatResetCountdown(resetAt) {
  if (!resetAt) return "Rolling 24h window";
  const diffSec = Math.max(0, Math.floor(resetAt - Date.now() / 1000));
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  return `Resets in ${hrs}h ${mins}m`;
}

function FindingCard({ finding, highlighted }) {
  const [showTelemetry, setShowTelemetry] = useState(false);
  const [activeStack, setActiveStack] = useState(0);
  const [copiedFix, setCopiedFix] = useState(false);

  const presets = useMemo(() => getRemediationPresets(finding), [finding]);
  const activePreset = presets[activeStack] || presets[0] || null;

  const toneClass =
    finding.severity === "critical"
      ? "sev-critical"
      : finding.severity === "warning"
        ? "sev-warning"
        : isInfoOnlyFinding(finding)
          ? "sev-info"
          : "sev-secure";

  const statusText =
    finding.status ||
    (finding.severity === "critical"
      ? "CRITICAL"
      : finding.severity === "warning"
        ? "WARNING"
        : "SECURE");

  const handleCopySnippet = async (code) => {
    if (!code) return;
    try {
      await navigator.clipboard.writeText(code);
      setCopiedFix(true);
      setTimeout(() => setCopiedFix(false), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <article
      id={`finding-${finding.id}`}
      className={`finding-card ${toneClass} ${highlighted ? "is-highlighted" : ""}`}
    >
      <div className="finding-card-top">
        <div className="finding-title-group">
          <div className="finding-meta-row">
            <span className={`status-pill ${toneClass}`}>{statusText}</span>
            <span className="finding-cat-pill">{finding.category}</span>
            <span className="finding-id-mono">{finding.id}</span>
          </div>
          <h3 className="finding-title">{finding.title}</h3>
        </div>

        {Array.isArray(finding.compliance) && finding.compliance.length > 0 && (
          <div className="finding-compliance-tags">
            {finding.compliance.map((ctrl) => (
              <span className="compliance-tag" key={ctrl}>
                {ctrl}
              </span>
            ))}
          </div>
        )}
      </div>

      <p className="finding-summary">{finding.summary}</p>

      {(finding.why_it_matters || finding.recommendation || finding.remediation) && (
        <div className="finding-guidance">
          {finding.why_it_matters && (
            <div className="guidance-row">
              <span className="guidance-label">Impact</span>
              <span className="guidance-text">{finding.why_it_matters}</span>
            </div>
          )}
          {(finding.recommendation || finding.remediation) && (
            <div className="guidance-row">
              <span className="guidance-label">Remediation</span>
              <span className="guidance-text">
                {finding.recommendation || finding.remediation}
              </span>
            </div>
          )}
        </div>
      )}

      {finding.status !== "INFO" && (
        <div className="finding-diff-box">
          <div className="diff-line diff-current">
            <span className="diff-prefix">- Current:</span>
            <span className="diff-val">
              {finding.current_value ||
                (finding.severity === "info" ? "CONFIGURED" : "MISSING")}
            </span>
          </div>
          <div className="diff-line diff-hardened">
            <span className="diff-prefix">+ Hardened:</span>
            <span className="diff-val">
              {finding.recommended_value ||
                finding.fix_snippet?.code ||
                finding.recommendation ||
                finding.remediation ||
                "Maintain hardened baseline"}
            </span>
          </div>
        </div>
      )}

      {presets.length > 0 && activePreset && (
        <div className="remediation-box">
          <div className="remediation-toolbar">
            <div className="remediation-tabs">
              {presets.map((p, idx) => (
                <button
                  type="button"
                  key={p.id || p.label}
                  className={`stack-tab ${idx === activeStack ? "active" : ""}`}
                  onClick={() => setActiveStack(idx)}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="copy-code-btn"
              onClick={() => handleCopySnippet(activePreset.code)}
            >
              {copiedFix ? "Copied ✓" : "Copy Fix"}
            </button>
          </div>
          <pre className="remediation-code">
            <code>{activePreset.code}</code>
          </pre>
        </div>
      )}

      {(finding.raw_telemetry || finding.evidence) && (
        <div className="telemetry-drawer">
          <button
            type="button"
            className="telemetry-toggle"
            onClick={() => setShowTelemetry((v) => !v)}
          >
            <span>{showTelemetry ? "▾ Hide Raw Telemetry" : "▸ Inspect Raw Telemetry"}</span>
          </button>
          {showTelemetry && (
            <pre className="telemetry-pre">
              <code>
                {JSON.stringify(
                  finding.raw_telemetry || finding.evidence,
                  null,
                  2
                )}
              </code>
            </pre>
          )}
        </div>
      )}
    </article>
  );
}

export default function App() {
  const isMac = useIsMac();
  const [mountNowMs] = useState(() => Date.now());
  const [domain, setDomain] = useState(getInitialSharedDomain);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [streamEvents, setStreamEvents] = useState([]);

  const [engineStatus, setEngineStatus] = useState("waking");
  const [quota, setQuota] = useState(loadQuota);
  const [rateLimitWait, setRateLimitWait] = useState(0);

  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);

  const [history, setHistory] = useState(loadHistory);
  const [activeTab, setActiveTab] = useState("findings");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [complianceFilter, setComplianceFilter] = useState(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [highlightedFindingId, setHighlightedFindingId] = useState(null);

  const [compareSecondaryDomain, setCompareSecondaryDomain] = useState("");

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [badgeOpen, setBadgeOpen] = useState(false);
  const [ciGateOpen, setCiGateOpen] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [copiedState, setCopiedState] = useState(null);

  const abortRef = useRef(null);
  const exportMenuRef = useRef(null);

  // Cold-start aware /health polling: retries every 3s for up to 45s
  useEffect(() => {
    let active = true;
    let timerId = null;
    const deadlineMs = Date.now() + 45_000;

    const pollHealth = async () => {
      try {
        const res = await fetch(`${API_URL}/health`);
        if (res.ok) {
          const data = await res.json().catch(() => ({}));
          if (!active) return;
          setEngineStatus("online");

          const q = data?.quota;
          if (q && typeof q.remaining === "number") {
            const resetSec = q.reset_at
              ? Math.floor(Date.parse(q.reset_at) / 1000)
              : null;
            const nextQuota = {
              limit: Number(q.limit) || DAILY_LIMIT,
              remaining: Math.max(0, Number(q.remaining)),
              resetAt: Number.isNaN(resetSec) ? null : resetSec,
            };
            setQuota(nextQuota);
            saveQuota(nextQuota);
          } else {
            const hdrRem = res.headers.get("X-RateLimit-Remaining");
            if (hdrRem !== null) {
              const hdrLimit = res.headers.get("X-RateLimit-Limit");
              const hdrReset = res.headers.get("X-RateLimit-Reset");
              const nextQuota = {
                limit: hdrLimit ? Number(hdrLimit) : DAILY_LIMIT,
                remaining: Math.max(0, Number(hdrRem)),
                resetAt: hdrReset ? Number(hdrReset) : null,
              };
              setQuota(nextQuota);
              saveQuota(nextQuota);
            }
          }
          return;
        }
      } catch {
        // retry while within cold-start window
      }

      if (!active) return;
      if (Date.now() < deadlineMs) {
        setEngineStatus("waking");
        timerId = setTimeout(pollHealth, 3000);
      } else {
        setEngineStatus("offline");
      }
    };

    pollHealth();

    return () => {
      active = false;
      if (timerId) clearTimeout(timerId);
    };
  }, []);

  // Rate limit countdown ticker
  useEffect(() => {
    if (rateLimitWait <= 0) return undefined;
    const timer = setInterval(() => {
      setRateLimitWait((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(timer);
  }, [rateLimitWait]);

  // Global Cmd+K / Ctrl+K shortcut and outside click for export dropdown
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setExportMenuOpen(false);
      }
    };
    const onPointerDown = (e) => {
      if (
        exportMenuRef.current &&
        !exportMenuRef.current.contains(e.target)
      ) {
        setExportMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  const syncRateLimitHeaders = useCallback((headers) => {
    if (!headers) return;
    const limit = headers.get("X-RateLimit-Limit");
    const remaining = headers.get("X-RateLimit-Remaining");
    const reset = headers.get("X-RateLimit-Reset");
    if (remaining !== null) {
      const nextQuota = {
        limit: limit ? Number(limit) : DAILY_LIMIT,
        remaining: Math.max(0, Number(remaining)),
        resetAt: reset ? Number(reset) : null,
      };
      setQuota(nextQuota);
      saveQuota(nextQuota);
    }
  }, []);

  const saveReportToHistory = useCallback((report) => {
    if (!report?.domain) return;
    setHistory((prev) => {
      const filtered = prev.filter((item) => item.domain !== report.domain);
      const next = [report, ...filtered].slice(0, 10);
      try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      return next;
    });
  }, []);

  const runScan = useCallback(
    async (targetInput, refresh = false) => {
      const cleanDomain = (targetInput ?? domain)
        .trim()
        .replace(/^https?:\/\//i, "")
        .split("/")[0];

      if (!cleanDomain) {
        setError("Enter a valid domain name (e.g., example.com).");
        return;
      }

      if (TURNSTILE_SITE_KEY && !turnstileToken) {
        setError("Complete Cloudflare Turnstile verification before scanning.");
        return;
      }

      if (abortRef.current) {
        abortRef.current.abort();
      }
      const controller = new AbortController();
      abortRef.current = controller;

      setDomain(cleanDomain);
      setLoading(true);
      setError("");
      setStreamEvents([
        {
          id: "init",
          step: "Initializing TLS-pinned diagnostic pipeline...",
          status: "active",
          ts: Date.now(),
        },
      ]);

      try {
        const url = new URL(`${API_URL}/api/scans/stream`);
        url.searchParams.set("domain", cleanDomain);
        url.searchParams.set("refresh", String(refresh));
        if (turnstileToken) {
          url.searchParams.set("token", turnstileToken);
        }

        const resp = await fetch(url.toString(), {
          method: "GET",
          signal: controller.signal,
        });

        syncRateLimitHeaders(resp.headers);

        if (resp.status === 429) {
          const retryAfter = Number(resp.headers.get("Retry-After")) || 60;
          setRateLimitWait(retryAfter);
          const errPayload = await resp.json().catch(() => ({}));
          throw new Error(
            errPayload.detail ||
              `Rate limit exceeded. Retry in ${retryAfter}s. Cached domain lookups remain free.`
          );
        }

        if (!resp.ok || !resp.body) {
          // Fallback to synchronous POST endpoint
          const postResp = await fetch(`${API_URL}/api/scans`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            signal: controller.signal,
            body: JSON.stringify({
              domain: cleanDomain,
              refresh,
              turnstile_token: turnstileToken || undefined,
            }),
          });
          syncRateLimitHeaders(postResp.headers);
          if (postResp.status === 429) {
            const retryAfter =
              Number(postResp.headers.get("Retry-After")) || 60;
            setRateLimitWait(retryAfter);
            const errPayload = await postResp.json().catch(() => ({}));
            throw new Error(
              errPayload.detail ||
                `Rate limit exceeded. Retry in ${retryAfter}s.`
            );
          }
          const postData = await postResp.json();
          if (!postResp.ok) {
            throw new Error(postData.detail || "Diagnostic scan failed.");
          }
          setScanResult(postData);
          saveReportToHistory(postData);
          setActiveTab("findings");
          setEngineStatus("online");
          return;
        }

        setEngineStatus("online");
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let finalReport = null;

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() || "";

          for (const frame of frames) {
            const lines = frame.split("\n");
            let eventType = "message";
            let dataLine = "";
            for (const line of lines) {
              if (line.startsWith("event:")) {
                eventType = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                dataLine += line.slice(5).trim();
              }
            }
            if (!dataLine) continue;
            try {
              const payload = JSON.parse(dataLine);
              if (eventType === "progress" || payload.stage || payload.message) {
                setStreamEvents((prev) => [
                  ...prev.map((ev) => ({ ...ev, status: "done" })),
                  {
                    id: `${prev.length}-${payload.stage || "step"}`,
                    step:
                      payload.message ||
                      payload.step ||
                      payload.stage ||
                      "Running check...",
                    status: "active",
                    ts: Date.now(),
                  },
                ]);
              } else if (eventType === "complete" || payload.findings) {
                finalReport = payload.report || payload;
              } else if (eventType === "error") {
                throw new Error(payload.detail || payload.message || "Scan failed.");
              }
            } catch (parseErr) {
              if (eventType === "error") throw parseErr;
            }
          }
        }

        if (finalReport) {
          setScanResult(finalReport);
          saveReportToHistory(finalReport);
          setActiveTab("findings");
          setSeverityFilter("all");
          setCategoryFilter("all");
          setComplianceFilter(null);
          const nextUrl = `${window.location.pathname}?domain=${encodeURIComponent(finalReport.domain)}`;
          window.history.replaceState({}, "", nextUrl);
        } else {
          throw new Error("Stream ended before returning scan report.");
        }
      } catch (err) {
        if (err.name !== "AbortError") {
          setError(err.message || "Unable to complete diagnostic scan.");
        }
      } finally {
        setLoading(false);
        if (TURNSTILE_SITE_KEY) {
          setTurnstileToken("");
          setTurnstileResetKey((k) => k + 1);
        }
      }
    },
    [domain, turnstileToken, syncRateLimitHeaders, saveReportToHistory]
  );

  const handleRescan = () => {
    if (!scanResult?.domain) return;
    if (TURNSTILE_SITE_KEY && !turnstileToken) {
      // Return to scan bar with domain prefilled so user completes fresh Turnstile challenge
      setDomain(scanResult.domain);
      setScanResult(null);
      setError("Verify Turnstile challenge to run a fresh forced rescan.");
      return;
    }
    runScan(scanResult.domain, true);
  };

  const handleNewScan = () => {
    setScanResult(null);
    setError("");
    setActiveTab("findings");
    setSeverityFilter("all");
    setCategoryFilter("all");
    setComplianceFilter(null);
    setSearchQuery("");
    window.history.replaceState({}, "", window.location.pathname);
  };

  const handleCopyProof = async () => {
    if (!scanResult?.verification) return;
    const text = `SEC//SCAN Ed25519 Proof\nDomain: ${scanResult.domain}\nSHA256: ${scanResult.verification.payload_sha256}\nSignature: ${scanResult.verification.signature_b64}`;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedState("proof");
      setTimeout(() => setCopiedState(null), 1800);
    } catch {
      // ignore
    }
  };

  const handleCopyShareLink = async () => {
    if (!scanResult?.domain) return;
    const shareUrl = `${window.location.origin}/?domain=${encodeURIComponent(scanResult.domain)}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopiedState("link");
      setTimeout(() => setCopiedState(null), 1800);
    } catch {
      // ignore
    }
    setExportMenuOpen(false);
  };

  const categories = useMemo(() => {
    if (!scanResult?.findings) return [];
    return Array.from(new Set(scanResult.findings.map((f) => f.category)));
  }, [scanResult]);

  const filteredFindings = useMemo(() => {
    if (!scanResult?.findings) return [];
    const q = searchQuery.trim().toLowerCase();
    return scanResult.findings.filter((f) => {
      if (severityFilter === "critical" && f.severity !== "critical") {
        return false;
      }
      if (severityFilter === "warning" && f.severity !== "warning") {
        return false;
      }
      if (severityFilter === "info" && !isSecureFinding(f)) {
        return false;
      }
      if (categoryFilter !== "all" && f.category !== categoryFilter) {
        return false;
      }
      if (complianceFilter) {
        const fw = scanResult.compliance_summary?.[complianceFilter];
        const controls = fw?.controls || [];
        const matched = (f.compliance || []).some((c) =>
          controls.some((prefix) => c.includes(prefix) || prefix.includes(c))
        );
        if (!matched) return false;
      }
      if (q) {
        const hay = `${f.id} ${f.title} ${f.summary} ${f.category}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    scanResult,
    severityFilter,
    categoryFilter,
    complianceFilter,
    searchQuery,
  ]);

  const waterfallHops = useMemo(
    () => (scanResult ? buildRedirectWaterfall(scanResult) : []),
    [scanResult]
  );

  const jumpToFinding = (findingId) => {
    setActiveTab("findings");
    setSeverityFilter("all");
    setCategoryFilter("all");
    setComplianceFilter(null);
    setHighlightedFindingId(findingId);
    setTimeout(() => {
      const el = document.getElementById(`finding-${findingId}`);
      el?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 80);
    setTimeout(() => setHighlightedFindingId(null), 2600);
  };

  // Derive compare pair from current scanResult + selected or latest distinct history item
  const compareCandidates = useMemo(
    () =>
      history.filter(
        (item) => item?.domain && item.domain !== scanResult?.domain
      ),
    [history, scanResult]
  );

  const secondaryCompareReport = useMemo(() => {
    if (!compareCandidates.length) return null;
    return (
      compareCandidates.find((c) => c.domain === compareSecondaryDomain) ||
      compareCandidates[0]
    );
  }, [compareCandidates, compareSecondaryDomain]);

  // Derived Telemetry Values
  const meta = scanResult?.meta || {};
  const allIps = [...(meta.ipv4 || []), ...(meta.ipv6 || [])];
  const primaryIp = allIps[0] || "Unresolved";
  const extraIpCount = Math.max(0, allIps.length - 1);
  const edgeLabel = meta.cdn_waf?.length ? meta.cdn_waf.join(", ") : "Direct Origin";
  const isEdgeProtected = Boolean(meta.cdn_waf?.length);
  const expiryDays = meta.domain_days_until_expiry;
  const expiryTone =
    expiryDays === null || expiryDays === undefined
      ? "muted"
      : expiryDays <= 14
        ? "crit"
        : expiryDays <= 30
          ? "warn"
          : "ok";

  const score = scanResult?.score ?? 0;
  const grade = scanResult ? getLetterGrade(score) : "—";
  const gradeTone = scanResult ? getGradeTone(grade) : "ok";
  const drift = scanResult?.drift;
  const chains = scanResult?.attack_chains || [];
  const summaryCounts = scanResult?.summary || {
    critical: 0,
    warnings: 0,
    passed: 0,
    not_checked: 0,
  };

  return (
    <div className="app-shell">
      {/* Compact 56px Sticky Top Navigation */}
      <header className="top-navbar no-print">
        <div className="navbar-inner">
          <div className="nav-left">
            <button
              type="button"
              className="brand-btn"
              onClick={handleNewScan}
            >
              <span className="brand-mark" aria-hidden="true">
                //
              </span>
              <span className="brand-name">SEC//SCAN</span>
              <span className="version-tag">v4.0</span>
            </button>
          </div>

          <div className="nav-right">
            <button
              type="button"
              className="nav-action-pill"
              onClick={() => setPaletteOpen(true)}
              title={`Open Command Palette (${isMac ? "⌘ K" : "Ctrl K"})`}
            >
              <span className="kbd-hint">{isMac ? "⌘ K" : "Ctrl K"}</span>
              <span className="hide-sm">Search</span>
            </button>

            <button
              type="button"
              className="nav-action-pill"
              onClick={() => setVerifyOpen(true)}
              title="Verify Ed25519 Signed JSON Report"
            >
              <span className="verify-check">✓</span>
              <span>Verify</span>
            </button>

            <div className={`status-indicator engine-${engineStatus}`}>
              <span className="pulse-dot" />
              <span>
                {engineStatus === "online"
                  ? "Engine Online"
                  : engineStatus === "offline"
                    ? "Engine Offline"
                    : "Waking Engine..."}
              </span>
            </div>

            <div
              className={`quota-indicator ${
                quota.remaining === null
                  ? "is-unknown"
                  : quota.remaining === 0
                    ? "is-empty"
                    : ""
              }`}
              title={formatResetCountdown(quota.resetAt)}
            >
              <span className="quota-label">Quota</span>
              <strong className="quota-val">
                {quota.remaining === null
                  ? `—/${quota.limit}`
                  : `${quota.remaining}/${quota.limit} Left`}
              </strong>
            </div>
          </div>
        </div>
      </header>

      <main className="main-container">
        {/* HERO / TARGET ENTRY VIEW (when no active scan result) */}
        {!scanResult && (
          <section className="hero-section">
            <div className="hero-card">
              <div className="hero-badge-row">
                <span className="hero-eyebrow">
                  PASSIVE ATTACK SURFACE & CRYPTO DIAGNOSTICS
                </span>
                <span className="hero-spec">13 SCORED + PQC + SUPPLY CHAIN</span>
              </div>

              <h1 className="hero-title">
                Inspect external posture before attackers do.
              </h1>
              <p className="hero-subtitle">
                Non-intrusive TLS/PQC inspection, DNS spoofing matrix, exposed
                JS secret recon, compound attack-chain correlation, and
                Ed25519 signed audit proofs.
              </p>

              <form
                className="scan-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  runScan(domain, false);
                }}
              >
                <div className="scan-input-row">
                  <div className="input-wrapper">
                    <span className="input-prefix">https://</span>
                    <input
                      type="text"
                      className="domain-input"
                      placeholder="example.com"
                      value={domain}
                      onChange={(e) => setDomain(e.target.value)}
                      autoFocus
                      spellCheck={false}
                      autoCapitalize="none"
                    />
                  </div>
                  <button
                    type="submit"
                    className="primary-scan-btn"
                    disabled={loading}
                  >
                    {loading ? "Scanning Target..." : "Run Audit →"}
                  </button>
                </div>

                {TURNSTILE_SITE_KEY && (
                  <div className="turnstile-row">
                    <TurnstileWidget
                      siteKey={TURNSTILE_SITE_KEY}
                      resetKey={turnstileResetKey}
                      onVerify={(tok) => setTurnstileToken(tok)}
                      onExpire={() => setTurnstileToken("")}
                      onError={() => setTurnstileToken("")}
                    />
                  </div>
                )}
              </form>

              <div className="preset-row">
                <span className="preset-label">Quick targets:</span>
                {PRESET_DOMAINS.map((preset) => (
                  <button
                    type="button"
                    key={preset}
                    className="preset-chip"
                    onClick={() => {
                      setDomain(preset);
                      if (!TURNSTILE_SITE_KEY || turnstileToken) {
                        runScan(preset, false);
                      }
                    }}
                  >
                    {preset}
                  </button>
                ))}
              </div>

              {rateLimitWait > 0 && (
                <div className="alert-banner alert-warning">
                  <strong>Rate limit reached:</strong> Retry in{" "}
                  <span className="mono">{rateLimitWait}s</span>. Previously
                  cached domain lookups remain free without deducting daily
                  quota.
                </div>
              )}

              {error && rateLimitWait === 0 && (
                <div className="alert-banner alert-error">{error}</div>
              )}

              {/* Live SSE Progress Terminal */}
              {loading && streamEvents.length > 0 && (
                <div className="sse-console">
                  <div className="sse-console-head">
                    <span className="sse-dot" />
                    <span>LIVE DIAGNOSTIC STREAM</span>
                    <span className="mono">SSE // {domain}</span>
                  </div>
                  <ul className="sse-list">
                    {streamEvents.map((ev) => (
                      <li key={ev.id} className={`sse-item is-${ev.status}`}>
                        <span className="sse-marker">
                          {ev.status === "done" ? "✓" : "›"}
                        </span>
                        <span className="sse-step">{ev.step}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            {/* Recent Local Audits */}
            {history.length > 0 && (
              <div className="landing-lower-block">
                <div className="history-head">
                  <span>Recent Local Audits</span>
                  <span className="history-hint">
                    Click any saved report to inspect immediately
                  </span>
                </div>
                <div className="recent-audits-row">
                  {history.slice(0, 6).map((item) => {
                    const g = getLetterGrade(item.score);
                    const tone = getGradeTone(g);
                    return (
                      <button
                        type="button"
                        key={item.domain}
                        className="recent-audit-card"
                        onClick={() => {
                          setScanResult(item);
                          setDomain(item.domain);
                          setActiveTab("findings");
                        }}
                      >
                        <div className="recent-audit-top">
                          <span className="history-domain">{item.domain}</span>
                          <span className={`grade-chip tone-${tone}`}>{g}</span>
                        </div>
                        <div className="recent-audit-bottom">
                          <span className="mono">{item.score}/100</span>
                          <span>
                            {formatRelativeTime(
                              item.meta?.scanned_at,
                              mountNowMs
                            )}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Diagnostic Engine Coverage (4-Card Grid) */}
            <div className="landing-lower-block">
              <div className="history-head">
                <span>Diagnostic Engine Coverage</span>
                <span className="history-hint">
                  Passive, SSRF-pinned & zero-credential probes
                </span>
              </div>
              <div className="coverage-grid">
                {ENGINE_CAPABILITIES.map((cap) => (
                  <div className="coverage-card" key={cap.id}>
                    <div className="coverage-head">
                      <span className="coverage-num mono">{cap.id}</span>
                      <h3 className="coverage-title">{cap.title}</h3>
                    </div>
                    <p className="coverage-desc">{cap.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {/* EXECUTIVE REPORT WORKSPACE */}
        {scanResult && (
          <section className="workspace">
            {/* Unified Assessment Header Bar */}
            <div className="assessment-header">
              <div className="assessment-left">
                <div className="assessment-badges">
                  <span className="complete-pill">
                    <span className="complete-dot" />
                    ASSESSMENT COMPLETE
                  </span>
                  <span className="duration-pill">
                    {formatDuration(meta.duration_ms)}
                  </span>
                  {meta.cached && <span className="cached-pill">CACHED</span>}
                  {meta.waf_challenge_detected && (
                    <span
                      className="waf-pill"
                      title="Edge WAF bot challenge intercepted the automated probe; application header checks reflect edge response."
                    >
                      WAF DETECTED
                      {meta.waf_provider ? ` · ${meta.waf_provider}` : ""}
                    </span>
                  )}
                  {scanResult.verification?.signature_b64 && (
                    <button
                      type="button"
                      className="proof-pill"
                      onClick={handleCopyProof}
                      title="Click to copy Ed25519 signature proof"
                    >
                      {copiedState === "proof"
                        ? "PROOF COPIED ✓"
                        : "SIGNED PROOF ✓"}
                    </button>
                  )}
                </div>

                <h1 className="target-domain-title">{scanResult.domain}</h1>
              </div>

              <div className="assessment-actions no-print">
                <button
                  type="button"
                  className="btn-primary"
                  onClick={handleRescan}
                  disabled={loading}
                >
                  ↻ {loading ? "Scanning..." : "Rescan"}
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={handleNewScan}
                >
                  New Scan
                </button>

                <div className="export-dropdown" ref={exportMenuRef}>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setExportMenuOpen((v) => !v)}
                    aria-expanded={exportMenuOpen}
                  >
                    Export ▾
                  </button>

                  {exportMenuOpen && (
                    <div className="export-menu">
                      <button
                        type="button"
                        className="export-item"
                        onClick={handleCopyShareLink}
                      >
                        {copiedState === "link"
                          ? "Link Copied ✓"
                          : "Copy Report Link"}
                      </button>
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          setBadgeOpen(true);
                          setExportMenuOpen(false);
                        }}
                      >
                        Embed SVG Badge
                      </button>
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          setCiGateOpen(true);
                          setExportMenuOpen(false);
                        }}
                      >
                        CI/CD Gate Workflow
                      </button>
                      <div className="export-divider" />
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          downloadHardeningPack(scanResult);
                          setExportMenuOpen(false);
                        }}
                      >
                        Hardening Pack (.conf)
                      </button>
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          downloadJsonReport(scanResult);
                          setExportMenuOpen(false);
                        }}
                      >
                        Download Signed JSON
                      </button>
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          downloadMarkdownReport(scanResult);
                          setExportMenuOpen(false);
                        }}
                      >
                        Download Markdown
                      </button>
                      <button
                        type="button"
                        className="export-item"
                        onClick={() => {
                          setExportMenuOpen(false);
                          window.print();
                        }}
                      >
                        Print / Save PDF
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {rateLimitWait > 0 && (
              <div className="alert-banner alert-warning">
                <strong>Rate limit reached:</strong> Retry in{" "}
                <span className="mono">{rateLimitWait}s</span>. Cached lookups
                remain free.
              </div>
            )}

            {error && (
              <div className="alert-banner alert-error">{error}</div>
            )}

            {/* Compact 5-Cell Infrastructure Telemetry Strip */}
            <div className="telemetry-strip">
              <div className="telemetry-cell">
                <span className="cell-label">IP ADDRESS</span>
                <div className="cell-value-row">
                  <span className="cell-value mono">{primaryIp}</span>
                  {extraIpCount > 0 && (
                    <span
                      className="cell-micro-badge"
                      title={allIps.join("\n")}
                    >
                      +{extraIpCount}
                    </span>
                  )}
                </div>
              </div>

              <div className="telemetry-cell">
                <span className="cell-label">TRANSPORT</span>
                <div className="cell-value-row">
                  <span className="cell-value mono">
                    {meta.tls_version || "None"}
                  </span>
                  {meta.http3_supported && (
                    <span className="cell-micro-badge badge-emerald">HTTP/3</span>
                  )}
                  {meta.pqc_ready && (
                    <span
                      className="cell-micro-badge badge-cyan"
                      title={meta.pqc_group || "Post-Quantum KEM Supported"}
                    >
                      PQC READY
                    </span>
                  )}
                </div>
              </div>

              <div className="telemetry-cell">
                <span className="cell-label">EDGE / WAF</span>
                <div className="cell-value-row">
                  <span
                    className={`status-dot-sm ${isEdgeProtected ? "is-emerald" : "is-zinc"}`}
                  />
                  <span className="cell-value truncate" title={edgeLabel}>
                    {edgeLabel}
                  </span>
                </div>
              </div>

              <div className="telemetry-cell">
                <span className="cell-label">REGISTRAR & ASN</span>
                <div className="cell-value-row">
                  <span
                    className="cell-value truncate"
                    title={`${meta.registrar || "Unknown"} · ${meta.asn_org || ""}`}
                  >
                    {meta.registrar || "Redacted"}
                  </span>
                  {meta.asn && (
                    <span
                      className="cell-micro-badge"
                      title={meta.asn_org || `AS${meta.asn}`}
                    >
                      AS{meta.asn}
                    </span>
                  )}
                </div>
              </div>

              <div className="telemetry-cell">
                <span className="cell-label">DOMAIN EXPIRY</span>
                <div className="cell-value-row">
                  <span className={`cell-value mono tone-${expiryTone}`}>
                    {expiryDays !== null && expiryDays !== undefined
                      ? `${expiryDays} DAYS`
                      : "UNAVAILABLE"}
                  </span>
                </div>
              </div>
            </div>

            {/* Balanced 3-Column Bento Grid (5 / 4 / 3) */}
            <div className="bento-grid">
              {/* Col 1 (5/12): Security Score & Grade */}
              <div className="bento-card bento-score">
                <div className="bento-card-head">
                  <span className="bento-card-title">SECURITY SCORE & GRADE</span>
                  <div className="drift-cluster">
                    {drift && drift.score_delta !== null ? (
                      <span
                        className={`drift-pill ${
                          drift.score_delta > 0
                            ? "drift-up"
                            : drift.score_delta < 0
                              ? "drift-down"
                              : "drift-flat"
                        }`}
                      >
                        {drift.score_delta > 0
                          ? `+${drift.score_delta} PTS`
                          : `${drift.score_delta} PTS`}
                      </span>
                    ) : (
                      <span className="drift-pill drift-flat">FIRST SCAN</span>
                    )}
                    {drift?.sparkline?.length > 1 && (
                      <DriftSparkline sparkline={drift.sparkline} />
                    )}
                  </div>
                </div>

                <div className="score-hero-row">
                  <div className="score-number-wrap">
                    <span className="score-big mono">{score}</span>
                    <span className="score-denom mono">/ 100</span>
                  </div>
                  <div className={`grade-badge tone-${gradeTone}`}>
                    GRADE {grade}
                  </div>
                </div>

                <div className="score-progress-track">
                  <div
                    className={`score-progress-fill tone-${gradeTone}`}
                    style={{ width: `${Math.min(100, Math.max(0, score))}%` }}
                  />
                </div>

                {drift?.new_regressions?.length > 0 && (
                  <div className="regression-note">
                    {drift.new_regressions.length} new regression(s) since last
                    snapshot
                  </div>
                )}

                <div className="exec-summary-box">
                  <span className="exec-label">EXECUTIVE SUMMARY</span>
                  <p className="exec-text">
                    {buildExecutiveSummary(scanResult)}
                  </p>
                </div>
              </div>

              {/* Col 2 (4/12): Threat Breakdown & Attack Chains */}
              <div className="bento-card bento-threats">
                <div className="bento-card-head">
                  <span className="bento-card-title">THREAT BREAKDOWN</span>
                  <span className="bento-card-hint">
                    {(scanResult.findings || []).length} TOTAL CHECKS
                  </span>
                </div>

                <div className="threat-grid-2x2">
                  <button
                    type="button"
                    className="threat-tile tile-crit"
                    onClick={() => {
                      setActiveTab("findings");
                      setSeverityFilter("critical");
                    }}
                  >
                    <span className="tile-num mono">
                      {String(summaryCounts.critical || 0).padStart(2, "0")}
                    </span>
                    <span className="tile-lbl">CRITICAL</span>
                  </button>

                  <button
                    type="button"
                    className="threat-tile tile-warn"
                    onClick={() => {
                      setActiveTab("findings");
                      setSeverityFilter("warning");
                    }}
                  >
                    <span className="tile-num mono">
                      {String(summaryCounts.warnings || 0).padStart(2, "0")}
                    </span>
                    <span className="tile-lbl">WARNINGS</span>
                  </button>

                  <button
                    type="button"
                    className="threat-tile tile-ok"
                    onClick={() => {
                      setActiveTab("findings");
                      setSeverityFilter("info");
                    }}
                  >
                    <span className="tile-num mono">
                      {String(summaryCounts.passed || 0).padStart(2, "0")}
                    </span>
                    <span className="tile-lbl">SECURE</span>
                  </button>

                  <button
                    type="button"
                    className="threat-tile tile-info"
                    onClick={() => {
                      setActiveTab("findings");
                      setSeverityFilter("all");
                    }}
                  >
                    <span className="tile-num mono">
                      {String(summaryCounts.not_checked || 0).padStart(2, "0")}
                    </span>
                    <span className="tile-lbl">INFO</span>
                  </button>
                </div>

                <button
                  type="button"
                  className={`chains-callout ${chains.length > 0 ? "has-chains" : "no-chains"}`}
                  onClick={() => setActiveTab("chains")}
                >
                  <div className="chains-callout-top">
                    <span className="chains-callout-badge">
                      {chains.length > 0
                        ? `${chains.length} EXPLOIT CHAIN${chains.length > 1 ? "S" : ""} DETECTED`
                        : "NO CRITICAL CHAINS"}
                    </span>
                    <span className="chains-callout-link">Inspect →</span>
                  </div>
                  <p className="chains-callout-desc">
                    {chains.length > 0
                      ? chains[0].title
                      : "No multi-weakness exploit paths correlated across DNS, TLS, and headers."}
                  </p>
                </button>
              </div>

              {/* Col 3 (3/12): Compliance Readiness */}
              <ComplianceStrip
                complianceSummary={scanResult.compliance_summary}
                activeFramework={complianceFilter}
                onSelectFramework={(fw) => {
                  setComplianceFilter(fw);
                  if (fw) setActiveTab("findings");
                }}
              />
            </div>

            {/* Sharp Segmented Navigation Tabs */}
            <nav className="workspace-tabs no-print" aria-label="Report Views">
              <button
                type="button"
                className={`tab-btn ${activeTab === "findings" ? "active" : ""}`}
                onClick={() => setActiveTab("findings")}
              >
                <span>Findings</span>
                <span className="tab-count">
                  {(scanResult.findings || []).length}
                </span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "chains" ? "active" : ""}`}
                onClick={() => setActiveTab("chains")}
              >
                <span>Attack Chains</span>
                <span
                  className={`tab-count ${chains.length > 0 ? "is-warn" : ""}`}
                >
                  {chains.length}
                </span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "topology" ? "active" : ""}`}
                onClick={() => setActiveTab("topology")}
              >
                <span>Topology & Supply Chain</span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "waterfall" ? "active" : ""}`}
                onClick={() => setActiveTab("waterfall")}
              >
                <span>Redirect Waterfall</span>
              </button>

              <button
                type="button"
                className={`tab-btn ${activeTab === "compare" ? "active" : ""}`}
                onClick={() => setActiveTab("compare")}
              >
                <span>Compare Domains</span>
              </button>
            </nav>

            {/* TAB 1: FINDINGS WORKSPACE */}
            {activeTab === "findings" && (
              <div className="tab-panel">
                <div className="findings-controls no-print">
                  <div className="filter-group">
                    {Object.entries(SEVERITY_LABELS).map(([key, label]) => (
                      <button
                        type="button"
                        key={key}
                        className={`filter-pill ${severityFilter === key ? "active" : ""}`}
                        onClick={() => setSeverityFilter(key)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>

                  <div className="filter-right">
                    <select
                      className="cat-select"
                      value={categoryFilter}
                      onChange={(e) => setCategoryFilter(e.target.value)}
                      aria-label="Filter by category"
                    >
                      <option value="all">All Categories</option>
                      {categories.map((cat) => (
                        <option key={cat} value={cat}>
                          {cat}
                        </option>
                      ))}
                    </select>

                    <input
                      type="search"
                      className="findings-search"
                      placeholder="Filter checks..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                  </div>
                </div>

                {complianceFilter && (
                  <div className="active-filter-bar">
                    <span>
                      Filtered by compliance framework:{" "}
                      <strong>
                        {scanResult.compliance_summary?.[complianceFilter]
                          ?.label || complianceFilter}
                      </strong>
                    </span>
                    <button
                      type="button"
                      className="clear-filter-btn"
                      onClick={() => setComplianceFilter(null)}
                    >
                      Clear filter ✕
                    </button>
                  </div>
                )}

                {filteredFindings.length === 0 ? (
                  <div className="empty-state-box">
                    No findings match the current filter criteria.
                  </div>
                ) : (
                  <div className="findings-list">
                    {filteredFindings.map((finding) => (
                      <FindingCard
                        key={finding.id}
                        finding={finding}
                        highlighted={highlightedFindingId === finding.id}
                      />
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 2: COMPOUND ATTACK CHAINS */}
            {activeTab === "chains" && (
              <div className="tab-panel">
                <AttackChainsView
                  chains={chains}
                  findings={scanResult.findings}
                  onJumpToFinding={jumpToFinding}
                />
              </div>
            )}

            {/* TAB 3: TOPOLOGY & SUPPLY CHAIN */}
            {activeTab === "topology" && (
              <div className="tab-panel">
                <AttackSurfaceMap scanResult={scanResult} defaultOpen={true} />
                <SupplyChainPanel supplyChain={scanResult.supply_chain} />
              </div>
            )}

            {/* TAB 4: REDIRECT WATERFALL */}
            {activeTab === "waterfall" && (
              <div className="tab-panel">
                <div className="tactical-panel">
                  <div className="panel-header">
                    <span>HTTP ➔ HTTPS REDIRECT WATERFALL</span>
                    <span className="panel-id">
                      {waterfallHops.length} HOP(S) OBSERVED
                    </span>
                  </div>

                  {waterfallHops.length === 0 ? (
                    <div className="empty-state-box">
                      No redirect hop telemetry captured for this domain.
                    </div>
                  ) : (
                    <div className="waterfall-chain">
                      {waterfallHops.map((hop, idx) => {
                        const code = Number(hop.status);
                        const hopTone =
                          code === 301 || code === 308 || code === 200
                            ? "hop-ok"
                            : code === 302 || code === 307
                              ? "hop-warn"
                              : "hop-crit";
                        return (
                          <div className="waterfall-step" key={`${hop.url}-${idx}`}>
                            <div className={`waterfall-node ${hopTone}`}>
                              <div className="hop-top">
                                <span className={`hop-status ${hopTone}`}>
                                  {hop.status || "—"}
                                </span>
                                <span className="hop-latency mono">
                                  {hop.elapsed_ms !== undefined
                                    ? `${hop.elapsed_ms}ms`
                                    : "—"}
                                </span>
                              </div>
                              <div className="hop-url mono" title={hop.url}>
                                {hop.url}
                              </div>
                            </div>
                            {idx < waterfallHops.length - 1 && (
                              <span className="waterfall-arrow" aria-hidden="true">
                                ➔
                              </span>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 5: COMPARE DOMAINS */}
            {activeTab === "compare" && (
              <div className="tab-panel">
                {compareCandidates.length === 0 ? (
                  <div className="tactical-panel empty-compare-card">
                    <h3>Compare With Another Domain</h3>
                    <p>
                      Scan at least one more domain in this browser session to
                      unlock side-by-side posture and check diffing.
                    </p>
                    <button
                      type="button"
                      className="btn-primary"
                      onClick={handleNewScan}
                    >
                      Scan Another Domain →
                    </button>
                  </div>
                ) : (
                  <div>
                    <div className="compare-selector-bar">
                      <span className="compare-label">Comparing against:</span>
                      <select
                        className="cat-select"
                        value={secondaryCompareReport?.domain || ""}
                        onChange={(e) =>
                          setCompareSecondaryDomain(e.target.value)
                        }
                      >
                        {compareCandidates.map((cand) => (
                          <option key={cand.domain} value={cand.domain}>
                            {cand.domain} (Score {cand.score})
                          </option>
                        ))}
                      </select>
                    </div>
                    <CompareView
                      items={[scanResult, secondaryCompareReport]}
                      onBack={() => setActiveTab("findings")}
                      onOpenReport={(report) => {
                        setScanResult(report);
                        setDomain(report.domain);
                        setActiveTab("findings");
                      }}
                    />
                  </div>
                )}
              </div>
            )}
          </section>
        )}
      </main>

      {/* Modals & Command Palette */}
      <CommandPalette
        isOpen={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        history={history}
        hasResult={Boolean(scanResult)}
        onRunScan={(d) => {
          setDomain(d);
          if (!TURNSTILE_SITE_KEY || turnstileToken) {
            runScan(d, false);
          } else {
            setScanResult(null);
            setError(
              "Verify Turnstile challenge below to initiate this quick scan."
            );
          }
        }}
        onSelectHistory={(item) => {
          setScanResult(item);
          setDomain(item.domain);
          setActiveTab("findings");
        }}
        onNewScan={handleNewScan}
        onOpenCompare={() => {
          if (!scanResult && history.length > 0) {
            setScanResult(history[0]);
            setDomain(history[0].domain);
          }
          setActiveTab("compare");
        }}
        onOpenVerify={() => setVerifyOpen(true)}
        onFilterSeverity={(sev) => {
          setActiveTab("findings");
          setSeverityFilter(sev);
        }}
        onFilterCompliance={(fw) => {
          setActiveTab("findings");
          setComplianceFilter(fw);
        }}
        onSwitchTab={(tab) => setActiveTab(tab)}
      />

      <VerifyReportModal
        isOpen={verifyOpen}
        onClose={() => setVerifyOpen(false)}
        apiUrl={API_URL}
      />

      <BadgeModal
        isOpen={badgeOpen}
        onClose={() => setBadgeOpen(false)}
        domain={scanResult?.domain}
        apiUrl={API_URL}
      />

      <CiGateModal
        isOpen={ciGateOpen}
        onClose={() => setCiGateOpen(false)}
        domain={scanResult?.domain}
        apiUrl={API_URL}
      />
    </div>
  );
}
