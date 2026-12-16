import { useState, useEffect, useMemo, useRef } from "react";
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
  import.meta.env.VITE_API_URL || "https://sec-scan-api.onrender.com";
const TURNSTILE_SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY || "";

const HISTORY_KEY = "sec_scan_history_v2";
const QUOTA_KEY = "sec_scan_quota_v4";
const MAX_HISTORY = 10;
const PRESET_TARGETS = ["cloudflare.com", "github.com", "stripe.com"];

const DEFAULT_PIPELINE_STEPS = [
  { id: "dns_ssrf", label: "RESOLVING TARGET & VERIFYING NETWORK BOUNDARY", status: "waiting", latencyMs: null },
  { id: "transport", label: "CHECKING HTTPS, TLS 1.3 PQC & HTTP/3 ALT-SVC", status: "waiting", latencyMs: null },
  { id: "headers", label: "ANALYZING HEADERS, CORS, COOKIES & FINGERPRINT", status: "waiting", latencyMs: null },
  { id: "content", label: "INSPECTING HTML, SUPPLY CHAIN & JS BUNDLE SECRETS", status: "waiting", latencyMs: null },
  { id: "exposure", label: "PROBING SECURITY.TXT, API SPECS & DOTFILES", status: "waiting", latencyMs: null },
  { id: "email", label: "VERIFYING MX, SPF, DMARC, DKIM & SPOOFING MATRIX", status: "waiting", latencyMs: null },
  { id: "dns_sec", label: "INSPECTING DNSSEC, CAA, TAKEOVER, ASN & CT LOGS", status: "waiting", latencyMs: null },
];

const CATEGORY_TABS = [
  { id: "all", label: "ALL" },
  { id: "transport", label: "TRANSPORT" },
  { id: "browser_defense", label: "BROWSER" },
  { id: "email_auth", label: "EMAIL" },
  { id: "dns_security", label: "DNS" },
  { id: "exposure", label: "EXPOSURE" },
];

const SEVERITY_FILTERS = [
  { id: "all", label: "ALL" },
  { id: "critical", label: "CRITICAL" },
  { id: "warning", label: "WARNING" },
  { id: "info", label: "SECURE" },
];

function getInitialSharedDomain() {
  try {
    return new URLSearchParams(window.location.search).get("domain") || "";
  } catch {
    return "";
  }
}

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveToHistory(result) {
  try {
    const existing = loadHistory().filter((item) => item.domain !== result.domain);
    const updated = [result, ...existing].slice(0, MAX_HISTORY);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
    return updated;
  } catch {
    return [];
  }
}

function loadQuota() {
  const fallback = { remaining: 5, limit: 5, resetAt: null };
  try {
    const raw = localStorage.getItem(QUOTA_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    if (parsed.resetAt && Date.now() > parsed.resetAt * 1000) {
      return fallback;
    }
    return {
      remaining:
        typeof parsed.remaining === "number" ? parsed.remaining : fallback.remaining,
      limit: typeof parsed.limit === "number" ? parsed.limit : fallback.limit,
      resetAt: parsed.resetAt || null,
    };
  } catch {
    return fallback;
  }
}

function saveQuota(quota) {
  try {
    localStorage.setItem(QUOTA_KEY, JSON.stringify(quota));
  } catch {
    // ignore storage failures
  }
}

function formatResetTooltip(resetAt) {
  if (!resetAt) return "Rolling 24h uncached scan quota (cached scans are free)";
  const diffSec = Math.max(0, Math.floor(resetAt - Date.now() / 1000));
  const hrs = Math.floor(diffSec / 3600);
  const mins = Math.floor((diffSec % 3600) / 60);
  return `Quota resets in ~${hrs}h ${mins}m (cached scans do not consume quota)`;
}

function App() {
  const initialSharedDomain = getInitialSharedDomain();
  const [domain, setDomain] = useState(initialSharedDomain);
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [rateLimitBanner, setRateLimitBanner] = useState(null);
  const [pipelineSteps, setPipelineSteps] = useState(DEFAULT_PIPELINE_STEPS);

  const [engineStatus, setEngineStatus] = useState("waking");
  const [quota, setQuota] = useState(() => loadQuota());

  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);

  const [activeTab, setActiveTab] = useState("findings");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [complianceFilter, setComplianceFilter] = useState(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedTelemetry, setExpandedTelemetry] = useState({});
  const [activeStackTab, setActiveStackTab] = useState({});
  const [copiedId, setCopiedId] = useState(null);
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  const [history, setHistory] = useState(() => loadHistory());
  const [compareSelection, setCompareSelection] = useState([]);
  const [compareMode, setCompareMode] = useState(false);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [badgeModalOpen, setBadgeModalOpen] = useState(false);
  const [ciModalOpen, setCiModalOpen] = useState(false);
  const [verifyModalOpen, setVerifyModalOpen] = useState(false);

  const abortControllerRef = useRef(null);
  const scanStartRef = useRef(0);

  // Global Ctrl+K / Cmd+K shortcut for Command Palette
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Silent cold-start /health wake-up ping
  useEffect(() => {
    let active = true;
    fetch(`${API_URL}/health`)
      .then((res) => {
        if (!active) return;
        setEngineStatus(res.ok ? "online" : "offline");
      })
      .catch(() => {
        if (active) setEngineStatus("offline");
      });
    return () => {
      active = false;
    };
  }, []);

  // Countdown timer for 429 Retry-After banner
  useEffect(() => {
    if (!rateLimitBanner || rateLimitBanner.retryAfter <= 0) return undefined;
    const id = setInterval(() => {
      setRateLimitBanner((prev) => {
        if (!prev) return null;
        if (prev.retryAfter <= 1) return null;
        return { ...prev, retryAfter: prev.retryAfter - 1 };
      });
    }, 1000);
    return () => clearInterval(id);
  }, [rateLimitBanner]);

  const syncUrlDomain = (targetDomain) => {
    const url = new URL(window.location.href);
    if (targetDomain) {
      url.searchParams.set("domain", targetDomain);
    } else {
      url.searchParams.delete("domain");
    }
    window.history.replaceState({}, "", url.toString());
  };

  const syncQuotaFromHeaders = (headers) => {
    const remRaw = headers.get("X-RateLimit-Remaining");
    const limRaw = headers.get("X-RateLimit-Limit");
    const resetRaw = headers.get("X-RateLimit-Reset");
    if (remRaw === null && limRaw === null) return;

    setQuota((prev) => {
      const next = {
        remaining: remRaw !== null ? Number(remRaw) : prev.remaining,
        limit: limRaw !== null ? Number(limRaw) : prev.limit,
        resetAt: resetRaw !== null ? Number(resetRaw) : prev.resetAt,
      };
      saveQuota(next);
      return next;
    });
  };

  const finalizeResult = (data) => {
    setScanResult(data);
    setEngineStatus("online");
    setRateLimitBanner(null);
    setCompareMode(false);
    setActiveTab("findings");
    setCategoryFilter("all");
    setSeverityFilter("all");
    setComplianceFilter(null);
    setSearchQuery("");
    setExpandedTelemetry({});
    syncUrlDomain(data.domain);
    const nextHistory = saveToHistory(data);
    if (nextHistory.length) {
      setHistory(nextHistory);
    }
  };

  const handleHttpError = async (response) => {
    syncQuotaFromHeaders(response.headers);
    let detail = "SCAN FAILED";
    try {
      const errBody = await response.json();
      detail =
        typeof errBody.detail === "string"
          ? errBody.detail
          : errBody.detail?.[0]?.msg || detail;
    } catch {
      // ignore non-json error body
    }

    if (response.status === 429) {
      const retryRaw = Number(response.headers.get("Retry-After") || 60);
      setRateLimitBanner({
        retryAfter: Number.isFinite(retryRaw) && retryRaw > 0 ? retryRaw : 60,
        message: detail,
      });
      throw new Error(detail);
    }

    throw new Error(detail);
  };

  const fallbackPostScan = async (targetDomain, refresh, tokenToSend, signal) => {
    const response = await fetch(`${API_URL}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal,
      body: JSON.stringify({
        domain: targetDomain,
        refresh,
        turnstile_token: tokenToSend || null,
      }),
    });

    if (!response.ok) {
      await handleHttpError(response);
    }

    syncQuotaFromHeaders(response.headers);
    const data = await response.json();
    finalizeResult(data);
  };

  const streamScanViaFetch = async (
    targetDomain,
    refresh,
    tokenToSend,
    signal
  ) => {
    const params = new URLSearchParams({
      domain: targetDomain,
      refresh: refresh ? "true" : "false",
    });
    if (tokenToSend) {
      params.set("token", tokenToSend);
    }

    const response = await fetch(`${API_URL}/api/scans/stream?${params.toString()}`, {
      method: "GET",
      signal,
    });

    if (!response.ok) {
      await handleHttpError(response);
    }

    syncQuotaFromHeaders(response.headers);

    if (!response.body) {
      throw new Error("STREAM_FALLBACK");
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let completed = false;

    const processEventBlock = (block) => {
      const lines = block.split(/\r?\n/);
      let eventType = "message";
      const dataLines = [];

      for (const line of lines) {
        if (line.startsWith("event:")) {
          eventType = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }

      if (!dataLines.length) return;
      const payload = JSON.parse(dataLines.join("\n"));

      if (eventType === "init" && Array.isArray(payload.steps)) {
        setPipelineSteps(
          payload.steps.map((s) => ({ ...s, status: "waiting", latencyMs: null }))
        );
      } else if (eventType === "step") {
        const elapsed = Math.round(performance.now() - scanStartRef.current);
        setPipelineSteps((prev) =>
          prev.map((step) =>
            step.id === payload.id
              ? {
                  ...step,
                  status: payload.status,
                  latencyMs:
                    payload.status === "completed" ? elapsed : step.latencyMs,
                }
              : step
          )
        );
      } else if (eventType === "complete") {
        completed = true;
        finalizeResult(payload);
      } else if (eventType === "scan_error") {
        throw new Error(payload.message || "SCAN FAILED");
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const parts = buffer.split(/\r?\n\r?\n/);
      buffer = parts.pop() || "";

      for (const part of parts) {
        if (part.trim()) {
          processEventBlock(part);
        }
      }
    }

    if (buffer.trim()) {
      processEventBlock(buffer);
    }

    if (!completed) {
      throw new Error("STREAM_FALLBACK");
    }
  };

  const runDomainScan = async (rawTarget, refresh = false) => {
    const clean = rawTarget.trim();
    if (!clean) {
      setError("TARGET DOMAIN REQUIRED");
      return;
    }

    if (TURNSTILE_SITE_KEY && !turnstileToken) {
      setError("PLEASE COMPLETE THE TURNSTILE VERIFICATION FIRST");
      return;
    }

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;
    scanStartRef.current = performance.now();

    const tokenForRun = turnstileToken;
    setLoading(true);
    setError("");
    setRateLimitBanner(null);
    setScanResult(null);
    setCompareMode(false);
    setPipelineSteps(
      DEFAULT_PIPELINE_STEPS.map((s) => ({
        ...s,
        status: "waiting",
        latencyMs: null,
      }))
    );

    try {
      try {
        await streamScanViaFetch(clean, refresh, tokenForRun, controller.signal);
      } catch (streamErr) {
        if (streamErr.message === "STREAM_FALLBACK") {
          await fallbackPostScan(clean, refresh, tokenForRun, controller.signal);
        } else {
          throw streamErr;
        }
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        setError(
          err.message?.toUpperCase() || "COULD NOT CONNECT TO SECURITY ENGINE"
        );
      }
    } finally {
      setLoading(false);
      if (TURNSTILE_SITE_KEY) {
        setTurnstileToken("");
        setTurnstileResetKey((k) => k + 1);
      }
    }
  };

  useEffect(() => {
    let timerId;
    if (initialSharedDomain && !TURNSTILE_SITE_KEY) {
      timerId = setTimeout(() => {
        runDomainScan(initialSharedDomain, false);
      }, 0);
    }
    return () => {
      if (timerId) clearTimeout(timerId);
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleScan = (event) => {
    event.preventDefault();
    runDomainScan(domain, false);
  };

  const getSeverityLabel = (finding) => {
    if (finding.status) return finding.status;
    if (finding.severity === "critical") return "CRITICAL";
    if (finding.severity === "warning") return "WARNING";
    return "SECURE";
  };

  const getSeveritySymbol = (severity) => {
    if (severity === "critical") return "✕";
    if (severity === "warning") return "▲";
    return "●";
  };

  const getScoreStatus = (score) => {
    if (score >= 90) return "SECURE POSTURE";
    if (score >= 70) return "MODERATE RISK";
    if (score >= 40) return "ELEVATED RISK";
    return "HIGH RISK";
  };

  const resetScan = () => {
    setScanResult(null);
    setCompareMode(false);
    setError("");
    setRateLimitBanner(null);
    setDomain("");
    syncUrlDomain("");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const toggleTelemetry = (key) => {
    setExpandedTelemetry((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const copySnippet = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(key);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const copyShareLink = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // ignore
    }
  };

  const copySignatureHash = async () => {
    const hash = scanResult?.verification?.payload_sha256;
    if (!hash) return;
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // ignore
    }
  };

  const toggleCompareDomain = (item) => {
    setCompareSelection((prev) => {
      const exists = prev.some((p) => p.domain === item.domain);
      if (exists) {
        return prev.filter((p) => p.domain !== item.domain);
      }
      if (prev.length >= 2) {
        return [prev[1], item];
      }
      return [...prev, item];
    });
  };

  const clearHistory = () => {
    localStorage.removeItem(HISTORY_KEY);
    setHistory([]);
    setCompareSelection([]);
    setCompareMode(false);
  };

  const completedCount = pipelineSteps.filter(
    (s) => s.status === "completed"
  ).length;
  const progressPct = Math.round(
    (completedCount / Math.max(1, pipelineSteps.length)) * 100
  );

  const filteredFindings = useMemo(() => {
    if (!scanResult?.findings) return [];
    const q = searchQuery.trim().toLowerCase();
    const fwControls = complianceFilter
      ? scanResult.compliance_summary?.[complianceFilter]?.controls || []
      : [];
    return scanResult.findings.filter((f) => {
      if (categoryFilter !== "all" && f.category !== categoryFilter) {
        return false;
      }
      if (severityFilter !== "all" && f.severity !== severityFilter) {
        return false;
      }
      if (fwControls.length) {
        const fControls = f.compliance || [];
        if (!fControls.some((c) => fwControls.includes(c))) {
          return false;
        }
      }
      if (q) {
        const hay = `${f.title} ${f.summary} ${
          f.recommendation || f.remediation || ""
        }`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scanResult, categoryFilter, severityFilter, complianceFilter, searchQuery]);

  const executiveSummary = useMemo(
    () => buildExecutiveSummary(scanResult),
    [scanResult]
  );

  const redirectWaterfall = useMemo(
    () => buildRedirectWaterfall(scanResult),
    [scanResult]
  );

  const showWaterfall =
    redirectWaterfall.length > 0 &&
    (categoryFilter === "all" || categoryFilter === "transport");

  const attackChainsCount = scanResult?.attack_chains?.length || 0;

  return (
    <div className="app">
      <div className="grid-background"></div>
      <div className="noise"></div>

      {/* TOP TELEMETRY RAIL */}
      <header className="navbar">
        <div className="nav-inner">
          <div
            className="brand"
            onClick={resetScan}
            style={{ cursor: "pointer" }}
          >
            <div className="brand-mark">
              <span></span>
              <span></span>
              <span></span>
            </div>

            <div>
              <div className="logo">
                SEC<span>//</span>SCAN <small className="ver-tag">v4.0</small>
              </div>
              <div className="logo-subtitle">
                CYBER-DIAGNOSTIC COMMAND CENTER
              </div>
            </div>
          </div>

          <div className="header-telemetry">
            <button
              type="button"
              className="telemetry-pill cmd-trigger no-print"
              onClick={() => setPaletteOpen(true)}
              title="Open Command Palette (Ctrl+K / Cmd+K)"
            >
              <span>[ ⌘K ]</span>
            </button>

            <div className={`telemetry-pill status-${engineStatus}`}>
              <span className="status-pulse"></span>
              <span>
                ENGINE:{" "}
                {engineStatus === "online"
                  ? "ONLINE"
                  : engineStatus === "waking"
                  ? "WAKING..."
                  : "STANDBY"}
              </span>
            </div>

            <div
              className="telemetry-pill quota-pill"
              title={formatResetTooltip(quota.resetAt)}
            >
              <span>
                QUOTA: {quota.remaining}/{quota.limit} SCANS LEFT
              </span>
            </div>

            <button
              type="button"
              className="telemetry-pill cmd-trigger no-print"
              onClick={() => setVerifyModalOpen(true)}
              title="Verify Ed25519 Signed JSON Report"
            >
              <span>✓ VERIFY REPORT</span>
            </button>
          </div>
        </div>
      </header>

      <main>
        {/* HERO COMMAND BAR */}
        {!scanResult && !loading && !compareMode && (
          <section className="hero">
            <div className="section-id">
              <span>[ 01 ]</span>
              TARGET RECONNAISSANCE &amp; DIAGNOSTICS
            </div>

            <div className="hero-grid">
              <div className="hero-content">
                <div className="technical-line"></div>

                <h1>
                  WEBSITE SECURITY
                  <span>COMMAND CENTER</span>
                </h1>

                <p className="hero-description">
                  Zero-TOCTOU passive diagnostics across TLS 1.3 PQC readiness,
                  HTTP/3, CORS, email spoofing matrices, third-party supply-chain
                  ASNs, JS bundle secrets, and Ed25519-signed audit proofs.
                </p>

                <div className="capabilities">
                  <div className="capability">
                    <span>01</span>
                    TRANSPORT, PQC &amp; HTTP/3
                  </div>
                  <div className="capability">
                    <span>02</span>
                    ATTACK-CHAIN CORRELATION
                  </div>
                  <div className="capability">
                    <span>03</span>
                    SUPPLY-CHAIN BLAST RADIUS
                  </div>
                  <div className="capability">
                    <span>04</span>
                    ED25519 SIGNED AUDIT PROOFS
                  </div>
                </div>
              </div>

              {/* TARGET PANEL */}
              <div className="target-panel">
                <div className="panel-corner top-left"></div>
                <div className="panel-corner top-right"></div>
                <div className="panel-corner bottom-left"></div>
                <div className="panel-corner bottom-right"></div>

                <div className="panel-header">
                  <span>TARGET CONFIGURATION</span>
                  <span className="panel-id">SYS-04</span>
                </div>

                <form onSubmit={handleScan}>
                  <label>TARGET DOMAIN</label>

                  <div className="input-wrapper">
                    <span className="input-prefix">&gt;</span>
                    <input
                      type="text"
                      placeholder="example.com"
                      value={domain}
                      onChange={(event) => setDomain(event.target.value)}
                    />
                  </div>

                  <div className="preset-row">
                    <span>QUICK PRESETS:</span>
                    {PRESET_TARGETS.map((preset) => (
                      <button
                        type="button"
                        key={preset}
                        className="preset-chip"
                        onClick={() => setDomain(preset)}
                      >
                        {preset}
                      </button>
                    ))}
                  </div>

                  <TurnstileWidget
                    siteKey={TURNSTILE_SITE_KEY}
                    resetKey={turnstileResetKey}
                    onVerify={(tok) => {
                      setTurnstileToken(tok);
                      setError("");
                    }}
                    onExpire={() => setTurnstileToken("")}
                    onError={() => {
                      setTurnstileToken("");
                      setError("TURNSTILE CHECK FAILED—PLEASE RETRY");
                    }}
                  />

                  <button
                    type="submit"
                    className="scan-button"
                    disabled={Boolean(TURNSTILE_SITE_KEY && !turnstileToken)}
                  >
                    <span>INITIATE SCAN</span>
                    <span className="button-arrow">→</span>
                  </button>
                </form>

                {rateLimitBanner && (
                  <div className="rate-limit-banner">
                    <strong>
                      RATE LIMIT REACHED // RETRY IN {rateLimitBanner.retryAfter}s
                    </strong>
                    <span>
                      Cached domain lookups remain free—select a recent target
                      below or wait for cooldown.
                    </span>
                  </div>
                )}

                {error && !rateLimitBanner && (
                  <div className="error-message">
                    <span>!</span>
                    {error}
                  </div>
                )}

                <div className="panel-footer">
                  <span>SOCKET-PINNED SSRF GUARD</span>
                  <span>PASSIVE PUBLIC DATA ONLY</span>
                </div>
              </div>
            </div>

            {/* RECENT SCANS & COMPARE */}
            {history.length > 0 && (
              <div className="history-panel">
                <div className="history-header">
                  <div className="section-id" style={{ marginBottom: 0 }}>
                    <span>[ 02 ]</span>
                    RECENT TARGETS ({history.length})
                  </div>

                  <div className="history-actions">
                    {compareSelection.length === 2 && (
                      <button
                        type="button"
                        className="action-btn accent"
                        onClick={() => setCompareMode(true)}
                      >
                        COMPARE SELECTED (2) →
                      </button>
                    )}
                    <button
                      type="button"
                      className="action-btn"
                      onClick={clearHistory}
                    >
                      CLEAR HISTORY
                    </button>
                  </div>
                </div>

                <div className="history-grid">
                  {history.map((item) => {
                    const isSelected = compareSelection.some(
                      (c) => c.domain === item.domain
                    );
                    return (
                      <div
                        className={`history-card ${isSelected ? "selected" : ""}`}
                        key={item.domain}
                      >
                        <div
                          className="history-card-main"
                          onClick={() => {
                            setDomain(item.domain);
                            finalizeResult(item);
                          }}
                        >
                          <div className="history-domain">{item.domain}</div>
                          <div className="history-meta">
                            <span>
                              {getLetterGrade(item.score)} · {item.score}/100
                            </span>
                            <span>
                              {item.summary?.critical ?? 0}C /{" "}
                              {item.summary?.warnings ?? 0}W
                            </span>
                          </div>
                        </div>

                        <button
                          type="button"
                          className={`compare-toggle ${isSelected ? "active" : ""}`}
                          onClick={() => toggleCompareDomain(item)}
                        >
                          {isSelected ? "SELECTED ✓" : "+ COMPARE"}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="hero-footer">
              <div>
                <span className="footer-marker">●</span>
                ZERO-TOCTOU IP PINNING
              </div>
              <div>
                <span className="footer-marker">●</span>
                LIVE SSE TELEMETRY STREAM
              </div>
              <div>
                <span className="footer-marker">●</span>
                ED25519 CRYPTOGRAPHIC PROOFS
              </div>
            </div>
          </section>
        )}

        {/* LOADING TERMINAL DRAWER */}
        {loading && (
          <section className="loading-section">
            <div className="scan-console">
              <div className="console-header">
                <div>
                  <span className="console-id">SCAN_PROCESS</span>
                  <span className="console-divider">//</span>
                  <span>ACTIVE</span>
                </div>

                <div className="live-indicator">
                  <span></span>
                  LIVE STREAM
                </div>
              </div>

              <div className="console-target">
                <span>TARGET</span>
                <strong>{domain}</strong>
              </div>

              <div className="scan-steps">
                <div className="initializing">
                  &gt; EXECUTING CONCURRENT SECURITY DIAGNOSTICS
                </div>

                {pipelineSteps.map((step) => {
                  const isCompleted = step.status === "completed";
                  const isActive = step.status === "active";

                  return (
                    <div
                      className={`scan-step ${isCompleted ? "completed" : ""} ${
                        isActive ? "active" : ""
                      }`}
                      key={step.id}
                    >
                      <div className="step-indicator">
                        {isCompleted ? "✓" : isActive ? "●" : "○"}
                      </div>

                      <span>{step.label}</span>

                      <span className="step-status">
                        {isCompleted
                          ? step.latencyMs != null
                            ? `${step.latencyMs}ms`
                            : "COMPLETE"
                          : isActive
                          ? "SCANNING"
                          : "WAITING"}
                      </span>
                    </div>
                  );
                })}
              </div>

              <div className="scan-progress">
                <div className="progress-header">
                  <span>SCAN PROGRESS</span>
                  <span>{progressPct}%</span>
                </div>

                <div className="progress-bar">
                  <div
                    className="progress-fill"
                    style={{ width: `${progressPct}%` }}
                  ></div>
                </div>
              </div>

              <div className="console-footer">
                &gt; SECURITY ENGINE STREAMING TELEMETRY...
              </div>
            </div>
          </section>
        )}

        {/* COMPARE MODE */}
        {compareMode && compareSelection.length === 2 && (
          <CompareView
            items={compareSelection}
            onBack={() => setCompareMode(false)}
            onOpenReport={(item) => finalizeResult(item)}
          />
        )}

        {/* RESULTS */}
        {scanResult && !loading && !compareMode && (
          <section className="results">
            {/* RESULTS HEADER & ACTION BAR */}
            <div className="results-top">
              <div>
                <div className="section-id">
                  <span>[ 02 ]</span>
                  SECURITY ASSESSMENT
                </div>

                <h2>
                  ASSESSMENT
                  <span>COMPLETE</span>
                </h2>

                <p className="result-domain">
                  TARGET // {scanResult.domain}
                  {scanResult.meta?.cached ? " (CACHED)" : ""}
                  {scanResult.meta?.duration_ms
                    ? ` · ${scanResult.meta.duration_ms}ms`
                    : ""}
                </p>
              </div>

              <div className="results-actions no-print">
                {!TURNSTILE_SITE_KEY && (
                  <button
                    type="button"
                    className="action-btn"
                    onClick={() => runDomainScan(scanResult.domain, true)}
                  >
                    ↻ RESCAN
                  </button>
                )}
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => setBadgeModalOpen(true)}
                >
                  &lt;/&gt; BADGE
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => setCiModalOpen(true)}
                >
                  ⚙ CI/CD GATE
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => downloadHardeningPack(scanResult)}
                >
                  ⬇ HARDENING PACK
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={copyShareLink}
                >
                  {copiedLink ? "LINK COPIED ✓" : "COPY LINK"}
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => downloadJsonReport(scanResult)}
                >
                  JSON
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => downloadMarkdownReport(scanResult)}
                >
                  MARKDOWN
                </button>
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => window.print()}
                >
                  PRINT / PDF
                </button>
                <button className="new-scan-button" onClick={resetScan}>
                  NEW SCAN →
                </button>
              </div>
            </div>

            {rateLimitBanner && (
              <div className="rate-limit-banner" style={{ marginBottom: 22 }}>
                <strong>
                  RATE LIMIT REACHED // RETRY IN {rateLimitBanner.retryAfter}s
                </strong>
                <span>
                  Cached domain lookups remain free—wait for the cooldown before
                  running an uncached scan.
                </span>
              </div>
            )}

            {scanResult.drift?.new_regressions?.length > 0 && (
              <div className="regression-banner">
                <strong>
                  REGRESSION ALERT // {scanResult.drift.new_regressions.length} NEW
                  ISSUE(S) SINCE LAST SCAN
                </strong>
                <span>
                  New regressions:{" "}
                  {scanResult.drift.new_regressions.join(", ").toUpperCase()}
                  {scanResult.drift.resolved_findings?.length > 0
                    ? ` · Resolved: ${scanResult.drift.resolved_findings
                        .join(", ")
                        .toUpperCase()}`
                    : ""}
                </span>
              </div>
            )}

            {/* 3-COLUMN BENTO EXECUTIVE POSTURE DASHBOARD */}
            <div className="bento-grid">
              {/* CARD A: SCORE, GRADE & DRIFT */}
              <div className="tactical-panel bento-card">
                <div className="panel-header">
                  <span>SCORE, GRADE &amp; DRIFT</span>
                  <span className="panel-id">SCORE-01</span>
                </div>

                <div className="score-display score-with-grade">
                  <div>
                    <div className="score-number-row">
                      <div className="score-number">
                        {scanResult.score}
                        <span>/100</span>
                      </div>

                      {scanResult.drift?.previous_score !== null &&
                        scanResult.drift?.previous_score !== undefined && (
                          <span
                            className={`delta-badge ${
                              scanResult.drift.score_delta >= 0
                                ? "delta-up"
                                : "delta-down"
                            }`}
                          >
                            {scanResult.drift.score_delta >= 0
                              ? `+${scanResult.drift.score_delta}`
                              : scanResult.drift.score_delta}{" "}
                            PTS
                          </span>
                        )}
                    </div>

                    <div className="score-status">
                      <span className="status-square"></span>
                      {getScoreStatus(scanResult.score)}
                    </div>
                  </div>

                  <div className="grade-spark-col">
                    {(() => {
                      const grade = getLetterGrade(scanResult.score);
                      return (
                        <div className={`grade-badge ${getGradeTone(grade)}`}>
                          <span>GRADE</span>
                          <strong>{grade}</strong>
                        </div>
                      );
                    })()}
                    <DriftSparkline sparkline={scanResult.drift?.sparkline} />
                  </div>
                </div>

                <div className="score-meter">
                  <div className="meter-track">
                    <div
                      className="meter-fill"
                      style={{ width: `${scanResult.score}%` }}
                    ></div>
                  </div>
                  <div className="meter-labels">
                    <span>0</span>
                    <span>25</span>
                    <span>50</span>
                    <span>75</span>
                    <span>100</span>
                  </div>
                </div>

                {executiveSummary && (
                  <div className="executive-summary">
                    <span className="data-label">EXECUTIVE SUMMARY</span>
                    <p>{executiveSummary}</p>
                  </div>
                )}
              </div>

              {/* CARD B: INFRASTRUCTURE & CRYPTO POSTURE */}
              <div className="tactical-panel bento-card">
                <div className="panel-header">
                  <span>INFRASTRUCTURE &amp; CRYPTO</span>
                  <span className="panel-id">INFRA-02</span>
                </div>

                <div className="infra-rows">
                  <div className="infra-row">
                    <span>ORIGIN IP</span>
                    <strong>
                      {scanResult.meta?.ipv4?.[0] ||
                        scanResult.meta?.ipv6?.[0] ||
                        "N/A"}
                    </strong>
                  </div>
                  <div className="infra-row">
                    <span>ASN / PROVIDER</span>
                    <strong>
                      {scanResult.meta?.asn
                        ? `AS${scanResult.meta.asn} · ${
                            scanResult.meta.asn_org || "Unknown"
                          }`
                        : "UNAVAILABLE"}
                    </strong>
                  </div>
                  <div className="infra-row">
                    <span>EDGE / STACK</span>
                    <strong>
                      {[
                        ...(scanResult.meta?.cdn_waf || []),
                        ...(scanResult.meta?.frameworks || []),
                      ].join(", ") || "DIRECT ORIGIN"}
                    </strong>
                  </div>
                  <div className="infra-row">
                    <span>TLS / EXPIRY</span>
                    <strong>
                      {scanResult.meta?.tls_version || "N/A"}
                      {scanResult.meta?.domain_days_until_expiry != null
                        ? ` · REG ${scanResult.meta.domain_days_until_expiry}D`
                        : ""}
                    </strong>
                  </div>
                </div>

                <div className="crypto-pills">
                  <span
                    className={`crypto-pill ${
                      scanResult.meta?.pqc_ready ? "pill-ok" : "pill-muted"
                    }`}
                  >
                    {scanResult.meta?.pqc_ready
                      ? `PQC READY (${scanResult.meta.pqc_group || "MLKEM"})`
                      : "CLASSICAL ONLY"}
                  </span>

                  <span
                    className={`crypto-pill ${
                      scanResult.meta?.http3_supported ? "pill-ok" : "pill-muted"
                    }`}
                  >
                    {scanResult.meta?.http3_supported ? "HTTP/3 QUIC" : "HTTP/2"}
                  </span>

                  {scanResult.verification?.payload_sha256 && (
                    <button
                      type="button"
                      className="crypto-pill pill-ok clickable"
                      onClick={copySignatureHash}
                      title={`Ed25519 SHA-256: ${scanResult.verification.payload_sha256}`}
                    >
                      {copiedHash ? "HASH COPIED ✓" : "SIGNED PROOF ✓"}
                    </button>
                  )}
                </div>
              </div>

              {/* CARD C: THREAT COUNTERS & COMPLIANCE READINESS */}
              <div className="tactical-panel bento-card">
                <div className="panel-header">
                  <span>THREATS &amp; COMPLIANCE</span>
                  <span className="panel-id">COMP-03</span>
                </div>

                <div className="bento-counters">
                  <div className="bento-counter critical-item">
                    <span className="summary-number">
                      {String(scanResult.summary.critical).padStart(2, "0")}
                    </span>
                    <span className="summary-label">CRITICAL</span>
                  </div>
                  <div className="bento-counter warning-item">
                    <span className="summary-number">
                      {String(scanResult.summary.warnings).padStart(2, "0")}
                    </span>
                    <span className="summary-label">WARNINGS</span>
                  </div>
                  <div className="bento-counter passed-item">
                    <span className="summary-number">
                      {String(scanResult.summary.passed).padStart(2, "0")}
                    </span>
                    <span className="summary-label">SECURE</span>
                  </div>
                  <div className="bento-counter muted-item">
                    <span className="summary-number">
                      {String(scanResult.summary.not_checked ?? 0).padStart(
                        2,
                        "0"
                      )}
                    </span>
                    <span className="summary-label">INFO</span>
                  </div>
                </div>

                <ComplianceStrip
                  complianceSummary={scanResult.compliance_summary}
                  activeFramework={complianceFilter}
                  onSelectFramework={(fw) => {
                    setComplianceFilter(fw);
                    setActiveTab("findings");
                  }}
                />
              </div>
            </div>

            {/* SEGMENTED VIEW SWITCHER */}
            <div className="view-switcher no-print">
              <button
                type="button"
                className={`switch-tab ${activeTab === "findings" ? "active" : ""}`}
                onClick={() => setActiveTab("findings")}
              >
                [ FINDINGS ({scanResult.findings.length}) ]
              </button>
              <button
                type="button"
                className={`switch-tab ${activeTab === "chains" ? "active" : ""}`}
                onClick={() => setActiveTab("chains")}
              >
                [ ATTACK CHAINS ({attackChainsCount}) ]
              </button>
              <button
                type="button"
                className={`switch-tab ${activeTab === "topology" ? "active" : ""}`}
                onClick={() => setActiveTab("topology")}
              >
                [ TOPOLOGY &amp; SUPPLY CHAIN ]
              </button>
              {history.length >= 2 && (
                <button
                  type="button"
                  className="switch-tab"
                  onClick={() => {
                    const second =
                      history.find((h) => h.domain !== scanResult.domain) ||
                      history[1];
                    setCompareSelection([scanResult, second]);
                    setCompareMode(true);
                  }}
                >
                  [ COMPARE DIFF ]
                </button>
              )}
            </div>

            {/* TAB 2: COMPOUND ATTACK CHAINS */}
            {activeTab === "chains" && (
              <AttackChainsView
                chains={scanResult.attack_chains}
                findings={scanResult.findings}
                onJumpToFinding={(fid) => {
                  setActiveTab("findings");
                  setCategoryFilter("all");
                  setSeverityFilter("all");
                  setComplianceFilter(null);
                  setSearchQuery(fid);
                }}
              />
            )}

            {/* TAB 3: ATTACK SURFACE TOPOLOGY & SUPPLY CHAIN */}
            {activeTab === "topology" && (
              <div>
                <AttackSurfaceMap scanResult={scanResult} defaultOpen={true} />
                <SupplyChainPanel supplyChain={scanResult.supply_chain} />
              </div>
            )}

            {/* TAB 1: FINDINGS EXPLORER */}
            {activeTab === "findings" && (
              <>
                {scanResult.categories && (
                  <div className="category-grid" style={{ marginTop: 0 }}>
                    {Object.entries(scanResult.categories).map(([key, cat]) => (
                      <button
                        type="button"
                        key={key}
                        className={`category-card ${
                          categoryFilter === key ? "active" : ""
                        }`}
                        onClick={() =>
                          setCategoryFilter((prev) =>
                            prev === key ? "all" : key
                          )
                        }
                      >
                        <div className="cat-top">
                          <span>{cat.label}</span>
                          <strong>
                            {cat.score !== null ? `${cat.score}%` : "INFO"}
                          </strong>
                        </div>
                        <div className="cat-bar">
                          <div
                            className="cat-bar-fill"
                            style={{
                              width: `${cat.score !== null ? cat.score : 100}%`,
                            }}
                          ></div>
                        </div>
                        <div className="cat-counts">
                          <span>{cat.critical} CRIT</span>
                          <span>{cat.warnings} WARN</span>
                          <span>{cat.passed} PASS</span>
                        </div>
                      </button>
                    ))}
                  </div>
                )}

                {showWaterfall && (
                  <div className="waterfall-panel">
                    <div
                      className="panel-header"
                      style={{ marginBottom: 14, paddingBottom: 12 }}
                    >
                      <span>TRANSPORT REDIRECT WATERFALL</span>
                      <span className="panel-id">HTTP → HTTPS</span>
                    </div>

                    <div className="waterfall-chain">
                      {redirectWaterfall.map((hop, idx) => (
                        <div
                          className="waterfall-step"
                          key={`${hop.url}-${idx}`}
                        >
                          <div className={`waterfall-node ${hop.tone}`}>
                            <span className="hop-url">{hop.url}</span>
                            <span className={`hop-badge ${hop.tone}`}>
                              [{hop.statusCode}
                              {hop.latencyMs !== null
                                ? ` • ${hop.latencyMs}ms`
                                : ""}
                              ]
                            </span>
                          </div>
                          {idx < redirectWaterfall.length - 1 && (
                            <span className="waterfall-arrow">➔</span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="findings-section-header">
                  <div>
                    <div className="section-id">
                      <span>[ 03 ]</span>
                      ANALYSIS RESULTS
                    </div>
                    <h2>SECURITY FINDINGS</h2>
                  </div>

                  <div className="findings-count">
                    <span>
                      {String(filteredFindings.length).padStart(2, "0")}
                    </span>
                    DISPLAYED / {scanResult.findings.length} TOTAL
                  </div>
                </div>

                {/* FILTER BAR */}
                <div className="filter-bar no-print">
                  <div className="filter-pills">
                    {CATEGORY_TABS.map((tab) => (
                      <button
                        type="button"
                        key={tab.id}
                        className={`filter-pill ${
                          categoryFilter === tab.id ? "active" : ""
                        }`}
                        onClick={() => setCategoryFilter(tab.id)}
                      >
                        {tab.label}
                      </button>
                    ))}
                  </div>

                  <div className="filter-right">
                    <div className="filter-pills">
                      {SEVERITY_FILTERS.map((sev) => (
                        <button
                          type="button"
                          key={sev.id}
                          className={`filter-pill sev-${sev.id} ${
                            severityFilter === sev.id ? "active" : ""
                          }`}
                          onClick={() => setSeverityFilter(sev.id)}
                        >
                          {sev.label}
                        </button>
                      ))}
                    </div>

                    <input
                      type="text"
                      className="filter-search"
                      placeholder="FILTER FINDINGS..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                    />
                  </div>
                </div>

                {/* FINDINGS */}
                <div className="findings-list">
                  {filteredFindings.length === 0 && (
                    <div className="empty-filter-state">
                      NO FINDINGS MATCH CURRENT FILTER CRITERIA.
                    </div>
                  )}

                  {filteredFindings.map((finding, index) => {
                    const fKey = `${finding.id || finding.title}-${index}`;
                    const isExpanded = !!expandedTelemetry[fKey];
                    const presets = getRemediationPresets(finding);
                    const selectedStackId =
                      activeStackTab[fKey] || presets[0]?.id || "default";
                    const activePreset =
                      presets.find((p) => p.id === selectedStackId) || presets[0];
                    const telemetryObj =
                      finding.raw_telemetry || finding.evidence;

                    return (
                      <article
                        className={`finding-card ${finding.severity}`}
                        key={fKey}
                      >
                        <div className="finding-index">
                          {String(index + 1).padStart(2, "0")}
                        </div>

                        <div className="finding-main">
                          <div className="finding-top">
                            <div className="finding-title">
                              <span
                                className={`severity-symbol ${finding.severity}`}
                              >
                                {getSeveritySymbol(finding.severity)}
                              </span>

                              <div>
                                <h3>{finding.title}</h3>
                                <span className="finding-code">
                                  {(finding.category || "security")
                                    .replace("_", " ")
                                    .toUpperCase()}{" "}
                                  // {(finding.id || "CHECK").toUpperCase()}
                                  {finding.compliance?.length
                                    ? ` · ${finding.compliance.join(" · ")}`
                                    : ""}
                                </span>
                              </div>
                            </div>

                            <div className={`severity-badge ${finding.severity}`}>
                              <span></span>
                              {getSeverityLabel(finding)}
                            </div>
                          </div>

                          <div className="finding-summary-box">
                            <span className="data-label">ANALYSIS</span>
                            <p>{finding.summary}</p>
                          </div>

                          <div className="finding-details">
                            <div className="detail-block">
                              <div className="detail-header">
                                <span>01</span>
                                WHY IT MATTERS
                              </div>
                              <p>{finding.why_it_matters}</p>
                            </div>

                            <div className="detail-block recommendation">
                              <div className="detail-header">
                                <span>02</span>
                                RECOMMENDED ACTION
                              </div>
                              <p>
                                {finding.remediation || finding.recommendation}
                              </p>

                              {activePreset && (
                                <div className="snippet-box">
                                  <div className="snippet-header">
                                    <div className="stack-tabs no-print">
                                      {presets.map((preset) => (
                                        <button
                                          type="button"
                                          key={preset.id}
                                          className={`stack-tab ${
                                            activePreset.id === preset.id
                                              ? "active"
                                              : ""
                                          }`}
                                          onClick={() =>
                                            setActiveStackTab((prev) => ({
                                              ...prev,
                                              [fKey]: preset.id,
                                            }))
                                          }
                                        >
                                          {preset.label}
                                        </button>
                                      ))}
                                    </div>

                                    <button
                                      type="button"
                                      className="copy-snippet-btn no-print"
                                      onClick={() =>
                                        copySnippet(fKey, activePreset.code)
                                      }
                                    >
                                      {copiedId === fKey ? "COPIED ✓" : "COPY"}
                                    </button>
                                  </div>
                                  <pre>
                                    <code>{activePreset.code}</code>
                                  </pre>
                                </div>
                              )}
                            </div>
                          </div>

                          {telemetryObj && (
                            <div className="telemetry-drawer">
                              <button
                                type="button"
                                className="telemetry-toggle no-print"
                                onClick={() => toggleTelemetry(fKey)}
                              >
                                {isExpanded
                                  ? "[ - ] HIDE RAW TELEMETRY"
                                  : "[ + ] VIEW RAW TELEMETRY"}
                              </button>

                              {isExpanded && (
                                <pre className="telemetry-json">
                                  {JSON.stringify(telemetryObj, null, 2)}
                                </pre>
                              )}
                            </div>
                          )}
                        </div>
                      </article>
                    );
                  })}
                </div>
              </>
            )}

            {/* RESULTS FOOTER */}
            <div className="assessment-footer">
              <span>ASSESSMENT COMPLETE</span>
              <div className="footer-line"></div>
              <span>{scanResult.findings.length} SECURITY CHECKS</span>
              <div className="footer-line"></div>
              <span>SEC//SCAN v4.0</span>
            </div>
          </section>
        )}
      </main>

      {/* FOOTER */}
      <footer>
        <div className="footer-content">
          <span>SEC//SCAN</span>
          <span>PASSIVE WEBSITE SECURITY ASSESSMENT</span>
          <span>v4.0</span>
        </div>
      </footer>

      <CommandPalette
        isOpen={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        history={history}
        hasResult={Boolean(scanResult)}
        onRunScan={(target) => {
          setDomain(target);
          if (TURNSTILE_SITE_KEY && !turnstileToken) {
            setScanResult(null);
            setCompareMode(false);
            setError("COMPLETE TURNSTILE VERIFICATION TO SCAN");
          } else {
            runDomainScan(target, false);
          }
        }}
        onSelectHistory={(item) => {
          setDomain(item.domain);
          finalizeResult(item);
        }}
        onNewScan={resetScan}
        onOpenCompare={() => {
          if (history.length >= 2) {
            setCompareSelection([history[0], history[1]]);
            setCompareMode(true);
          }
        }}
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

      <BadgeModal
        isOpen={badgeModalOpen}
        onClose={() => setBadgeModalOpen(false)}
        domain={scanResult?.domain}
        apiUrl={API_URL}
      />

      <CiGateModal
        isOpen={ciModalOpen}
        onClose={() => setCiModalOpen(false)}
        domain={scanResult?.domain}
        apiUrl={API_URL}
      />

      <VerifyReportModal
        isOpen={verifyModalOpen}
        onClose={() => setVerifyModalOpen(false)}
        apiUrl={API_URL}
      />
    </div>
  );
}

export default App;
