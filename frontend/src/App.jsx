import { useState, useEffect, useMemo, useRef } from "react";
import "./App.css";
import {
  downloadJsonReport,
  downloadMarkdownReport,
} from "./utils/exportReport";

const API_URL =
  import.meta.env.VITE_API_URL || "https://sec-scan-api.onrender.com";

const HISTORY_KEY = "sec_scan_history_v2";
const MAX_HISTORY = 10;

const DEFAULT_PIPELINE_STEPS = [
  { id: "dns_ssrf", label: "RESOLVING TARGET & VERIFYING NETWORK BOUNDARY", status: "waiting" },
  { id: "transport", label: "CHECKING HTTPS REDIRECTS & TLS CERTIFICATE", status: "waiting" },
  { id: "headers", label: "ANALYZING SECURITY HEADERS, COOKIES & FINGERPRINT", status: "waiting" },
  { id: "content", label: "INSPECTING HTML MIXED CONTENT & SRI", status: "waiting" },
  { id: "exposure", label: "PROBING SECURITY.TXT & DOTFILE EXPOSURES", status: "waiting" },
  { id: "email", label: "VERIFYING MX, SPF, DMARC, MTA-STS & BIMI", status: "waiting" },
  { id: "dns_sec", label: "INSPECTING DNSSEC, CAA & RDAP INTELLIGENCE", status: "waiting" },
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

function getInitialSharedDomain() {
  try {
    return new URLSearchParams(window.location.search).get("domain") || "";
  } catch {
    return "";
  }
}

function App() {
  const initialSharedDomain = getInitialSharedDomain();
  const [domain, setDomain] = useState(initialSharedDomain);
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [pipelineSteps, setPipelineSteps] = useState(DEFAULT_PIPELINE_STEPS);

  const [categoryFilter, setCategoryFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedTelemetry, setExpandedTelemetry] = useState({});
  const [copiedId, setCopiedId] = useState(null);
  const [copiedLink, setCopiedLink] = useState(false);

  const [history, setHistory] = useState(() => loadHistory());
  const [compareSelection, setCompareSelection] = useState([]);
  const [compareMode, setCompareMode] = useState(false);

  const eventSourceRef = useRef(null);

  const syncUrlDomain = (targetDomain) => {
    const url = new URL(window.location.href);
    if (targetDomain) {
      url.searchParams.set("domain", targetDomain);
    } else {
      url.searchParams.delete("domain");
    }
    window.history.replaceState({}, "", url.toString());
  };

  const finalizeResult = (data) => {
    setScanResult(data);
    setCompareMode(false);
    setCategoryFilter("all");
    setSeverityFilter("all");
    setSearchQuery("");
    setExpandedTelemetry({});
    syncUrlDomain(data.domain);
    const nextHistory = saveToHistory(data);
    if (nextHistory.length) {
      setHistory(nextHistory);
    }
  };

  const fallbackPostScan = async (targetDomain, refresh) => {
    const response = await fetch(`${API_URL}/api/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: targetDomain, refresh }),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : data.detail?.[0]?.msg || "SCAN FAILED"
      );
    }
    finalizeResult(data);
  };

  const runDomainScan = async (rawTarget, refresh = false) => {
    const clean = rawTarget.trim();
    if (!clean) {
      setError("TARGET DOMAIN REQUIRED");
      return;
    }

    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }

    setLoading(true);
    setError("");
    setScanResult(null);
    setCompareMode(false);
    setPipelineSteps(
      DEFAULT_PIPELINE_STEPS.map((s) => ({ ...s, status: "waiting" }))
    );

    const streamUrl = `${API_URL}/api/scans/stream?domain=${encodeURIComponent(
      clean
    )}&refresh=${refresh ? "true" : "false"}`;

    let receivedEvent = false;

    try {
      await new Promise((resolve, reject) => {
        const es = new EventSource(streamUrl);
        eventSourceRef.current = es;

        es.addEventListener("init", (evt) => {
          receivedEvent = true;
          try {
            const payload = JSON.parse(evt.data);
            if (Array.isArray(payload.steps)) {
              setPipelineSteps(
                payload.steps.map((s) => ({ ...s, status: "waiting" }))
              );
            }
          } catch {
            // ignore parse issue
          }
        });

        es.addEventListener("step", (evt) => {
          receivedEvent = true;
          try {
            const payload = JSON.parse(evt.data);
            setPipelineSteps((prev) =>
              prev.map((step) =>
                step.id === payload.id
                  ? { ...step, status: payload.status }
                  : step
              )
            );
          } catch {
            // ignore
          }
        });

        es.addEventListener("complete", (evt) => {
          receivedEvent = true;
          es.close();
          eventSourceRef.current = null;
          const data = JSON.parse(evt.data);
          finalizeResult(data);
          resolve();
        });

        es.addEventListener("scan_error", (evt) => {
          receivedEvent = true;
          es.close();
          eventSourceRef.current = null;
          const payload = JSON.parse(evt.data);
          reject(new Error(payload.message || "SCAN FAILED"));
        });

        es.onerror = () => {
          es.close();
          eventSourceRef.current = null;
          if (!receivedEvent) {
            reject(new Error("STREAM_FALLBACK"));
          } else {
            reject(new Error("STREAM INTERRUPTED"));
          }
        };
      });
    } catch (err) {
      if (err.message === "STREAM_FALLBACK") {
        try {
          await fallbackPostScan(clean, refresh);
        } catch (postErr) {
          setError(
            postErr.message?.toUpperCase() ||
              "COULD NOT CONNECT TO SECURITY ENGINE"
          );
        }
      } else {
        setError(
          err.message?.toUpperCase() || "COULD NOT CONNECT TO SECURITY ENGINE"
        );
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let timerId;
    if (initialSharedDomain) {
      timerId = setTimeout(() => {
        runDomainScan(initialSharedDomain, false);
      }, 0);
    }
    return () => {
      if (timerId) clearTimeout(timerId);
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleScan = (event) => {
    event.preventDefault();
    runDomainScan(domain, false);
  };

  const getSeverityLabel = (severity) => {
    if (severity === "critical") return "CRITICAL";
    if (severity === "warning") return "WARNING";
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
    return scanResult.findings.filter((f) => {
      if (categoryFilter !== "all" && f.category !== categoryFilter) {
        return false;
      }
      if (severityFilter !== "all" && f.severity !== severityFilter) {
        return false;
      }
      if (q) {
        const hay = `${f.title} ${f.summary} ${f.recommendation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scanResult, categoryFilter, severityFilter, searchQuery]);

  return (
    <div className="app">
      <div className="grid-background"></div>
      <div className="noise"></div>

      {/* NAVBAR */}
      <header className="navbar">
        <div className="nav-inner">
          <div className="brand" onClick={resetScan} style={{ cursor: "pointer" }}>
            <div className="brand-mark">
              <span></span>
              <span></span>
              <span></span>
            </div>

            <div>
              <div className="logo">
                SEC<span>//</span>SCAN
              </div>
              <div className="logo-subtitle">
                SECURITY ASSESSMENT PLATFORM
              </div>
            </div>
          </div>

          <div className="system-status">
            <span className="status-pulse"></span>
            <span>ENGINE v2.0 // ONLINE</span>
          </div>
        </div>
      </header>

      <main>
        {/* HERO */}
        {!scanResult && !loading && !compareMode && (
          <section className="hero">
            <div className="section-id">
              <span>[ 01 ]</span>
              TARGET ANALYSIS
            </div>

            <div className="hero-grid">
              <div className="hero-content">
                <div className="technical-line"></div>

                <h1>
                  WEBSITE SECURITY
                  <span>ASSESSMENT</span>
                </h1>

                <p className="hero-description">
                  Analyze your domain for publicly visible security
                  misconfigurations—transport, browser headers, cookies,
                  email authentication, DNS, and dotfile exposure.
                </p>

                <div className="capabilities">
                  <div className="capability">
                    <span>01</span>
                    TRANSPORT &amp; TLS HARDENING
                  </div>
                  <div className="capability">
                    <span>02</span>
                    BROWSER DEFENSE &amp; COOKIES
                  </div>
                  <div className="capability">
                    <span>03</span>
                    SPF, DMARC &amp; MTA-STS
                  </div>
                  <div className="capability">
                    <span>04</span>
                    DNSSEC, CAA &amp; EXPOSURE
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
                  <span className="panel-id">SYS-02</span>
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

                  <button type="submit" className="scan-button">
                    <span>INITIATE SCAN</span>
                    <span className="button-arrow">→</span>
                  </button>
                </form>

                {error && (
                  <div className="error-message">
                    <span>!</span>
                    {error}
                  </div>
                )}

                <div className="panel-footer">
                  <span>SSRF-GUARDED</span>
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
                            <span>{item.score}/100</span>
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
                NO CREDENTIALS REQUIRED
              </div>
              <div>
                <span className="footer-marker">●</span>
                LIVE SSE DIAGNOSTICS
              </div>
              <div>
                <span className="footer-marker">●</span>
                ACTIONABLE REMEDIATION SNIPPETS
              </div>
            </div>
          </section>
        )}

        {/* LOADING */}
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
                          ? "COMPLETE"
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
          <section className="results">
            <div className="results-top">
              <div>
                <div className="section-id">
                  <span>[ CMP ]</span>
                  SIDE-BY-SIDE COMPARISON
                </div>
                <h2>
                  DOMAIN <span>DELTA</span>
                </h2>
              </div>

              <button
                className="new-scan-button"
                onClick={() => setCompareMode(false)}
              >
                ← BACK TO TARGETS
              </button>
            </div>

            <div className="compare-grid">
              {compareSelection.map((item) => (
                <div className="tactical-panel" key={item.domain}>
                  <div className="panel-header">
                    <span>{item.domain.toUpperCase()}</span>
                    <span className="panel-id">{item.meta?.tls_version || "TLS"}</span>
                  </div>

                  <div className="score-display" style={{ padding: "12px 0 20px" }}>
                    <div className="score-number">
                      {item.score}
                      <span>/100</span>
                    </div>
                    <div className="score-status">
                      <span className="status-square"></span>
                      {getScoreStatus(item.score)}
                    </div>
                  </div>

                  <div className="compare-metrics">
                    <div>
                      <span>CRITICAL</span>
                      <strong className="crit-txt">{item.summary?.critical ?? 0}</strong>
                    </div>
                    <div>
                      <span>WARNINGS</span>
                      <strong className="warn-txt">{item.summary?.warnings ?? 0}</strong>
                    </div>
                    <div>
                      <span>SECURE</span>
                      <strong className="pass-txt">{item.summary?.passed ?? 0}</strong>
                    </div>
                  </div>

                  {item.categories && (
                    <div className="compare-categories">
                      {Object.entries(item.categories).map(([key, cat]) => (
                        <div className="compare-cat-row" key={key}>
                          <span>{cat.label}</span>
                          <span>
                            {cat.score !== null ? `${cat.score}%` : `${cat.passed} PASS`}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  <button
                    type="button"
                    className="action-btn"
                    style={{ marginTop: 18, width: "100%" }}
                    onClick={() => finalizeResult(item)}
                  >
                    OPEN FULL REPORT →
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* RESULTS */}
        {scanResult && !loading && !compareMode && (
          <section className="results">
            {/* RESULTS HEADER */}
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
                <button
                  type="button"
                  className="action-btn"
                  onClick={() => runDomainScan(scanResult.domain, true)}
                >
                  ↻ RESCAN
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

            {/* TARGET TELEMETRY BAR */}
            {scanResult.meta && (
              <div className="telemetry-bar">
                <div className="telemetry-chip">
                  <span>IPV4</span>
                  <strong>
                    {scanResult.meta.ipv4?.slice(0, 2).join(", ") || "N/A"}
                  </strong>
                </div>
                <div className="telemetry-chip">
                  <span>TLS</span>
                  <strong>{scanResult.meta.tls_version || "N/A"}</strong>
                </div>
                <div className="telemetry-chip">
                  <span>EDGE / CDN</span>
                  <strong>
                    {scanResult.meta.cdn_waf?.length
                      ? scanResult.meta.cdn_waf.join(", ")
                      : "NONE DETECTED"}
                  </strong>
                </div>
                <div className="telemetry-chip">
                  <span>REGISTRAR</span>
                  <strong>{scanResult.meta.registrar || "UNAVAILABLE"}</strong>
                </div>
                <div className="telemetry-chip">
                  <span>DOMAIN EXPIRY</span>
                  <strong>
                    {scanResult.meta.domain_days_until_expiry != null
                      ? `${scanResult.meta.domain_days_until_expiry} DAYS`
                      : "N/A"}
                  </strong>
                </div>
              </div>
            )}

            {/* SCORE AREA */}
            <div className="score-grid">
              <div className="tactical-panel score-panel">
                <div className="panel-header">
                  <span>SECURITY SCORE</span>
                  <span className="panel-id">SCORE-01</span>
                </div>

                <div className="score-display">
                  <div className="score-number">
                    {scanResult.score}
                    <span>/100</span>
                  </div>

                  <div className="score-status">
                    <span className="status-square"></span>
                    {getScoreStatus(scanResult.score)}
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
              </div>

              {/* SUMMARY */}
              <div className="tactical-panel summary-panel">
                <div className="panel-header">
                  <span>THREAT SUMMARY</span>
                  <span className="panel-id">SUM-01</span>
                </div>

                <div className="summary-grid four-col">
                  <div className="summary-item critical-item">
                    <span className="summary-number">
                      {String(scanResult.summary.critical).padStart(2, "0")}
                    </span>
                    <span className="summary-label">CRITICAL</span>
                  </div>

                  <div className="summary-item warning-item">
                    <span className="summary-number">
                      {String(scanResult.summary.warnings).padStart(2, "0")}
                    </span>
                    <span className="summary-label">WARNINGS</span>
                  </div>

                  <div className="summary-item passed-item">
                    <span className="summary-number">
                      {String(scanResult.summary.passed).padStart(2, "0")}
                    </span>
                    <span className="summary-label">SECURE</span>
                  </div>

                  <div className="summary-item muted-item">
                    <span className="summary-number">
                      {String(scanResult.summary.not_checked ?? 0).padStart(2, "0")}
                    </span>
                    <span className="summary-label">UNCHECKED</span>
                  </div>
                </div>
              </div>
            </div>

            {/* CATEGORY BREAKDOWN */}
            {scanResult.categories && (
              <div className="category-grid">
                {Object.entries(scanResult.categories).map(([key, cat]) => (
                  <button
                    type="button"
                    key={key}
                    className={`category-card ${
                      categoryFilter === key ? "active" : ""
                    }`}
                    onClick={() =>
                      setCategoryFilter((prev) => (prev === key ? "all" : key))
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

            {/* FINDINGS HEADER */}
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
                            </span>
                          </div>
                        </div>

                        <div className={`severity-badge ${finding.severity}`}>
                          <span></span>
                          {getSeverityLabel(finding.severity)}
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
                          <p>{finding.recommendation}</p>

                          {finding.fix_snippet?.code && (
                            <div className="snippet-box">
                              <div className="snippet-header">
                                <span>{finding.fix_snippet.label}</span>
                                <button
                                  type="button"
                                  className="copy-snippet-btn no-print"
                                  onClick={() =>
                                    copySnippet(fKey, finding.fix_snippet.code)
                                  }
                                >
                                  {copiedId === fKey ? "COPIED ✓" : "COPY"}
                                </button>
                              </div>
                              <pre>
                                <code>{finding.fix_snippet.code}</code>
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>

                      {finding.evidence && (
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
                              {JSON.stringify(finding.evidence, null, 2)}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  </article>
                );
              })}
            </div>

            {/* RESULTS FOOTER */}
            <div className="assessment-footer">
              <span>ASSESSMENT COMPLETE</span>
              <div className="footer-line"></div>
              <span>{scanResult.findings.length} SECURITY CHECKS</span>
              <div className="footer-line"></div>
              <span>SEC//SCAN v2.0</span>
            </div>
          </section>
        )}
      </main>

      {/* FOOTER */}
      <footer>
        <div className="footer-content">
          <span>SEC//SCAN</span>
          <span>PASSIVE WEBSITE SECURITY ASSESSMENT</span>
          <span>v2.0</span>
        </div>
      </footer>
    </div>
  );
}

export default App;
