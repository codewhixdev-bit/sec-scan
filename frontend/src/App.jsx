import { useState, useEffect } from "react";
import "./App.css";

const API_URL = "https://sec-scan-api.onrender.com";

const scanSteps = [
  "CHECKING HTTPS CONFIGURATION",
  "INSPECTING TLS CERTIFICATE",
  "ANALYZING SECURITY HEADERS",
  "VERIFYING HSTS POLICY",
  "CHECKING CONTENT SECURITY POLICY",
  "CHECKING CONTENT TYPE PROTECTION",
  "ANALYZING REFERRER POLICY",
  "INSPECTING PERMISSIONS POLICY",
  "VERIFYING SPF RECORD",
  "VERIFYING DMARC POLICY",
  "INSPECTING DNS SECURITY",
  "CHECKING CAA RECORDS",
];

function App() {
  const [domain, setDomain] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [scanStep, setScanStep] = useState(0);

  useEffect(() => {
    let interval;

    if (loading) {
      setScanStep(0);

      interval = setInterval(() => {
        setScanStep((current) => {
          if (current < scanSteps.length - 1) {
            return current + 1;
          }

          return current;
        });
      }, 600);
    }

    return () => {
      clearInterval(interval);
    };
  }, [loading]);

  const handleScan = async (event) => {
    event.preventDefault();

    if (!domain.trim()) {
      setError("TARGET DOMAIN REQUIRED");
      return;
    }

    setLoading(true);
    setError("");
    setScanResult(null);

    try {
      const response = await fetch(`${API_URL}/api/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          domain: domain.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail?.[0]?.msg || "SCAN FAILED"
        );
      }

      setScanResult(data);
    } catch (err) {
      setError(
        err.message?.toUpperCase() ||
        "COULD NOT CONNECT TO SECURITY ENGINE"
      );
    } finally {
      setLoading(false);
    }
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
    setError("");
    setDomain("");
    window.scrollTo({
      top: 0,
      behavior: "smooth",
    });
  };

  return (
    <div className="app">

      {/* BACKGROUND DECORATION */}
      <div className="grid-background"></div>
      <div className="noise"></div>

      {/* NAVBAR */}
      <header className="navbar">
        <div className="nav-inner">

          <div className="brand">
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
            <span>SYSTEM ONLINE</span>
          </div>

        </div>
      </header>


      <main>

        {/* HERO */}
        {!scanResult && !loading && (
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
                  Analyze your domain for publicly visible
                  security misconfigurations and receive
                  actionable recommendations.
                </p>

                <div className="capabilities">

                  <div className="capability">
                    <span>01</span>
                    TRANSPORT SECURITY
                  </div>

                  <div className="capability">
                    <span>02</span>
                    BROWSER DEFENSE
                  </div>

                  <div className="capability">
                    <span>03</span>
                    EMAIL AUTHENTICATION
                  </div>

                  <div className="capability">
                    <span>04</span>
                    DNS SECURITY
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
                  <span className="panel-id">SYS-01</span>
                </div>

                <form onSubmit={handleScan}>

                  <label>
                    TARGET DOMAIN
                  </label>

                  <div className="input-wrapper">
                    <span className="input-prefix">&gt;</span>

                    <input
                      type="text"
                      placeholder="example.com"
                      value={domain}
                      onChange={(event) =>
                        setDomain(event.target.value)
                      }
                    />
                  </div>

                  <button
                    type="submit"
                    className="scan-button"
                  >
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
                  <span>PASSIVE ANALYSIS</span>
                  <span>PUBLIC DATA ONLY</span>
                </div>

              </div>

            </div>


            <div className="hero-footer">

              <div>
                <span className="footer-marker">●</span>
                NO CREDENTIALS REQUIRED
              </div>

              <div>
                <span className="footer-marker">●</span>
                NON-INTRUSIVE SCANNING
              </div>

              <div>
                <span className="footer-marker">●</span>
                ACTIONABLE FINDINGS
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
                  <span className="console-id">
                    SCAN_PROCESS
                  </span>

                  <span className="console-divider">
                    //
                  </span>

                  <span>
                    ACTIVE
                  </span>
                </div>

                <div className="live-indicator">
                  <span></span>
                  LIVE
                </div>

              </div>


              <div className="console-target">
                <span>TARGET</span>
                <strong>{domain}</strong>
              </div>


              <div className="scan-steps">

                <div className="initializing">
                  &gt; INITIALIZING SECURITY ASSESSMENT
                </div>

                {scanSteps.map((step, index) => {

                  const isCompleted =
                    index < scanStep;

                  const isActive =
                    index === scanStep;

                  return (
                    <div
                      className={`scan-step ${
                        isCompleted
                          ? "completed"
                          : ""
                      } ${
                        isActive
                          ? "active"
                          : ""
                      }`}
                      key={step}
                    >

                      <div className="step-indicator">
                        {isCompleted
                          ? "✓"
                          : isActive
                          ? "●"
                          : "○"}
                      </div>

                      <span>{step}</span>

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

                  <span>
                    {Math.round(
                      ((scanStep + 1) /
                        scanSteps.length) *
                        100
                    )}%
                  </span>
                </div>

                <div className="progress-bar">
                  <div
                    className="progress-fill"
                    style={{
                      width: `${
                        ((scanStep + 1) /
                          scanSteps.length) *
                        100
                      }%`,
                    }}
                  ></div>
                </div>

              </div>


              <div className="console-footer">
                &gt; SECURITY ENGINE ANALYZING TARGET...
              </div>

            </div>

          </section>
        )}


        {/* RESULTS */}
        {scanResult && !loading && (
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
                </p>
              </div>

              <button
                className="new-scan-button"
                onClick={resetScan}
              >
                NEW SCAN →
              </button>

            </div>


            {/* SCORE AREA */}
            <div className="score-grid">

              {/* SCORE */}
              <div className="tactical-panel score-panel">

                <div className="panel-header">
                  <span>SECURITY SCORE</span>
                  <span className="panel-id">
                    SCORE-01
                  </span>
                </div>

                <div className="score-display">

                  <div className="score-number">
                    {scanResult.score}
                    <span>/100</span>
                  </div>

                  <div className="score-status">
                    <span className="status-square"></span>
                    {getScoreStatus(
                      scanResult.score
                    )}
                  </div>

                </div>

                <div className="score-meter">

                  <div className="meter-track">

                    <div
                      className="meter-fill"
                      style={{
                        width: `${scanResult.score}%`,
                      }}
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
                  <span className="panel-id">
                    SUM-01
                  </span>
                </div>

                <div className="summary-grid">

                  <div className="summary-item critical-item">
                    <span className="summary-number">
                      {String(
                        scanResult.summary.critical
                      ).padStart(2, "0")}
                    </span>

                    <span className="summary-label">
                      CRITICAL
                    </span>
                  </div>


                  <div className="summary-item warning-item">
                    <span className="summary-number">
                      {String(
                        scanResult.summary.warnings
                      ).padStart(2, "0")}
                    </span>

                    <span className="summary-label">
                      WARNINGS
                    </span>
                  </div>


                  <div className="summary-item passed-item">
                    <span className="summary-number">
                      {String(
                        scanResult.summary.passed
                      ).padStart(2, "0")}
                    </span>

                    <span className="summary-label">
                      SECURE
                    </span>
                  </div>

                </div>

              </div>

            </div>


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
                  {String(
                    scanResult.findings.length
                  ).padStart(2, "0")}
                </span>
                CHECKS ANALYZED
              </div>

            </div>


            {/* FINDINGS */}
            <div className="findings-list">

              {scanResult.findings.map(
                (finding, index) => (

                  <article
                    className={`finding-card ${finding.severity}`}
                    key={index}
                  >

                    <div className="finding-index">
                      {String(index + 1).padStart(
                        2,
                        "0"
                      )}
                    </div>


                    <div className="finding-main">

                      <div className="finding-top">

                        <div className="finding-title">

                          <span
                            className={`severity-symbol ${finding.severity}`}
                          >
                            {getSeveritySymbol(
                              finding.severity
                            )}
                          </span>

                          <div>

                            <h3>
                              {finding.title}
                            </h3>

                            <span className="finding-code">
                              SECURITY CHECK
                            </span>

                          </div>

                        </div>


                        <div
                          className={`severity-badge ${finding.severity}`}
                        >
                          <span></span>

                          {getSeverityLabel(
                            finding.severity
                          )}
                        </div>

                      </div>


                      <div className="finding-summary-box">

                        <span className="data-label">
                          ANALYSIS
                        </span>

                        <p>
                          {finding.summary}
                        </p>

                      </div>


                      <div className="finding-details">

                        <div className="detail-block">

                          <div className="detail-header">
                            <span>01</span>
                            WHY IT MATTERS
                          </div>

                          <p>
                            {finding.why_it_matters}
                          </p>

                        </div>


                        <div className="detail-block recommendation">

                          <div className="detail-header">
                            <span>02</span>
                            RECOMMENDED ACTION
                          </div>

                          <p>
                            {finding.recommendation}
                          </p>

                        </div>

                      </div>

                    </div>

                  </article>
                )
              )}

            </div>


            {/* RESULTS FOOTER */}
            <div className="assessment-footer">

              <span>
                ASSESSMENT COMPLETE
              </span>

              <div className="footer-line"></div>

              <span>
                {scanResult.findings.length}
                {" "}
                SECURITY CHECKS
              </span>

              <div className="footer-line"></div>

              <span>
                SEC//SCAN v1.0
              </span>

            </div>

          </section>
        )}

      </main>


      {/* FOOTER */}
      <footer>

        <div className="footer-content">

          <span>
            SEC//SCAN
          </span>

          <span>
            PASSIVE WEBSITE SECURITY ASSESSMENT
          </span>

          <span>
            v1.0
          </span>

        </div>

      </footer>

    </div>
  );
}

export default App;