import { useMemo, useState } from "react";
import { getGradeTone, getLetterGrade } from "../utils/scanInsights";

export default function CompareView({ items, onBack, onOpenReport }) {
  const [diffOnly, setDiffOnly] = useState(false);

  const [left, right] = items;

  const checkRows = useMemo(() => {
    if (!left || !right) return [];
    const leftMap = Object.fromEntries(
      (left.findings || []).map((f) => [f.id || f.title, f])
    );
    const rightMap = Object.fromEntries(
      (right.findings || []).map((f) => [f.id || f.title, f])
    );
    const allIds = Array.from(
      new Set([...Object.keys(leftMap), ...Object.keys(rightMap)])
    );

    return allIds
      .map((id) => {
        const lf = leftMap[id];
        const rf = rightMap[id];
        const lStatus = lf ? lf.status || lf.severity?.toUpperCase() : "N/A";
        const rStatus = rf ? rf.status || rf.severity?.toUpperCase() : "N/A";
        return {
          id,
          label: (lf?.title || rf?.title || id).slice(0, 48),
          leftStatus: lStatus,
          rightStatus: rStatus,
          isDiff: lStatus !== rStatus,
        };
      })
      .filter((row) => (!diffOnly ? true : row.isDiff));
  }, [left, right, diffOnly]);

  if (!left || !right) return null;

  const leftGrade = getLetterGrade(left.score);
  const rightGrade = getLetterGrade(right.score);
  const delta = left.score - right.score;

  const overviewRows = [
    {
      label: "SCORE & GRADE",
      left: `${leftGrade} (${left.score}/100)`,
      right: `${rightGrade} (${right.score}/100)`,
    },
    {
      label: "TLS / PQC / HTTP3",
      left: `${left.meta?.tls_version || "N/A"} · ${
        left.meta?.pqc_ready ? "PQC" : "CLASSICAL"
      } · ${left.meta?.http3_supported ? "HTTP/3" : "HTTP/2"}`,
      right: `${right.meta?.tls_version || "N/A"} · ${
        right.meta?.pqc_ready ? "PQC" : "CLASSICAL"
      } · ${right.meta?.http3_supported ? "HTTP/3" : "HTTP/2"}`,
    },
    {
      label: "EDGE / CDN",
      left: left.meta?.cdn_waf?.join(", ") || "DIRECT ORIGIN",
      right: right.meta?.cdn_waf?.join(", ") || "DIRECT ORIGIN",
    },
    {
      label: "ORIGIN IP & ASN",
      left: `${left.meta?.ipv4?.[0] || "N/A"} (${
        left.meta?.asn ? `AS${left.meta.asn}` : "ASN N/A"
      })`,
      right: `${right.meta?.ipv4?.[0] || "N/A"} (${
        right.meta?.asn ? `AS${right.meta.asn}` : "ASN N/A"
      })`,
    },
    {
      label: "EMAIL SPOOFING MATRIX",
      left: left.meta?.spoofing_matrix
        ? `Direct: ${left.meta.spoofing_matrix.direct_domain_spoofing} / Sub: ${left.meta.spoofing_matrix.subdomain_spoofing}`
        : "N/A",
      right: right.meta?.spoofing_matrix
        ? `Direct: ${right.meta.spoofing_matrix.direct_domain_spoofing} / Sub: ${right.meta.spoofing_matrix.subdomain_spoofing}`
        : "N/A",
    },
  ];

  const toneClass = (status) => {
    if (status === "CRITICAL") return "crit-txt";
    if (status === "WARNING") return "warn-txt";
    if (status === "SECURE" || status === "INFO") return "pass-txt";
    return "";
  };

  return (
    <section className="results">
      <div className="results-top">
        <div>
          <div className="section-id">
            <span>[ CMP ]</span>
            2-DOMAIN SIDE-BY-SIDE SECURITY DIFF
          </div>
          <h2>
            DOMAIN <span>DELTA</span>
          </h2>
          <p className="result-domain">
            {left.domain} ({left.score}) vs {right.domain} ({right.score}) · DELTA{" "}
            {delta >= 0 ? `+${delta}` : delta} PTS
          </p>
        </div>

        <div className="results-actions no-print">
          <button
            type="button"
            className={`action-btn ${diffOnly ? "accent" : ""}`}
            onClick={() => setDiffOnly((v) => !v)}
          >
            {diffOnly ? "SHOWING DIFFERENCES ONLY ✓" : "SHOW DIFFERENCES ONLY"}
          </button>
          <button className="new-scan-button" onClick={onBack}>
            ← BACK TO TARGETS
          </button>
        </div>
      </div>

      <div className="compare-grid" style={{ marginBottom: 26 }}>
        {[
          { item: left, grade: leftGrade },
          { item: right, grade: rightGrade },
        ].map(({ item, grade }) => (
          <div className="tactical-panel" key={item.domain}>
            <div className="panel-header">
              <span>{item.domain.toUpperCase()}</span>
              <span className="panel-id">{item.meta?.tls_version || "TLS"}</span>
            </div>

            <div
              className="score-display score-with-grade"
              style={{ padding: "12px 0 20px" }}
            >
              <div>
                <div className="score-number">
                  {item.score}
                  <span>/100</span>
                </div>
              </div>
              <div className={`grade-badge ${getGradeTone(grade)}`}>{grade}</div>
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

            <button
              type="button"
              className="action-btn"
              style={{ marginTop: 16, width: "100%" }}
              onClick={() => onOpenReport(item)}
            >
              OPEN FULL REPORT →
            </button>
          </div>
        ))}
      </div>

      {/* STRUCTURED INFRASTRUCTURE & CHECK DIFF TABLE */}
      <div className="tactical-panel diff-table-panel">
        <div className="panel-header" style={{ marginBottom: 14 }}>
          <span>INFRASTRUCTURE &amp; CONTROL MATRIX</span>
          <span className="panel-id">{checkRows.length} CHECKS</span>
        </div>

        <div className="diff-table-wrap">
          <table className="diff-table">
            <thead>
              <tr>
                <th>DIMENSION / CONTROL</th>
                <th>{left.domain.toUpperCase()}</th>
                <th>{right.domain.toUpperCase()}</th>
              </tr>
            </thead>
            <tbody>
              {overviewRows.map((row) => (
                <tr key={row.label} className={row.left !== row.right ? "diff-row" : ""}>
                  <td className="diff-key">{row.label}</td>
                  <td>{row.left}</td>
                  <td>{row.right}</td>
                </tr>
              ))}
              {checkRows.map((row) => (
                <tr key={row.id} className={row.isDiff ? "diff-row" : ""}>
                  <td className="diff-key">
                    {row.id.toUpperCase()}
                    <span>{row.label}</span>
                  </td>
                  <td className={toneClass(row.leftStatus)}>{row.leftStatus}</td>
                  <td className={toneClass(row.rightStatus)}>{row.rightStatus}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
