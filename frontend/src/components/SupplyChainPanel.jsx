export default function SupplyChainPanel({ supplyChain }) {
  if (!supplyChain) return null;

  const { trust_score = 100, vendor_count = 0, missing_sri_total = 0, vendors = [] } =
    supplyChain;

  const scoreTone =
    trust_score >= 85 ? "pass-txt" : trust_score >= 60 ? "warn-txt" : "crit-txt";

  return (
    <section className="tactical-panel" style={{ marginTop: 24 }}>
      <div className="panel-header" style={{ marginBottom: 16 }}>
        <span>THIRD-PARTY SUPPLY-CHAIN BLAST RADIUS</span>
        <span className={`panel-id ${scoreTone}`}>
          TRUST SCORE: {trust_score}/100
        </span>
      </div>

      <div className="supply-stats-row">
        <div className="telemetry-chip">
          <span>EXTERNAL VENDORS</span>
          <strong>{vendor_count} ORIGIN(S)</strong>
        </div>
        <div className="telemetry-chip">
          <span>MISSING SRI TAGS</span>
          <strong className={missing_sri_total > 0 ? "warn-txt" : "pass-txt"}>
            {missing_sri_total}
          </strong>
        </div>
        <div className="telemetry-chip">
          <span>THIRD-PARTY TRUST</span>
          <strong className={scoreTone}>{trust_score}/100</strong>
        </div>
      </div>

      {vendors.length === 0 ? (
        <div className="empty-filter-state" style={{ marginTop: 14 }}>
          ZERO EXTERNAL SCRIPT, STYLESHEET, IFRAME, OR CSP DEPENDENCIES DETECTED.
        </div>
      ) : (
        <div className="diff-table-wrap" style={{ marginTop: 16 }}>
          <table className="diff-table">
            <thead>
              <tr>
                <th>VENDOR HOST</th>
                <th>SURFACE TYPES</th>
                <th>HOSTING ASN / ORG</th>
                <th>MISSING SRI</th>
                <th>RISK</th>
              </tr>
            </thead>
            <tbody>
              {vendors.map((v) => (
                <tr key={v.host}>
                  <td className="diff-key">{v.host}</td>
                  <td>{(v.types || []).join(", ").toUpperCase()}</td>
                  <td>
                    {v.asn ? `AS${v.asn}` : "N/A"}{" "}
                    {v.org_name ? `(${v.org_name})` : ""}
                  </td>
                  <td className={v.missing_sri_count > 0 ? "warn-txt" : "pass-txt"}>
                    {v.missing_sri_count}
                  </td>
                  <td className={v.risk_level === "ELEVATED" ? "warn-txt" : "pass-txt"}>
                    {v.risk_level}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
