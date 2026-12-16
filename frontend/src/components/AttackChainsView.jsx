export default function AttackChainsView({
  chains,
  findings,
  onJumpToFinding,
}) {
  const byId = Object.fromEntries((findings || []).map((f) => [f.id, f]));

  if (!chains || chains.length === 0) {
    return (
      <div className="tactical-panel" style={{ textAlign: "center", padding: 48 }}>
        <div className="section-id" style={{ justifyContent: "center", marginBottom: 12 }}>
          <span>[ 00 ]</span>
          CORRELATION ENGINE CLEAR
        </div>
        <p style={{ color: "#8ba193", fontSize: 13 }}>
          No compound multi-weakness attack chains were correlated for this target.
        </p>
      </div>
    );
  }

  return (
    <div className="chains-list">
      {chains.map((chain, idx) => (
        <article className={`chain-card ${chain.severity}`} key={chain.id}>
          <div className="chain-top">
            <div>
              <span className="finding-code" style={{ marginTop: 0, marginBottom: 6 }}>
                CHAIN #{String(idx + 1).padStart(2, "0")} // {chain.id.toUpperCase()}
              </span>
              <h3>{chain.title}</h3>
            </div>
            <div className={`severity-badge ${chain.severity}`}>
              <span></span>
              {chain.severity.toUpperCase()}
            </div>
          </div>

          <div className="chain-flow">
            {(chain.linked_finding_ids || []).map((fid, fIdx) => {
              const linked = byId[fid];
              return (
                <div className="chain-step" key={fid}>
                  <button
                    type="button"
                    className={`chain-node sev-${linked?.severity || "warning"}`}
                    onClick={() => onJumpToFinding?.(fid)}
                  >
                    <strong>{fid.toUpperCase()}</strong>
                    <span>{linked?.title || "Weakness Detected"}</span>
                  </button>
                  <span className="waterfall-arrow">➔</span>
                  {fIdx === chain.linked_finding_ids.length - 1 && (
                    <div className="chain-node chain-outcome">
                      <strong>EXPLOIT PATH</strong>
                      <span>{chain.title}</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <p className="chain-narrative">{chain.attack_narrative}</p>

          <div className="chain-priority">
            <span>MITIGATION PRIORITY</span>
            <strong>{chain.mitigation_priority}</strong>
          </div>
        </article>
      ))}
    </div>
  );
}
