export default function ComplianceStrip({
  complianceSummary,
  activeFramework,
  onSelectFramework,
}) {
  if (!complianceSummary) return null;
  const frameworks = Object.values(complianceSummary);
  if (!frameworks.length) return null;

  return (
    <div className="compliance-strip">
      <div className="panel-header" style={{ marginBottom: 14, paddingBottom: 12 }}>
        <span>COMPLIANCE READINESS MATRIX</span>
        <span className="panel-id">
          {activeFramework ? "FILTER ACTIVE (CLICK TO CLEAR)" : "CLICK TO FILTER FINDINGS"}
        </span>
      </div>

      <div className="compliance-grid">
        {frameworks.map((fw) => {
          const isActive = activeFramework === fw.id;
          const tone =
            fw.percentage >= 85 ? "comp-high" : fw.percentage >= 60 ? "comp-mid" : "comp-low";
          return (
            <button
              type="button"
              key={fw.id}
              className={`compliance-card ${tone} ${isActive ? "active" : ""}`}
              onClick={() => onSelectFramework(isActive ? null : fw.id)}
            >
              <div className="comp-top">
                <span>{fw.label}</span>
                <strong>{fw.percentage}%</strong>
              </div>
              <div className="cat-bar">
                <div
                  className="cat-bar-fill"
                  style={{ width: `${fw.percentage}%` }}
                ></div>
              </div>
              <div className="comp-meta">
                <span>
                  {fw.passed}/{fw.total} CONTROLS PASS
                </span>
                <span>{fw.failed} GAPS</span>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
