export default function ComplianceStrip({
  complianceSummary,
  activeFramework,
  onSelectFramework,
}) {
  if (!complianceSummary) return null;
  const frameworks = Object.values(complianceSummary);
  if (!frameworks.length) return null;

  return (
    <div className="bento-card bento-compliance">
      <div className="bento-card-head">
        <span className="bento-card-title">COMPLIANCE READINESS</span>
        <span className="bento-card-hint">
          {activeFramework ? "ACTIVE FILTER" : "CLICK TO FILTER"}
        </span>
      </div>

      <div className="compliance-stack">
        {frameworks.map((fw) => {
          const isActive = activeFramework === fw.id;
          const tone =
            fw.percentage >= 85 ? "comp-high" : fw.percentage >= 60 ? "comp-mid" : "comp-low";
          return (
            <button
              type="button"
              key={fw.id}
              className={`compliance-row ${tone} ${isActive ? "active" : ""}`}
              onClick={() => onSelectFramework(isActive ? null : fw.id)}
              title={`Filter findings mapped to ${fw.label}`}
            >
              <div className="comp-top">
                <span className="comp-label">{fw.label}</span>
                <strong className="comp-pct">{fw.percentage}%</strong>
              </div>
              <div className="cat-bar">
                <div
                  className="cat-bar-fill"
                  style={{ width: `${fw.percentage}%` }}
                ></div>
              </div>
              <div className="comp-meta">
                <span>
                  {fw.passed}/{fw.total} CONTROLS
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
