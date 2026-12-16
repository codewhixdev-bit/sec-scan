export default function DriftSparkline({ sparkline }) {
  if (!Array.isArray(sparkline) || sparkline.length < 2) return null;

  const width = 180;
  const height = 36;
  const pad = 4;

  const points = sparkline.map((pt, idx) => {
    const x =
      pad +
      (idx / Math.max(1, sparkline.length - 1)) * (width - pad * 2);
    const clamped = Math.max(0, Math.min(100, Number(pt.score) || 0));
    const y = height - pad - (clamped / 100) * (height - pad * 2);
    return { x, y, score: clamped };
  });

  const polylinePts = points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const last = points[points.length - 1];

  return (
    <div className="drift-sparkline-box" title="Historical score trend">
      <span className="sparkline-label">DRIFT ({sparkline.length} SCANS)</span>
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        className="drift-sparkline-svg"
        role="img"
        aria-label="Historical score sparkline"
      >
        <polyline
          fill="none"
          stroke="#10B981"
          strokeWidth="1.75"
          points={polylinePts}
        />
        {points.map((p, i) => (
          <circle
            key={i}
            cx={p.x}
            cy={p.y}
            r={i === points.length - 1 ? 3.2 : 2}
            fill={i === points.length - 1 ? "#10B981" : "#71717A"}
          />
        ))}
        <circle cx={last.x} cy={last.y} r="5.5" fill="#10B981" fillOpacity="0.22" />
      </svg>
    </div>
  );
}
