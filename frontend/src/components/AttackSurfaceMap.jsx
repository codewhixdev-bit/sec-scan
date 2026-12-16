import { useMemo, useState } from "react";

const TONE_STYLES = {
  ok: { stroke: "#10B981", badgeBg: "rgba(16, 185, 129, 0.12)", text: "#10B981", label: "HARDENED" },
  warn: { stroke: "#F59E0B", badgeBg: "rgba(245, 158, 11, 0.12)", text: "#F59E0B", label: "WARNING" },
  crit: { stroke: "#EF4444", badgeBg: "rgba(239, 68, 68, 0.12)", text: "#EF4444", label: "CRITICAL" },
};

function truncate(str, max = 26) {
  if (!str) return "N/A";
  return str.length > max ? `${str.slice(0, max - 1)}…` : str;
}

function buildTopologyNodes(scanResult) {
  const meta = scanResult?.meta || {};
  const checks = scanResult?.checks || {};
  const findings = scanResult?.findings || [];
  const byId = Object.fromEntries(findings.map((f) => [f.id, f]));

  // Node 1: Domain & Registrar
  const daysExp = meta.domain_days_until_expiry;
  let n1Tone = "ok";
  if (typeof daysExp === "number") {
    if (daysExp <= 7) n1Tone = "crit";
    else if (daysExp <= 30) n1Tone = "warn";
  }

  // Node 2: DNS & Mail
  const dnssecEnabled = Boolean(checks.dnssec?.result?.enabled);
  const hasMx = Boolean(checks.mx?.result?.has_mx);
  const dmarcPolicy = checks.dmarc?.result?.policy;
  let n2Tone = "ok";
  if (
    byId.subdomain_takeover?.severity === "critical" ||
    byId.spf?.severity === "critical"
  ) {
    n2Tone = "crit";
  } else if (
    byId.dmarc?.severity === "warning" ||
    byId.spf?.severity === "warning" ||
    byId.dnssec?.severity === "warning"
  ) {
    n2Tone = "warn";
  }

  // Node 3: Edge / CDN & TLS / PQC / HTTP3
  const cdnList = meta.cdn_waf || [];
  const hstsPresent = Boolean(checks.headers?.result?.parsed?.hsts?.present);
  const http3Supported = Boolean(meta.http3_supported || checks.http3?.result?.http3_supported);
  const pqcReady = Boolean(meta.pqc_ready || checks.tls?.result?.pqc_ready);
  let n3Tone = "ok";
  if (
    byId.https?.severity === "critical" ||
    byId.tls?.severity === "critical" ||
    byId.cors_audit?.severity === "critical"
  ) {
    n3Tone = "crit";
  } else if (
    byId.https?.severity === "warning" ||
    byId.tls?.severity === "warning" ||
    byId.hsts?.severity === "warning" ||
    byId.cors_audit?.severity === "warning"
  ) {
    n3Tone = "warn";
  }

  // Node 4: Origin Infrastructure
  const ipv4List = meta.ipv4 || [];
  const ipv6List = meta.ipv6 || [];
  const primaryIp = ipv4List[0] || ipv6List[0] || "UNRESOLVED";
  const asnNum = meta.asn || checks.asn_intel?.result?.asn;
  const asnOrg = meta.asn_org || checks.asn_intel?.result?.org_name;
  let n4Tone = "ok";
  if (
    byId.exposed_files?.severity === "critical" ||
    byId.js_bundle_secrets?.severity === "critical"
  ) {
    n4Tone = "crit";
  } else if (
    byId.exposed_api_specs?.severity === "warning" ||
    byId.info_disclosure?.severity === "warning"
  ) {
    n4Tone = "warn";
  }

  return [
    {
      step: "01",
      title: "DOMAIN & REGISTRAR",
      tone: n1Tone,
      lines: [
        truncate(scanResult.domain, 25),
        `REG: ${truncate(meta.registrar || "RDAP N/A", 20)}`,
        daysExp != null ? `EXP: ${daysExp} DAYS` : "EXP: N/A",
      ],
    },
    {
      step: "02",
      title: "DNS & MAIL",
      tone: n2Tone,
      lines: [
        `NS: ${truncate((meta.nameservers || []).join(", ") || "N/A", 21)}`,
        `DNSSEC: ${dnssecEnabled ? "ENABLED" : "DISABLED"}`,
        `MAIL: ${hasMx ? "MX" : "NO MX"} · DMARC ${dmarcPolicy || "NONE"}`,
      ],
    },
    {
      step: "03",
      title: "EDGE / TLS / PQC",
      tone: n3Tone,
      lines: [
        truncate(cdnList.length ? cdnList.join(", ") : "DIRECT ORIGIN", 25),
        `TLS: ${meta.tls_version || "N/A"} · ${pqcReady ? "PQC" : "STD"} · ${http3Supported ? "H3" : "H2"}`,
        `HSTS: ${hstsPresent ? "ENABLED" : "MISSING"}`,
      ],
    },
    {
      step: "04",
      title: "ORIGIN INFRA",
      tone: n4Tone,
      lines: [
        truncate(primaryIp, 25),
        asnNum ? `ASN: AS${asnNum}` : "ASN: N/A",
        truncate(asnOrg || "HOSTING ORG N/A", 25),
      ],
    },
  ];
}

export default function AttackSurfaceMap({ scanResult, defaultOpen = true }) {
  const [isOpen, setIsOpen] = useState(defaultOpen);
  const nodes = useMemo(() => buildTopologyNodes(scanResult), [scanResult]);

  if (!scanResult) return null;

  const nodeW = 240;
  const nodeH = 132;
  const gap = 46;
  const startX = 16;
  const topY = 22;
  const totalW = startX * 2 + nodes.length * nodeW + (nodes.length - 1) * gap;

  return (
    <section className="topology-panel">
      <div className="topology-header">
        <div>
          <span className="topology-eyebrow">[ TOPOLOGY ]</span>
          <span className="topology-title">ATTACK SURFACE MAP</span>
        </div>

        <button
          type="button"
          className="telemetry-toggle no-print"
          onClick={() => setIsOpen((v) => !v)}
        >
          {isOpen ? "[ - ] COLLAPSE MAP" : "[ + ] EXPAND MAP"}
        </button>
      </div>

      {isOpen && (
        <div className="topology-svg-wrap">
          <svg
            viewBox={`0 0 ${totalW} 176`}
            className="topology-svg"
            role="img"
            aria-label={`Attack surface topology for ${scanResult.domain}`}
          >
            <defs>
              <marker
                id="topo-arrow"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#10B981" />
              </marker>
            </defs>

            {nodes.map((node, idx) => {
              const x = startX + idx * (nodeW + gap);
              const style = TONE_STYLES[node.tone] || TONE_STYLES.ok;
              const nextX = x + nodeW + gap;
              const midY = topY + nodeH / 2;

              return (
                <g key={node.step}>
                  {idx < nodes.length - 1 && (
                    <line
                      x1={x + nodeW + 4}
                      y1={midY}
                      x2={nextX - 6}
                      y2={midY}
                      stroke="#3F3F46"
                      strokeOpacity="0.6"
                      strokeWidth="1.5"
                      strokeDasharray="4 3"
                      markerEnd="url(#topo-arrow)"
                    />
                  )}

                  <rect
                    x={x}
                    y={topY}
                    width={nodeW}
                    height={nodeH}
                    rx="3"
                    fill="#111114"
                    stroke={style.stroke}
                    strokeWidth="1.2"
                  />

                  <rect
                    x={x}
                    y={topY}
                    width={nodeW}
                    height="28"
                    rx="2"
                    fill="#18181B"
                  />

                  <text
                    x={x + 12}
                    y={topY + 18}
                    fill="#10B981"
                    fontFamily="Courier New, monospace"
                    fontSize="10"
                    fontWeight="bold"
                  >
                    {node.step}
                  </text>

                  <text
                    x={x + 32}
                    y={topY + 18}
                    fill="#FAFAFA"
                    fontFamily="Courier New, monospace"
                    fontSize="10"
                    fontWeight="bold"
                    letterSpacing="0.8"
                  >
                    {node.title}
                  </text>

                  <rect
                    x={x + nodeW - 72}
                    y={topY + 6}
                    width="62"
                    height="16"
                    rx="2"
                    fill={style.badgeBg}
                  />
                  <text
                    x={x + nodeW - 41}
                    y={topY + 17}
                    textAnchor="middle"
                    fill={style.text}
                    fontFamily="Courier New, monospace"
                    fontSize="8.5"
                    fontWeight="bold"
                  >
                    {style.label}
                  </text>

                  {node.lines.map((line, lineIdx) => (
                    <text
                      key={lineIdx}
                      x={x + 12}
                      y={topY + 54 + lineIdx * 24}
                      fill={lineIdx === 0 ? "#e6efe8" : "#899a8f"}
                      fontFamily="Courier New, monospace"
                      fontSize={lineIdx === 0 ? "11.5" : "10"}
                      fontWeight={lineIdx === 0 ? "bold" : "normal"}
                    >
                      {line}
                    </text>
                  ))}
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </section>
  );
}
