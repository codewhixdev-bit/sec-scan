export function getLetterGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function getGradeTone(grade) {
  if (grade === "A+" || grade === "A") return "grade-high";
  if (grade === "B" || grade === "C") return "grade-mid";
  return "grade-low";
}

const IMPACT_ORDER = [
  "https",
  "tls",
  "exposed_files",
  "subdomain_takeover",
  "cors_audit",
  "cookies",
  "dmarc",
  "spf",
  "csp",
  "hsts",
  "clickjacking",
  "x_content_type_options",
  "dkim",
  "mixed_content",
];

export function buildExecutiveSummary(scanResult) {
  if (!scanResult) return "";

  const categories = Object.values(scanResult.categories || {}).filter(
    (c) => c && c.score !== null && c.score !== undefined
  );
  let strongestLabel = "core security controls";
  let strongestScore = null;
  if (categories.length) {
    const sorted = [...categories].sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return (b.passed || 0) - (a.passed || 0);
    });
    strongestLabel = sorted[0].label;
    strongestScore = sorted[0].score;
  }

  const passedCount = scanResult.summary?.passed ?? 0;
  const totalCount = (scanResult.findings || []).length;
  const sentence1 =
    strongestScore !== null
      ? `${scanResult.domain} passed ${passedCount} of ${totalCount} diagnostic checks, led by ${strongestLabel} at ${strongestScore}%.`
      : `${scanResult.domain} passed ${passedCount} of ${totalCount} passive security checks.`;

  const actionable = (scanResult.findings || []).filter(
    (f) => f.severity === "critical" || f.severity === "warning"
  );

  if (!actionable.length) {
    return `${sentence1} No critical or warning-level misconfigurations were detected across transport, browser headers, email, or exposure checks.`;
  }

  const ranked = [...actionable].sort((a, b) => {
    const sevWeight = { critical: 0, warning: 1 };
    const sa = sevWeight[a.severity] ?? 2;
    const sb = sevWeight[b.severity] ?? 2;
    if (sa !== sb) return sa - sb;
    const ia = IMPACT_ORDER.indexOf(a.id);
    const ib = IMPACT_ORDER.indexOf(b.id);
    return (ia === -1 ? 999 : ia) - (ib === -1 ? 999 : ib);
  });

  const top = ranked[0];
  const sevTag = top.severity === "critical" ? "critical risk" : "highest-impact gap";
  return `${sentence1} Priority remediation should target "${top.title}" (${sevTag})—${top.recommendation || top.remediation || "apply the recommended configuration"}`;
}

export function buildRedirectWaterfall(scanResult) {
  const httpsCheck = scanResult?.checks?.https?.result;
  if (!httpsCheck) return [];

  const nodes = [];
  const chain = Array.isArray(httpsCheck.redirect_chain)
    ? httpsCheck.redirect_chain
    : [];

  for (const hop of chain) {
    nodes.push({
      url: hop.from,
      statusCode: hop.status_code,
      latencyMs: hop.latency_ms ?? null,
      tone:
        hop.status_code === 301 || hop.status_code === 308
          ? "hop-good"
          : "hop-warn",
    });
  }

  if (httpsCheck.https_available && httpsCheck.https_final_url) {
    const code = httpsCheck.https_status_code || 200;
    nodes.push({
      url: httpsCheck.https_final_url,
      statusCode: code,
      latencyMs: httpsCheck.response_time_ms ?? null,
      tone: code >= 200 && code < 400 ? "hop-good" : "hop-bad",
    });
  } else if (httpsCheck.http_available) {
    const code = httpsCheck.http_status_code || 200;
    nodes.push({
      url: httpsCheck.http_final_url || `http://${scanResult.domain}`,
      statusCode: code,
      latencyMs: null,
      tone: "hop-bad",
    });
  } else {
    nodes.push({
      url: `https://${scanResult.domain}`,
      statusCode: "ERR",
      latencyMs: null,
      tone: "hop-bad",
    });
  }

  return nodes;
}
