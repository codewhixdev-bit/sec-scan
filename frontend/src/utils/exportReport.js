import { getRemediationPresets } from "./remediationPresets";

export function downloadJsonReport(scanResult) {
  const blob = new Blob([JSON.stringify(scanResult, null, 2)], {
    type: "application/json",
  });
  triggerDownload(blob, `sec-scan-${scanResult.domain}.json`);
}

export function downloadMarkdownReport(scanResult) {
  const lines = [
    `# SEC//SCAN Security Report: ${scanResult.domain}`,
    "",
    `- **Score:** ${scanResult.score}/100`,
    `- **Scanned At:** ${scanResult.meta?.scanned_at || new Date().toISOString()}`,
    `- **Summary:** ${scanResult.summary?.critical ?? 0} Critical | ${scanResult.summary?.warnings ?? 0} Warnings | ${scanResult.summary?.passed ?? 0} Secure | ${scanResult.summary?.not_checked ?? 0} Not Checked`,
    "",
  ];

  if (scanResult.meta) {
    lines.push("## Target Telemetry");
    if (scanResult.meta.ipv4?.length) {
      lines.push(`- **IPv4:** ${scanResult.meta.ipv4.join(", ")}`);
    }
    if (scanResult.meta.tls_version) {
      lines.push(`- **TLS:** ${scanResult.meta.tls_version}`);
    }
    if (scanResult.meta.cdn_waf?.length) {
      lines.push(`- **Edge / CDN:** ${scanResult.meta.cdn_waf.join(", ")}`);
    }
    if (scanResult.meta.registrar) {
      lines.push(`- **Registrar:** ${scanResult.meta.registrar}`);
    }
    lines.push("");
  }

  lines.push("## Findings", "");

  for (const [idx, f] of (scanResult.findings || []).entries()) {
    lines.push(`### ${idx + 1}. [${(f.severity || "info").toUpperCase()}] ${f.title}`);
    lines.push(`- **Category:** ${f.category || "general"}`);
    lines.push(`- **Analysis:** ${f.summary}`);
    lines.push(`- **Why it matters:** ${f.why_it_matters}`);
    lines.push(`- **Recommended action:** ${f.remediation || f.recommendation}`);
    if (f.fix_snippet?.code) {
      lines.push("", "```" + (f.fix_snippet.language || ""), f.fix_snippet.code, "```");
    }
    lines.push("");
  }

  const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
  triggerDownload(blob, `sec-scan-${scanResult.domain}.md`);
}

export function downloadHardeningPack(scanResult) {
  const issues = (scanResult.findings || []).filter(
    (f) => f.severity === "critical" || f.severity === "warning"
  );

  const httpFixes = [];
  const dnsFixes = [];
  const checklistFixes = [];

  for (const f of issues) {
    const presets = getRemediationPresets(f);
    const nginxOrFirst = presets.find((p) => p.id === "nginx") || presets[0];

    if (f.category === "email_auth" || f.category === "dns_security") {
      if (nginxOrFirst?.code) {
        dnsFixes.push(`# [${f.severity.toUpperCase()}] ${f.title}\n${nginxOrFirst.code}`);
      } else {
        checklistFixes.push(
          `# [${f.severity.toUpperCase()}] ${f.title}\n# Action: ${f.remediation || f.recommendation}`
        );
      }
    } else if (nginxOrFirst?.code) {
      httpFixes.push(`# [${f.severity.toUpperCase()}] ${f.title}\n${nginxOrFirst.code}`);
    } else {
      checklistFixes.push(
        `# [${f.severity.toUpperCase()}] ${f.title}\n# Action: ${f.remediation || f.recommendation}`
      );
    }
  }

  const bundle = [
    `# ============================================================================`,
    `# SEC//SCAN BULK HARDENING PACK`,
    `# TARGET: ${scanResult.domain} | SCORE: ${scanResult.score}/100`,
    `# GENERATED: ${new Date().toISOString()}`,
    `# ISSUES COVERED: ${issues.length} (${scanResult.summary?.critical ?? 0} CRITICAL, ${scanResult.summary?.warnings ?? 0} WARNING)`,
    `# ============================================================================`,
    "",
    `# ----------------------------------------------------------------------------`,
    `# SECTION 01 // HTTP SECURITY HEADERS & SERVER CONFIG (NGINX / EDGE)`,
    `# ----------------------------------------------------------------------------`,
    ...(httpFixes.length ? httpFixes : ["# No pending HTTP/Server header remediations."]),
    "",
    `# ----------------------------------------------------------------------------`,
    `# SECTION 02 // DNS & EMAIL AUTHENTICATION RECORDS (ZONE FILE)`,
    `# ----------------------------------------------------------------------------`,
    ...(dnsFixes.length ? dnsFixes : ["# No pending DNS/Email record remediations."]),
    "",
    `# ----------------------------------------------------------------------------`,
    `# SECTION 03 // MANUAL / INFRASTRUCTURE CHECKLIST`,
    `# ----------------------------------------------------------------------------`,
    ...(checklistFixes.length
      ? checklistFixes
      : ["# No additional manual remediation items."]),
    "",
  ].join("\n\n");

  const blob = new Blob([bundle], { type: "text/plain;charset=utf-8" });
  triggerDownload(blob, `sec-scan-${scanResult.domain}-hardening.conf`);
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
