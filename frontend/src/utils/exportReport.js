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
    lines.push(`- **Recommended action:** ${f.recommendation}`);
    if (f.fix_snippet?.code) {
      lines.push("", "```" + (f.fix_snippet.language || ""), f.fix_snippet.code, "```");
    }
    lines.push("");
  }

  const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
  triggerDownload(blob, `sec-scan-${scanResult.domain}.md`);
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
