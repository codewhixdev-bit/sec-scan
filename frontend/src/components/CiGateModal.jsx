import { useState } from "react";

export default function CiGateModal({ isOpen, onClose, domain, apiUrl }) {
  const [minScore, setMinScore] = useState(80);
  const [failOnCritical, setFailOnCritical] = useState(true);
  const [copied, setCopied] = useState(false);

  if (!isOpen || !domain) return null;

  const workflowYaml = `name: SEC//SCAN Security Gate

on:
  push:
    branches: [ main ]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'

jobs:
  sec-scan-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Run SEC//SCAN CI/CD Gate
        run: |
          STATUS=$(curl -sS -o response.json -w "%{http_code}" \\
            -X POST "${apiUrl}/api/ci/check" \\
            -H "Content-Type: application/json" \\
            -H "X-API-Key: \${{ secrets.SEC_SCAN_API_KEY }}" \\
            -d '{"domain":"${domain}","min_score":${minScore},"fail_on_critical":${failOnCritical}}')
          cat response.json
          test "$STATUS" -eq 200`;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(workflowYaml);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="modal-backdrop no-print" onClick={onClose}>
      <div className="badge-modal" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: 16 }}>
          <span>CI/CD SECURITY GATE</span>
          <button type="button" className="modal-close-btn" onClick={onClose}>
            ✕ CLOSE
          </button>
        </div>

        <div className="ci-controls">
          <div className="ci-slider-row">
            <label htmlFor="ci-min-score">
              MINIMUM SCORE THRESHOLD: <strong>{minScore}/100</strong>
            </label>
            <input
              id="ci-min-score"
              type="range"
              min="0"
              max="100"
              value={minScore}
              onChange={(e) => setMinScore(Number(e.target.value))}
            />
          </div>

          <label className="ci-checkbox-row">
            <input
              type="checkbox"
              checked={failOnCritical}
              onChange={(e) => setFailOnCritical(e.target.checked)}
            />
            <span>FAIL BUILD IF ANY CRITICAL FINDING IS DETECTED</span>
          </label>
        </div>

        <div className="badge-snippet-block">
          <div className="snippet-header">
            <span>.github/workflows/sec-scan.yml</span>
            <button
              type="button"
              className="copy-snippet-btn"
              onClick={handleCopy}
            >
              {copied ? "COPIED ✓" : "COPY WORKFLOW"}
            </button>
          </div>
          <pre>
            <code>{workflowYaml}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
