import { useState } from "react";

export default function BadgeModal({ isOpen, onClose, domain, apiUrl }) {
  const [copiedType, setCopiedType] = useState(null);

  if (!isOpen || !domain) return null;

  const badgeSrc = `${apiUrl}/api/badge/${encodeURIComponent(domain)}.svg`;
  const reportHref = `${window.location.origin}/?domain=${encodeURIComponent(domain)}`;

  const markdownSnippet = `[![SEC//SCAN Security Score](${badgeSrc})](${reportHref})`;
  const htmlSnippet = `<a href="${reportHref}"><img src="${badgeSrc}" alt="SEC//SCAN Security Score" /></a>`;

  const copyText = async (type, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedType(type);
      setTimeout(() => setCopiedType(null), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="modal-backdrop no-print" onClick={onClose}>
      <div className="badge-modal" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: 16 }}>
          <span>EMBEDDABLE SECURITY BADGE</span>
          <button type="button" className="modal-close-btn" onClick={onClose}>
            ✕ CLOSE
          </button>
        </div>

        <div className="badge-preview-box">
          <img src={badgeSrc} alt={`SEC//SCAN Badge for ${domain}`} />
        </div>

        <div className="badge-snippet-block">
          <div className="snippet-header">
            <span>MARKDOWN (README.md)</span>
            <button
              type="button"
              className="copy-snippet-btn"
              onClick={() => copyText("md", markdownSnippet)}
            >
              {copiedType === "md" ? "COPIED ✓" : "COPY"}
            </button>
          </div>
          <pre>
            <code>{markdownSnippet}</code>
          </pre>
        </div>

        <div className="badge-snippet-block">
          <div className="snippet-header">
            <span>HTML EMBED</span>
            <button
              type="button"
              className="copy-snippet-btn"
              onClick={() => copyText("html", htmlSnippet)}
            >
              {copiedType === "html" ? "COPIED ✓" : "COPY"}
            </button>
          </div>
          <pre>
            <code>{htmlSnippet}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
