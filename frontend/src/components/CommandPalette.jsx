import { useEffect, useMemo, useRef, useState } from "react";
import { useIsMac } from "../hooks/useIsMac";
import { getGradeTone, getLetterGrade } from "../utils/scanInsights";

const DOMAIN_LIKE = /^[a-z0-9.-]+\.[a-z]{2,}$/i;

export default function CommandPalette({
  isOpen,
  onClose,
  history,
  hasResult,
  onRunScan,
  onSelectHistory,
  onNewScan,
  onOpenCompare,
  onOpenVerify,
  onFilterSeverity,
  onFilterCompliance,
  onSwitchTab,
}) {
  const isMac = useIsMac();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef(null);

  useEffect(() => {
    if (!isOpen) return undefined;
    const t = setTimeout(() => {
      setQuery("");
      setActiveIndex(0);
      inputRef.current?.focus();
    }, 0);
    return () => clearTimeout(t);
  }, [isOpen]);

  const sections = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    const groups = [];

    const quickItems = [];
    if (trimmed && DOMAIN_LIKE.test(trimmed)) {
      quickItems.push({
        id: `scan-${trimmed}`,
        label: `Scan typed domain: ${trimmed}`,
        hint: "Run audit",
        run: () => onRunScan?.(trimmed),
      });
    } else {
      quickItems.push({
        id: "action-new-scan",
        label: "Switch to Single Scan View",
        hint: "Target bar",
        run: () => onNewScan?.(),
      });
    }

    quickItems.push(
      {
        id: "action-compare",
        label: "Compare Two Domains",
        hint: "2-domain delta",
        run: () => onOpenCompare?.(),
      },
      {
        id: "action-verify",
        label: "Verify Signed Report",
        hint: "Ed25519 check",
        run: () => onOpenVerify?.(),
      },
      {
        id: "action-reset",
        label: "Reset Current Target",
        hint: "Clear view",
        run: () => onNewScan?.(),
      }
    );

    if (hasResult) {
      quickItems.push(
        {
          id: "tab-findings",
          label: "View Findings Explorer",
          hint: "Checks",
          run: () => onSwitchTab?.("findings"),
        },
        {
          id: "tab-chains",
          label: "View Compound Attack Chains",
          hint: "Exploit paths",
          run: () => onSwitchTab?.("chains"),
        },
        {
          id: "tab-topology",
          label: "View Topology & Supply Chain",
          hint: "ASN & scripts",
          run: () => onSwitchTab?.("topology"),
        },
        {
          id: "tab-waterfall",
          label: "View Redirect Waterfall",
          hint: "Hop timings",
          run: () => onSwitchTab?.("waterfall"),
        },
        {
          id: "sev-crit",
          label: "Filter Critical Findings",
          hint: "Severity",
          run: () => onFilterSeverity?.("critical"),
        },
        {
          id: "sev-warn",
          label: "Filter Warning Findings",
          hint: "Severity",
          run: () => onFilterSeverity?.("warning"),
        },
        {
          id: "comp-owasp",
          label: "Filter OWASP Top 10 Gaps",
          hint: "Compliance",
          run: () => onFilterCompliance?.("owasp"),
        }
      );
    }

    const filteredQuick = trimmed
      ? quickItems.filter(
          (item) =>
            item.id.startsWith("scan-") ||
            item.label.toLowerCase().includes(trimmed) ||
            item.hint.toLowerCase().includes(trimmed)
        )
      : quickItems;

    if (filteredQuick.length > 0) {
      groups.push({ title: "Quick Actions", items: filteredQuick });
    }

    const recentItems = (history || [])
      .map((item) => {
        const grade = getLetterGrade(item.score);
        return {
          id: `hist-${item.domain}`,
          label: item.domain,
          grade,
          gradeTone: getGradeTone(grade),
          score: item.score,
          run: () => onSelectHistory?.(item),
        };
      })
      .filter((item) =>
        !trimmed ? true : item.label.toLowerCase().includes(trimmed)
      );

    if (recentItems.length > 0) {
      groups.push({ title: "Recent Audits", items: recentItems });
    }

    return groups;
  }, [
    query,
    hasResult,
    history,
    onRunScan,
    onSelectHistory,
    onNewScan,
    onOpenCompare,
    onOpenVerify,
    onFilterSeverity,
    onFilterCompliance,
    onSwitchTab,
  ]);

  const flatActions = useMemo(
    () => sections.flatMap((sec) => sec.items),
    [sections]
  );

  if (!isOpen) return null;

  const safeIndex = Math.min(activeIndex, Math.max(0, flatActions.length - 1));

  const handleKeyDown = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((i) =>
        flatActions.length ? (i + 1) % flatActions.length : 0
      );
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((i) =>
        flatActions.length
          ? (i - 1 + flatActions.length) % flatActions.length
          : 0
      );
    } else if (e.key === "Enter" && flatActions[safeIndex]) {
      e.preventDefault();
      flatActions[safeIndex].run();
      onClose();
    }
  };

  let runningIndex = 0;

  return (
    <div
      className="cmdk-backdrop no-print"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="SEC//SCAN Command Palette"
    >
      <div
        className="cmdk-dialog"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="cmdk-input-row">
          <svg
            className="cmdk-search-icon"
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <circle cx="11" cy="11" r="8" />
            <line x1="21" y1="21" x2="16.65" y2="16.65" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            className="cmdk-input"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Type a domain to scan or search actions..."
            aria-label="Command palette search"
          />
          <kbd className="cmdk-kbd">ESC</kbd>
        </div>

        <div className="cmdk-list">
          {flatActions.length === 0 && (
            <div className="cmdk-empty">No matching actions or targets.</div>
          )}

          {sections.map((section) => (
            <div key={section.title} className="cmdk-section">
              <div className="cmdk-section-header">{section.title}</div>
              {section.items.map((item) => {
                const idx = runningIndex++;
                const isActive = idx === safeIndex;
                return (
                  <button
                    type="button"
                    key={item.id}
                    className={`cmdk-row ${isActive ? "is-active" : ""}`}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.run();
                      onClose();
                    }}
                  >
                    <span className="cmdk-row-label">{item.label}</span>
                    {item.grade ? (
                      <span className="cmdk-row-right">
                        <span className={`cmdk-grade tone-${item.gradeTone}`}>
                          {item.grade}
                        </span>
                        <span className="cmdk-row-hint">{item.score}/100</span>
                      </span>
                    ) : (
                      <span className="cmdk-row-hint">{item.hint}</span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </div>

        <div className="cmdk-footer">
          <span>↑↓ Navigate · ↵ Select · ESC Close</span>
          <span>Toggle: {isMac ? "⌘ K" : "Ctrl K"}</span>
        </div>
      </div>
    </div>
  );
}
