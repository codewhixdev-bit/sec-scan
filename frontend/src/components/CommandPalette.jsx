import { useEffect, useMemo, useRef, useState } from "react";
import { getLetterGrade } from "../utils/scanInsights";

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
  onFilterSeverity,
  onFilterCompliance,
  onSwitchTab,
}) {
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

  const actions = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    const list = [];

    if (trimmed && DOMAIN_LIKE.test(trimmed)) {
      list.push({
        id: `scan-${trimmed}`,
        group: "QUICK SCAN",
        label: `SCAN DOMAIN: ${trimmed}`,
        hint: "RUN DIAGNOSTIC",
        run: () => onRunScan(trimmed),
      });
    }

    if (hasResult) {
      list.push(
        {
          id: "tab-findings",
          group: "VIEW TAB",
          label: "VIEW: FINDINGS EXPLORER",
          hint: "ALL CHECKS",
          run: () => onSwitchTab?.("findings"),
        },
        {
          id: "tab-chains",
          group: "VIEW TAB",
          label: "VIEW: COMPOUND ATTACK CHAINS",
          hint: "EXPLOIT PATHS",
          run: () => onSwitchTab?.("chains"),
        },
        {
          id: "tab-topology",
          group: "VIEW TAB",
          label: "VIEW: TOPOLOGY & SUPPLY CHAIN",
          hint: "ASN & BLAST RADIUS",
          run: () => onSwitchTab?.("topology"),
        },
        {
          id: "tab-waterfall",
          group: "VIEW TAB",
          label: "VIEW: REDIRECT WATERFALL",
          hint: "HOP TIMINGS",
          run: () => onSwitchTab?.("waterfall"),
        },
        {
          id: "sev-all",
          group: "FILTER FINDINGS",
          label: "SHOW ALL FINDINGS",
          hint: "SEVERITY: ALL",
          run: () => onFilterSeverity("all"),
        },
        {
          id: "sev-crit",
          group: "FILTER FINDINGS",
          label: "FILTER CRITICAL ISSUES ONLY",
          hint: "SEVERITY: CRITICAL",
          run: () => onFilterSeverity("critical"),
        },
        {
          id: "sev-warn",
          group: "FILTER FINDINGS",
          label: "FILTER WARNINGS ONLY",
          hint: "SEVERITY: WARNING",
          run: () => onFilterSeverity("warning"),
        },
        {
          id: "sev-info",
          group: "FILTER FINDINGS",
          label: "FILTER SECURE / PASSING",
          hint: "SEVERITY: SECURE",
          run: () => onFilterSeverity("info"),
        },
        {
          id: "comp-owasp",
          group: "COMPLIANCE",
          label: "FILTER: OWASP TOP 10",
          hint: "A02 / A05 / A06",
          run: () => onFilterCompliance?.("owasp"),
        },
        {
          id: "comp-pci",
          group: "COMPLIANCE",
          label: "FILTER: PCI-DSS v4.0",
          hint: "REQ 4.2 / 6.4",
          run: () => onFilterCompliance?.("pci_dss"),
        },
        {
          id: "comp-soc2",
          group: "COMPLIANCE",
          label: "FILTER: SOC2 BASELINE",
          hint: "CC6 / CC7",
          run: () => onFilterCompliance?.("soc2"),
        }
      );
    }

    list.push({
      id: "mode-single",
      group: "WORKSPACE",
      label: "SWITCH TO SINGLE SCAN VIEW",
      hint: "RESET TARGET",
      run: onNewScan,
    });

    if (history.length >= 2) {
      list.push({
        id: "mode-compare",
        group: "WORKSPACE",
        label: `COMPARE RECENT DOMAINS (${history[0].domain} vs ${history[1].domain})`,
        hint: "2-DOMAIN DELTA",
        run: onOpenCompare,
      });
    }

    for (const item of history) {
      list.push({
        id: `hist-${item.domain}`,
        group: "RECENT TARGETS",
        label: item.domain,
        hint: `${getLetterGrade(item.score)} · ${item.score}/100`,
        run: () => onSelectHistory(item),
      });
    }

    if (!trimmed) return list;

    return list.filter(
      (a) =>
        a.id.startsWith("scan-") ||
        a.label.toLowerCase().includes(trimmed) ||
        a.group.toLowerCase().includes(trimmed)
    );
  }, [
    query,
    hasResult,
    history,
    onRunScan,
    onSelectHistory,
    onNewScan,
    onOpenCompare,
    onFilterSeverity,
    onFilterCompliance,
    onSwitchTab,
  ]);

  if (!isOpen) return null;

  const safeIndex = Math.min(activeIndex, Math.max(0, actions.length - 1));

  const handleKeyDown = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((i) => (actions.length ? (i + 1) % actions.length : 0));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((i) =>
        actions.length ? (i - 1 + actions.length) % actions.length : 0
      );
    } else if (e.key === "Enter" && actions[safeIndex]) {
      e.preventDefault();
      actions[safeIndex].run();
      onClose();
    }
  };

  return (
    <div className="modal-backdrop no-print" onClick={onClose}>
      <div
        className="palette-modal"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="palette-input-row">
          <span className="input-prefix">&gt;</span>
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="TYPE A DOMAIN TO SCAN OR SEARCH COMMANDS..."
          />
          <span className="palette-esc">ESC</span>
        </div>

        <div className="palette-list">
          {actions.length === 0 && (
            <div className="palette-empty">NO MATCHING COMMANDS OR TARGETS</div>
          )}

          {actions.map((item, idx) => (
            <button
              type="button"
              key={item.id}
              className={`palette-item ${idx === safeIndex ? "active" : ""}`}
              onMouseEnter={() => setActiveIndex(idx)}
              onClick={() => {
                item.run();
                onClose();
              }}
            >
              <div>
                <span className="palette-group">{item.group}</span>
                <span className="palette-label">{item.label}</span>
              </div>
              <span className="palette-hint">{item.hint}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
