import { useRef, useState, type RefObject } from "react";
import { createPortal } from "react-dom";

import { useBodyScrollLock, useModalFocus } from "../lib/modalScrollLock";
import { SEVERITY_ORDER, severityLabel, type FindingSeverity } from "./ui/SeverityTag";

export function EngagementExportDialog({ exporting, error, onClose, onExport, triggerRef }: {
  exporting: boolean;
  error: string | null;
  onClose: () => void;
  onExport: (minimumSeverity?: FindingSeverity) => void;
  triggerRef: RefObject<HTMLButtonElement | null>;
}) {
  const [minimumSeverity, setMinimumSeverity] = useState<FindingSeverity>("medium");
  const panelRef = useRef<HTMLDivElement>(null);
  const close = () => {
    if (!exporting) onClose();
  };
  useModalFocus(panelRef, close, true, triggerRef);
  useBodyScrollLock();

  return createPortal(
    <div className="engagement-export-overlay" onClick={(event) => {
      if (event.target === event.currentTarget) close();
    }}>
      <div
        ref={panelRef}
        className="engagement-export-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="engagement-export-title"
        aria-describedby="engagement-export-description"
        tabIndex={-1}
      >
        <h2 id="engagement-export-title">Export report</h2>
        <p id="engagement-export-description">Download an HTML handoff of current findings, including those awaiting verification.</p>
        <label>
          Minimum severity
          <select className="filter-select" value={minimumSeverity} disabled={exporting}
            onChange={(event) => setMinimumSeverity(event.currentTarget.value as FindingSeverity)}>
            {SEVERITY_ORDER.map((severity) => (
              <option key={severity} value={severity}>
                {severityLabel(severity)}{severity === "critical" ? "" : "+"}
              </option>
            ))}
          </select>
        </label>
        <button type="button" className="primary-button" disabled={exporting} onClick={() => onExport(minimumSeverity)}>
          Download findings handoff
        </button>
        <footer>
          <button type="button" className="ghost-button" disabled={exporting} onClick={close}>Cancel</button>
          <button type="button" className="ghost-button" disabled={exporting} onClick={() => onExport()}>
            Export full draft report
          </button>
        </footer>
        {exporting && <p role="status">Preparing export…</p>}
        {error && <p role="alert" className="engagement-export-error">{error}</p>}
      </div>
    </div>,
    document.body,
  );
}
