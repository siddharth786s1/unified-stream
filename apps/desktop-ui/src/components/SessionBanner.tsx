import { HostStatus } from "../types";

interface SessionBannerProps {
  status: HostStatus;
  busy: boolean;
  onDisconnect: () => void;
  onTriggerSas: () => void;
}

export function SessionBanner({
  status,
  busy,
  onDisconnect,
  onTriggerSas,
}: SessionBannerProps) {
  if (!status.sessionActive) {
    return null;
  }

  return (
    <div className="session-banner" role="alert" aria-live="polite">
      <div className="session-banner-info">
        <span className="live-dot" aria-hidden="true" />
        <div>
          <strong>Active Remote Session</strong>
          <span className="session-banner-meta">
            Streaming to {status.activePeerLabel ?? "Connected Peer"} • Desktop:{" "}
            {status.activeDesktop}
          </span>
        </div>
      </div>
      <div className="session-banner-actions">
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy}
          onClick={onTriggerSas}
        >
          Send Ctrl+Alt+Del
        </button>
        <button
          type="button"
          className="btn btn-danger"
          disabled={busy}
          onClick={onDisconnect}
        >
          Disconnect
        </button>
      </div>
    </div>
  );
}
