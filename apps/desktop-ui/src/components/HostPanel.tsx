import { useState } from "react";
import { HostStatus } from "../types";

interface HostPanelProps {
  status: HostStatus;
  busy: boolean;
  onSetPin: (pin: string | null) => Promise<void>;
  onRefresh: () => void;
}

export function HostPanel({ status, busy, onSetPin, onRefresh }: HostPanelProps) {
  const [pinInput, setPinInput] = useState("");
  const [consentOpen, setConsentOpen] = useState(false);
  const [pendingPin, setPendingPin] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleCopyPeerId = async () => {
    try {
      await navigator.clipboard.writeText(status.peerId);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts.
    }
  };

  const requestPinChange = (pin: string | null) => {
    setPendingPin(pin);
    if (pin !== null && pin.trim().length > 0) {
      setConsentOpen(true);
    } else {
      void onSetPin(null);
    }
  };

  const confirmConsent = async () => {
    setConsentOpen(false);
    await onSetPin(pendingPin);
    setPinInput("");
    setPendingPin(null);
  };

  return (
    <section className="panel" aria-label="My PC Host Settings">
      <div className="card">
        <div className="card-header">
          <div>
            <h2>This PC (Host)</h2>
            <p className="muted">
              Zero-idle host: capture &amp; encode stay at 0% until an authenticated peer connects.
            </p>
          </div>
          <span
            className={`status-pill ${
              status.sessionActive ? "status-active" : "status-idle"
            }`}
          >
            {status.sessionActive
              ? `Streaming to ${status.activePeerLabel ?? "Peer"}`
              : "Idle (0% capture)"}
          </span>
        </div>

        <div className="peer-id-box">
          <div>
            <span className="label">Your Peer ID</span>
            <div className="peer-id-value">{status.peerId || "0021"}</div>
          </div>
          <div className="peer-id-actions">
            <button type="button" className="btn btn-secondary" onClick={handleCopyPeerId}>
              {copied ? "Copied" : "Copy ID"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={onRefresh}
            >
              Refresh
            </button>
          </div>
        </div>

        <div className="status-grid">
          <div className="stat-item">
            <span className="label">Host Service</span>
            <span>{status.serviceRunning ? "Connected (IPC)" : "Offline"}</span>
          </div>
          <div className="stat-item">
            <span className="label">Input Desktop</span>
            <span>{status.activeDesktop}</span>
          </div>
          <div className="stat-item">
            <span className="label">Auth Policy</span>
            <span>
              {status.hasPinOrPassword ? "PIN / Password Set" : "No PIN Set"}
              {status.totpEnabled ? " + TOTP 2FA" : ""}
            </span>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Pairing PIN &amp; Unattended Access</h3>
        <p className="muted">
          Set a temporary pairing PIN to allow a client to authenticate over X25519 + AES-256-GCM.
        </p>
        <div className="form-row">
          <input
            type="password"
            value={pinInput}
            onChange={(e) => setPinInput(e.target.value)}
            placeholder="Enter pairing PIN (e.g. 6+ digits)"
            aria-label="Pairing PIN"
            disabled={busy || !status.serviceRunning}
          />
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !status.serviceRunning || pinInput.trim().length === 0}
            onClick={() => requestPinChange(pinInput.trim())}
          >
            Enable PIN
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy || !status.serviceRunning || !status.hasPinOrPassword}
            onClick={() => requestPinChange(null)}
          >
            Clear PIN
          </button>
        </div>
      </div>

      <div className="card subtle">
        <h3>Virtual Controller Driver (Optional)</h3>
        <p className="muted">
          Xbox 360 gamepad passthrough requires the signed ViGEmBus driver. Run{" "}
          <code>scripts/install-drivers.ps1</code> from an elevated PowerShell prompt if needed.
        </p>
      </div>

      {consentOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="consent-title">
          <div className="modal">
            <h3 id="consent-title">Explicit Remote Access Consent</h3>
            <p>
              Enabling a pairing PIN allows any remote peer who presents this PIN (and TOTP if
              configured) to view your display and send keyboard, mouse, and controller input.
            </p>
            <p className="muted">
              An active-session banner and system tray indicator will remain visible for the entire
              duration of every remote session.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  setConsentOpen(false);
                  setPendingPin(null);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void confirmConsent()}
              >
                I Consent — Set PIN
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
