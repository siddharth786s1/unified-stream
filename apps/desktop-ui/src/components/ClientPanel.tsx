import { FormEvent, useState } from "react";
import { ClientStatsView, SavedPc } from "../types";

export interface ConnectRequest {
  peerId: string;
  secret: string;
  totpCode: string;
  directAddr: string;
  signalUrl: string;
  pinnedKeyHex: string;
  codec: "H264" | "HEVC";
  bitrateMbps: number;
  fullscreen: boolean;
}

interface ClientPanelProps {
  busy: boolean;
  savedPcs: SavedPc[];
  clientStats: ClientStatsView | null;
  onConnect: (req: ConnectRequest) => Promise<void>;
  onSavePc: (pc: SavedPc) => void;
  onRemovePc: (peerId: string) => void;
}

export function ClientPanel({
  busy,
  savedPcs,
  clientStats,
  onConnect,
  onSavePc,
  onRemovePc,
}: ClientPanelProps) {
  const [peerId, setPeerId] = useState("0021");
  const [secret, setSecret] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [directAddr, setDirectAddr] = useState("");
  const [signalUrl, setSignalUrl] = useState("");
  const [pinnedKeyHex, setPinnedKeyHex] = useState("");
  const [codec, setCodec] = useState<"H264" | "HEVC">("H264");
  const [bitrateMbps, setBitrateMbps] = useState(20);
  const [fullscreen, setFullscreen] = useState(false);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void onConnect({
      peerId: peerId.trim(),
      secret,
      totpCode: totpCode.trim(),
      directAddr: directAddr.trim(),
      signalUrl: signalUrl.trim(),
      pinnedKeyHex: pinnedKeyHex.trim(),
      codec,
      bitrateMbps,
      fullscreen,
    });
  };

  const handleSaveCurrent = () => {
    const trimmed = peerId.trim();
    if (!trimmed) return;
    onSavePc({
      peerId: trimmed,
      alias: trimmed === "0021" ? "Primary Gaming PC" : `PC ${trimmed}`,
      directAddr: directAddr.trim() || undefined,
      signalUrl: signalUrl.trim() || undefined,
      pinnedKeyHex: pinnedKeyHex.trim() || undefined,
    });
  };

  const applySavedPc = (pc: SavedPc) => {
    setPeerId(pc.peerId);
    setDirectAddr(pc.directAddr ?? "");
    setSignalUrl(pc.signalUrl ?? "");
    setPinnedKeyHex(pc.pinnedKeyHex ?? "");
  };

  return (
    <section className="panel" aria-label="Connect to PC Client">
      <form className="card" onSubmit={handleSubmit}>
        <div className="card-header">
          <div>
            <h2>Connect to PC</h2>
            <p className="muted">
              Enter a Peer ID (<code>0021</code> or <code>0021-XXXXXX</code>) to launch the
              hardware-decoded stream window.
            </p>
          </div>
        </div>

        <div className="form-grid">
          <label className="field">
            <span>Target Peer ID</span>
            <input
              type="text"
              value={peerId}
              onChange={(e) => setPeerId(e.target.value)}
              placeholder="0021 or 0021-XXXXXX"
              required
            />
          </label>

          <label className="field">
            <span>PIN / Password</span>
            <input
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Host PIN or unattended password"
              required
            />
          </label>

          <label className="field">
            <span>TOTP 2FA (Optional)</span>
            <input
              type="text"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="6-digit code"
            />
          </label>

          <label className="field">
            <span>Direct LAN Address (Optional)</span>
            <input
              type="text"
              value={directAddr}
              onChange={(e) => setDirectAddr(e.target.value)}
              placeholder="192.168.1.50:9443"
            />
          </label>

          <label className="field">
            <span>Signal Relay URL (Optional)</span>
            <input
              type="text"
              value={signalUrl}
              onChange={(e) => setSignalUrl(e.target.value)}
              placeholder="wss://relay.example.com/ws"
            />
          </label>

          <label className="field">
            <span>Pinned Server Key Hex (Optional)</span>
            <input
              type="text"
              value={pinnedKeyHex}
              onChange={(e) => setPinnedKeyHex(e.target.value)}
              placeholder="64 hex chars (SHA-256 leaf pin)"
            />
          </label>

          <label className="field">
            <span>Video Codec</span>
            <select
              value={codec}
              onChange={(e) => setCodec(e.target.value as "H264" | "HEVC")}
            >
              <option value="H264">H.264 (AVC)</option>
              <option value="HEVC">H.265 (HEVC)</option>
            </select>
          </label>

          <label className="field">
            <span>Max Bitrate (Mbps)</span>
            <input
              type="number"
              min={2}
              max={150}
              value={bitrateMbps}
              onChange={(e) => setBitrateMbps(Number(e.target.value) || 20)}
            />
          </label>
        </div>

        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={fullscreen}
            onChange={(e) => setFullscreen(e.target.checked)}
          />
          <span>Start in Borderless Fullscreen (Exit anytime with Ctrl+Alt+Shift+Q)</span>
        </label>

        <div className="form-actions">
          <button type="submit" className="btn btn-primary btn-play" disabled={busy}>
            {busy ? "Connecting..." : "Play"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={handleSaveCurrent}
          >
            Save PC
          </button>
        </div>
      </form>

      {clientStats && clientStats.connected && (
        <div className="card">
          <h3>Active Client Stream</h3>
          <div className="status-grid">
            <div className="stat-item">
              <span className="label">Target</span>
              <span>{clientStats.targetPeer ?? "Peer"}</span>
            </div>
            <div className="stat-item">
              <span className="label">FPS</span>
              <span>{clientStats.fps.toFixed(1)}</span>
            </div>
            <div className="stat-item">
              <span className="label">RTT</span>
              <span>{clientStats.rttMs.toFixed(1)} ms</span>
            </div>
            <div className="stat-item">
              <span className="label">Transport</span>
              <span>{clientStats.transport}</span>
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <h3>Saved PCs</h3>
        {savedPcs.length === 0 ? (
          <p className="muted">No saved PCs yet. Save a Peer ID above for one-click launch.</p>
        ) : (
          <ul className="saved-list">
            {savedPcs.map((pc) => (
              <li key={pc.peerId} className="saved-item">
                <div>
                  <strong>{pc.alias}</strong>
                  <span className="saved-meta">
                    {pc.peerId}
                    {pc.directAddr ? ` • LAN ${pc.directAddr}` : ""}
                  </span>
                </div>
                <div className="saved-actions">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => applySavedPc(pc)}
                  >
                    Select
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => onRemovePc(pc.peerId)}
                  >
                    Remove
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
