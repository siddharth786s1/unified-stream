import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ClientPanel, ConnectRequest } from "./components/ClientPanel";
import { HostPanel } from "./components/HostPanel";
import { SessionBanner } from "./components/SessionBanner";
import { ClientStatsView, HostStatus, SavedPc } from "./types";

const SAVED_PCS_KEY = "unified_stream_saved_pcs";

const DEFAULT_STATUS: HostStatus = {
  serviceRunning: false,
  peerId: "0021",
  sessionActive: false,
  activePeerLabel: null,
  activeDesktop: "Default",
  hasPinOrPassword: false,
  totpEnabled: false,
};

function loadSavedPcs(): SavedPc[] {
  try {
    const raw = localStorage.getItem(SAVED_PCS_KEY);
    return raw ? (JSON.parse(raw) as SavedPc[]) : [];
  } catch {
    return [];
  }
}

export function App() {
  const [tab, setTab] = useState<"host" | "client">("host");
  const [status, setStatus] = useState<HostStatus>(DEFAULT_STATUS);
  const [clientStats, setClientStats] = useState<ClientStatsView | null>(null);
  const [savedPcs, setSavedPcs] = useState<SavedPc[]>(loadSavedPcs);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await invoke<HostStatus>("get_host_status");
      setStatus(next);
    } catch {
      // Running in browser preview without Tauri runtime.
    }
  }, []);

  useEffect(() => {
    void refreshStatus();

    let unlistenStatus: (() => void) | undefined;
    void listen<HostStatus>("host-status", (event) => {
      setStatus(event.payload);
    }).then((fn) => {
      unlistenStatus = fn;
    });

    let unlistenStats: (() => void) | undefined;
    void listen<ClientStatsView>("client-stats", (event) => {
      setClientStats(event.payload);
    }).then((fn) => {
      unlistenStats = fn;
    });

    let unlistenError: (() => void) | undefined;
    void listen<string>("client-error", (event) => {
      setErrorMsg(event.payload);
    }).then((fn) => {
      unlistenError = fn;
    });

    return () => {
      if (unlistenStatus) unlistenStatus();
      if (unlistenStats) unlistenStats();
      if (unlistenError) unlistenError();
    };
  }, [refreshStatus]);

  const handleSetPin = async (pin: string | null) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await invoke("set_host_pin", { pin });
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnectHost = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await invoke("disconnect_host_session");
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerSas = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await invoke("trigger_host_sas");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConnect = async (req: ConnectRequest) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await invoke("connect_to_peer", { req });
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSavePc = (pc: SavedPc) => {
    const next = [pc, ...savedPcs.filter((p) => p.peerId !== pc.peerId)];
    setSavedPcs(next);
    localStorage.setItem(SAVED_PCS_KEY, JSON.stringify(next));
  };

  const handleRemovePc = (peerId: string) => {
    const next = savedPcs.filter((p) => p.peerId !== peerId);
    setSavedPcs(next);
    localStorage.setItem(SAVED_PCS_KEY, JSON.stringify(next));
  };

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand">
          <span className="brand-badge">0021</span>
          <div>
            <h1>Unified Stream</h1>
            <span className="muted">Zero-Idle Low-Latency Remote Gaming</span>
          </div>
        </div>

        <nav className="tabs" aria-label="Primary Mode">
          <button
            type="button"
            className={`tab ${tab === "host" ? "active" : ""}`}
            onClick={() => setTab("host")}
          >
            My PC (Host)
          </button>
          <button
            type="button"
            className={`tab ${tab === "client" ? "active" : ""}`}
            onClick={() => setTab("client")}
          >
            Connect to PC (Client)
          </button>
        </nav>
      </header>

      <SessionBanner
        status={status}
        busy={busy}
        onDisconnect={() => void handleDisconnectHost()}
        onTriggerSas={() => void handleTriggerSas()}
      />

      {errorMsg && (
        <div className="error-banner" role="alert">
          <span>{errorMsg}</span>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setErrorMsg(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <main className="app-main">
        {tab === "host" ? (
          <HostPanel
            status={status}
            busy={busy}
            onSetPin={handleSetPin}
            onRefresh={() => void refreshStatus()}
          />
        ) : (
          <ClientPanel
            busy={busy}
            savedPcs={savedPcs}
            clientStats={clientStats}
            onConnect={handleConnect}
            onSavePc={handleSavePc}
            onRemovePc={handleRemovePc}
          />
        )}
      </main>
    </div>
  );
}

export default App;
