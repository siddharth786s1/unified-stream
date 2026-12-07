export interface HostStatus {
  serviceRunning: boolean;
  peerId: string;
  sessionActive: boolean;
  activePeerLabel: string | null;
  activeDesktop: string;
  hasPinOrPassword: boolean;
  totpEnabled: boolean;
}

export interface SavedPc {
  peerId: string;
  alias: string;
  directAddr?: string;
  signalUrl?: string;
  pinnedKeyHex?: string;
}

export interface ClientStatsView {
  connected: boolean;
  targetPeer: string | null;
  fps: number;
  rttMs: number;
  transport: string;
  fecRecovered: number;
}
