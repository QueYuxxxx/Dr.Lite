export type ConnectionState =
  | "DISCONNECTED"
  | "PORT_CONFLICT"
  | "AUTHENTICATING"
  | "PROBING"
  | "ONLINE"
  | "RECONNECTING";

export type ProbeKind = "ONLINE" | "PORTAL" | "NO_INTERNET" | "NO_IP";

export type AuthMode = "wireless" | "wired";

export interface ProbeResult {
  kind: ProbeKind;
  latency_ms: number | null;
  detail: string;
  portal_url?: string | null;
}

export interface ClientSnapshot {
  state: ConnectionState;
  status_text: string;
  server_ip: string;
  client_ip: string | null;
  client_ipv6: string | null;
  mac: string | null;
  adapter_name: string | null;
  active_mode: string | null;
  online_seconds: number;
  last_heartbeat_at: string | null;
  last_probe: ProbeResult | null;
  last_error: string | null;
  reconnect_count: number;
}

export interface UiConfig {
  username: string;
  password: string;
  server_ip: string;
  auto_login: boolean;
  auto_reconnect: boolean;
  ipv6_enabled: boolean;
  auth_mode: AuthMode;
  selected_adapter: string | null;
}

export interface NetworkAdapterInfo {
  name: string;
  description: string;
  if_type: number;
  if_index?: number;
  ipv4: string | null;
  ipv6: string | null;
  mac: string;
  mac_bytes: number[];
  is_ethernet: boolean;
  is_wifi: boolean;
  is_virtual?: boolean;
}

export interface UpdateInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  download_url: string;
  release_notes: string;
  source: string;
  sha256?: string | null;
}

export interface CheckupItem {
  key: string;
  label: string;
  status: "ok" | "warn" | "err";
  value: string;
}

export interface NetworkCheckup {
  summary: string;
  items: CheckupItem[];
}
