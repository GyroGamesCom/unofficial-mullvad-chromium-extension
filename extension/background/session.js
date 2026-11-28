/**
 * In-memory connection bookkeeping shared by the connection state machine,
 * account actions and lifecycle handlers. Lost when the worker is evicted;
 * the persisted part of the state lives in store.js.
 */

export const session = {
  /** The user wants the tunnel up (drives automatic recovery). */
  desiredConnected: false,
  /** Pending reconnect attempt (setTimeout handle). */
  reconnectTimer: null,
  /** Attempts made in the current reconnect run. */
  reconnectAttempts: 0,
  /** A reconnect run is in progress. */
  reconnecting: false,
  /** Short grace timer after the native port drops. */
  hostLostTimer: null,
  /** Bumped by every user operation; stale async work compares and bails. */
  operationEpoch: 0,
  /** Debounce timer for reconnecting after a tunnel setting changed. */
  tunnelReconnectTimer: null,
  tunnelReconnectGeneration: 0,
  applyingTunnelSettings: false,
  pendingTunnelSettings: false,
  /** `connect` requests to the helper that have not answered yet. */
  tunnelRequests: 0,
  /**
   * What the running connection attempt is doing, for the popup, or null:
   * `{plan, step, method, startedAt, stepStartedAt}`. `plan` is
   * "helper-auto" | "legacy-auto" | "single"; `step` is "auto" (one
   * helper-side request; the popup infers its phase from the elapsed
   * time), "direct" / "bridge" (legacy-auto) or "single". `method` is the
   * anti-censorship method being tried, or null for plain WireGuard.
   */
  progress: null,
};

export function clearReconnectTimer() {
  if (session.reconnectTimer) {
    clearTimeout(session.reconnectTimer);
    session.reconnectTimer = null;
  }
}

export function cancelTunnelReconnect() {
  if (session.tunnelReconnectTimer) {
    clearTimeout(session.tunnelReconnectTimer);
  }
  session.tunnelReconnectTimer = null;
  session.tunnelReconnectGeneration += 1;
  session.pendingTunnelSettings = false;
}
