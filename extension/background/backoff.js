/**
 * Reconnect backoff schedule. Pure: no chrome.* access.
 *
 * The first attempt runs RECONNECT_DELAYS[0] ms after the tunnel is lost.
 * After the n-th failed attempt the next one waits RECONNECT_DELAYS[n] ms.
 * Once every delay is used up the reconnect gives up and fails closed, so
 * there are RECONNECT_DELAYS.length attempts in total.
 */

export const RECONNECT_DELAYS = [2000, 5000, 10000];
export const MAX_RECONNECT_ATTEMPTS = RECONNECT_DELAYS.length;

/**
 * Delay before the next attempt, given how many attempts already ran, or
 * null when the reconnect should give up.
 */
export function reconnectDelay(completedAttempts) {
  return completedAttempts < RECONNECT_DELAYS.length
    ? RECONNECT_DELAYS[completedAttempts]
    : null;
}
