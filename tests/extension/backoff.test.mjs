// Reconnect backoff schedule.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MAX_RECONNECT_ATTEMPTS,
  RECONNECT_DELAYS,
  reconnectDelay,
} from "../../extension/background/backoff.js";

test("schedule is 2 s, 5 s, 10 s, then give up", () => {
  assert.deepEqual(RECONNECT_DELAYS, [2000, 5000, 10000]);
  assert.equal(reconnectDelay(0), 2000);
  assert.equal(reconnectDelay(1), 5000);
  assert.equal(reconnectDelay(2), 10000);
  assert.equal(reconnectDelay(3), null);
  assert.equal(reconnectDelay(100), null);
});

test("delays never shrink", () => {
  for (let i = 1; i < RECONNECT_DELAYS.length; i++) {
    assert.ok(RECONNECT_DELAYS[i] >= RECONNECT_DELAYS[i - 1]);
  }
});

test("simulated run makes exactly MAX_RECONNECT_ATTEMPTS attempts", () => {
  // Mirrors scheduleReconnect: first timer uses reconnectDelay(0); after each
  // failed attempt the counter is incremented and the next delay looked up.
  let attempts = 0;
  let elapsed = reconnectDelay(0);
  const waits = [elapsed];
  for (;;) {
    attempts += 1; // attempt runs and fails
    const delay = reconnectDelay(attempts);
    if (delay === null) break;
    waits.push(delay);
    elapsed += delay;
  }
  assert.equal(attempts, MAX_RECONNECT_ATTEMPTS);
  assert.equal(MAX_RECONNECT_ATTEMPTS, 3); // the popup says "Attempt n of 3"
  assert.deepEqual(waits, [2000, 5000, 10000]);
  assert.equal(elapsed, 17000);
});
