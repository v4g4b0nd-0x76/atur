import { strict as assert } from "node:assert";
import { hasOnlyUnspecifiedAddresses, subnetForIp } from "./relay_worker.js";

assert.equal(subnetForIp("8.8.8.8"), "8.8.8.0/24");
assert.equal(subnetForIp("192.168.1.1"), null);
assert.equal(subnetForIp("10.0.0.1"), null);

// Minimal DNS response with A 0.0.0.0
const sink = Uint8Array.from([
  0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
  7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1,
  0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0,
]);
assert.equal(hasOnlyUnspecifiedAddresses(sink), true);

console.log("relay_worker_test: ok");
