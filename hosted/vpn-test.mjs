import { test } from "node:test";
import { once } from "node:events";
import { createServer } from "node:net";
import { connect } from "node:tls";
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { clientSource } from "./download.mjs";
import assert from "node:assert/strict";
// Load the standalone implementation, excluding only its program entry point.
const source = clientSource("http://localhost:18476");
const code =
  source.slice(0, source.lastIndexOf("main().then(")) +
  "export {vpnAddress,vpnBridge};";
const { vpnAddress, vpnBridge } = await import(
  "data:text/javascript;base64," + Buffer.from(code).toString("base64")
);
test("only fixed private or shared IPv4 input", () => {
  for (const value of [
    "0.0.0.0",
    "::1",
    "localhost",
    "127.0.0.1",
    "169.254.1.1",
    "192.0.2.1",
    "100.128.0.1",
    "10.1.2.3:443",
    "10.0.0.1/8",
  ])
    assert.equal(vpnAddress(value), false);
  assert.ok(vpnAddress("100.64.0.1"));
});
test(
  "VPN enforces authenticated offer, generation, direction and peer certificate",
  { timeout: 15000, skip: process.platform !== "linux" },
  async (t) => {
    const host = "127.0.0.1",
      listener = createServer();
    listener.listen(0, host);
    await once(listener, "listening");
    const { port } = listener.address();
    await new Promise((r) => listener.close(r));
    let approved = false;
    const bridge = vpnBridge(
      { local: host, remote: host, port },
      () => approved,
    );
    t.after(() => bridge.stop());
    const id = crypto.randomUUID();
    async function call(action, pin, generation = 1) {
      let output;
      await bridge.begin(
        {
          url: "/vpn/" + action,
          headers: {
            "x-transfer": id + "." + generation,
            "x-fingerprint": pin,
          },
        },
        null,
        (v) => (output = v),
      );
      return output;
    }
    const cert = () =>
      spawnSync(
        "/usr/bin/openssl",
        [
          "req",
          "-new",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:P-256",
          "-nodes",
          "-x509",
          "-days",
          "1",
          "-subj",
          "/CN=WAA",
          "-keyout",
          "-",
        ],
        { cwd: "/", env: {} },
      ).stdout;
    const correct = cert(),
      wrong = cert();
    const pin = new X509Certificate(correct).fingerprint256;
    bridge.observe({ action: "invite", vpn: true, id }, true);
    bridge.observe({ action: "ready", generation: 1, id, pin }, false);
    await assert.rejects(call("key"));
    approved = true;
    await assert.rejects(call("key", null, 2));
    await call("key");
    await assert.rejects(call("connect", pin));
    await assert.rejects(
      call("listen", new X509Certificate(wrong).fingerprint256),
    );
    await call("listen", pin);
    const bad = connect({
      port,
      host,
      key: wrong,
      cert: wrong,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
    });
    let received = 0;
    bad.on("data", (d) => (received += d.length));
    bad.on("error", () => {});
    await new Promise((resolve) => bad.on("close", resolve));
    assert.equal(received, 0);
    await assert.rejects(call("key"));
    bridge.observe({ action: "ready", generation: 2, id, pin }, false);
    await call("key", null, 2);
    bridge.observe({ action: "cancel", id }, false);
    await assert.rejects(call("listen", pin, 2));
    await assert.rejects(call("key", null, 2));
  },
);
