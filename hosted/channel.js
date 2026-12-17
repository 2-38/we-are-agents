// This module runs in both the browser and Node. No private key leaves this process.
const subtle = crypto.subtle,
  encoder = new TextEncoder();
export function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}
export function decode(s) {
  return Uint8Array.from(
    atob(s.replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
}
const payload = (x) => encoder.encode(JSON.stringify(x));
const digest = (x) => subtle.digest("SHA-256", x);
export const ticketHash = async (secret) =>
  encode(await digest(decode(secret)));
const curve = { name: "ECDH", namedCurve: "P-256" };
export async function identity() {
  const pair = await subtle.generateKey(curve, false, ["deriveBits"]);
  return {
    privateKey: pair.privateKey,
    pub: encode(await subtle.exportKey("raw", pair.publicKey)),
  };
}
export async function channel(self, peer, secret, room, id, host) {
  const publicKey = await subtle.importKey(
    "raw",
    decode(peer),
    curve,
    false,
    [],
  );
  const bits = await subtle.deriveBits(
    { name: "ECDH", public: publicKey },
    self.privateKey,
    256,
  );
  const base = await subtle.importKey("raw", bits, "HKDF", false, [
    "deriveKey",
  ]);
  const context = [
    "waa-hosted-v1",
    room,
    id,
    ...(host ? [self.pub, peer] : [peer, self.pub]),
  ];
  const derive = (direction) =>
    subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: decode(secret),
        info: payload([...context, direction]),
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  const send = await derive(host),
    receive = await derive(!host);
  let written = 0,
    read = 0;
  const params = (n, direction) => {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setUint32(8, n);
    return {
      name: "AES-GCM",
      iv,
      additionalData: payload([...context, direction, n]),
    };
  };
  return {
    code: encode(await digest(payload(context))).slice(0, 10),
    async seal(text) {
      if (
        typeof text !== "string" ||
        !text.trim() ||
        encoder.encode(text).length > 4096 ||
        written >= 10000
      )
        throw Error();
      const n = ++written;
      return {
        n,
        box: encode(
          await subtle.encrypt(params(n, host), send, encoder.encode(text)),
        ),
      };
    },
    async open({ n, box }) {
      if (!Number.isSafeInteger(n) || n <= read || n > 10000) throw Error();
      const clear = await subtle.decrypt(
        params(n, !host),
        receive,
        decode(box),
      );
      if (n <= read) throw Error();
      read = n;
      return new TextDecoder().decode(clear);
    },
  };
}

// Retry reads only. The last authenticated, decrypted sequence stays unchanged.
export async function pollState(api, auth, seen, revision, active) {
  for (let retry = 0; active(); retry++) {
    try {
      return await api("poll", {
        ...auth,
        seen,
        wait: true,
        revision: retry ? undefined : revision,
      });
    } catch (error) {
      if (
        retry >= 3 ||
        !["TimeoutError", "TypeError", "NetworkError"].includes(error.name)
      )
        throw error;
      await new Promise((resolve) => setTimeout(resolve, 300 * 2 ** retry));
    }
  }
  throw Error();
}
