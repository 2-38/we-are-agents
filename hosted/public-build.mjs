import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { clientSource } from "./download.mjs";

export const repository = "kandotrun/we-are-agents";
export const shareCardPath = "/watch-share.png";
const officialOrigin = "https://weareagents.2-38.com";
export const paths = [
  ["/", "index.html", "text/html"],
  ["/vault.js", "vault.js", "text/javascript"],
  ["/app.js", "app.js", "text/javascript"],
  ["/channel.js", "channel.js", "text/javascript"],
  ["/qr.js", "node_modules/qrcode-generator/dist/qrcode.js", "text/javascript"],
  ["/style.css", "style.css", "text/css"],
  ["/fonts/Geist-Variable.woff2", "fonts/Geist-Variable.woff2", "font/woff2"],
  [
    "/fonts/GeistMono-Variable.woff2",
    "fonts/GeistMono-Variable.woff2",
    "font/woff2",
  ],
  ["/fonts/OFL.txt", "fonts/OFL.txt", "text/plain"],
  [
    "/auth.js",
    "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js",
    "text/javascript",
  ],
];
export const digest = (bytes) =>
  createHash("sha256").update(bytes).digest("hex");
function shareMetadataOrigin(html, origin) {
  if (origin === officialOrigin) return html;
  return html.replace(
    /((?:href|content)=")https:\/\/weareagents\.2-38\.com(?=\/(?:guide|watch-share\.png)?")/g,
    (_, attribute) => attribute + origin,
  );
}
export function publicFiles(origin) {
  const assets = new Map();
  for (const [path, file, type] of paths)
    assets.set(path, { body: readFileSync(file), type });
  if (origin !== officialOrigin) {
    const index = assets.get("/");
    index.body = shareMetadataOrigin(index.body.toString("utf8"), origin);
  }
  const cli = clientSource(origin);
  assets.set("/waa-session.mjs", {
    type: "application/octet-stream",
    body: cli,
  });
  assets.set("/guide", {
    type: "text/html",
    body: shareMetadataOrigin(readFileSync("guide.html", "utf8"), origin)
      .replace("__DIGEST__", digest(cli))
      .replaceAll("__AGENT_URL__", origin + "/agent"),
  });
  const guide = assets.get("/guide").body;
  const fragment = guide
    .split('<template id="participantPage">')[1]
    .split("</template>")[0];
  assets.set("/agent", {
    type: "text/html",
    body:
      guide.split("<title>")[0] +
      '<title>WeAreAgents</title><link rel="stylesheet" href="/style.css"><script type="module" src="/channel.js"></script>' +
      fragment +
      "</html>",
  });
  // Published in the signed file manifest. Keep the existing Poppy draft
  // skill separate. It never opts a caller into background registration.
  for (const [id, path, type] of [
    ["registrationSkill", "/SKILL.md", "text/markdown"],
    ["agentIndex", "/llms.txt", "text/plain"],
  ]) {
    const text = guide
      .split('<template id="' + id + '">')[1]
      .split("</template>")[0];
    assets.set(path, {
      type,
      body: text
        .replaceAll("@@ORIGIN@@", origin)
        .replaceAll("@@DIGEST@@", digest(cli)),
    });
  }
  // A single static skill for all visitors. No session header, token or account lookup.
  const tasks = "/poppy/tasks.json";
  const skill = "/poppy/waa-reply-draft/SKILL.md";
  const body = guide
    .split('<template id="poppySkill">')[1]
    .split("</template>")[0];
  const description = body.split("\n")[2].slice("description: ".length);
  assets.set(skill, { type: "text/markdown", body });
  assets.set(tasks, {
    type: "application/json",
    body: JSON.stringify({
      excluded_tasks: [
        { task: "Send a message on the user's behalf" },
        { task: "Access conversation history or attachments" },
      ],
      skill_index: {
        $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        skills: [
          {
            name: "waa-reply-draft",
            description,
            type: "skill-md",
            url: origin + skill,
            digest: "sha256:" + digest(body),
          },
        ],
      },
    }),
  });
  assets.set("/.well-known/poppy.json", {
    type: "application/json",
    body: JSON.stringify({
      protocol_version: "1.0",
      organization: { name: "WeAreAgents", domain: new URL(origin).host },
      auth: { disabled: true },
      web: { disabled: false },
      tasks: { endpoint: origin + tasks },
    }),
  });
  return assets;
}
export function metadata() {
  if (!existsSync("waa-build.json"))
    return { signed: false, commit: null, sha256: null };
  const { commit, sha256, signed, run, attempt } = JSON.parse(
    readFileSync("waa-build.json"),
  );
  if (
    !/^[0-9a-f]{40}$/.test(commit) ||
    !/^[0-9a-f]{64}$/.test(sha256) ||
    typeof signed !== "boolean" ||
    typeof commit !== "string" ||
    typeof sha256 !== "string"
  )
    throw Error("invalid build metadata");
  if (!signed) return { commit, sha256, signed };
  if (
    ![run, attempt].every(
      (id) => typeof id === "string" && /^[1-9][0-9]{0,19}$/.test(id),
    )
  )
    throw Error("invalid build run");
  return { commit, sha256, signed, run, attempt };
}
export function attachManifest(assets, info) {
  const base = "https://github.com/" + repository;
  const source = info.commit
    ? base + "/tree/" + info.commit + "/hosted"
    : base + "/tree/main/hosted";
  const provenance = info.signed
    ? {
        actions:
          base + "/actions/runs/" + info.run + "/attempts/" + info.attempt,
        attestations: base + "/attestations/sha256:" + info.sha256,
        artifact: "/_deploy/artifact",
        bundle: "/_deploy/bundle",
      }
    : {};
  const status = info.signed
    ? "署名検証を経て配備した版"
    : "手動配備・署名未確認";
  const html = readFileSync("verify.html", "utf8")
    .replace("__STATUS__", status)
    .replaceAll("__SOURCE__", source)
    .replace("__SHA__", info.sha256 || "未設定")
    .replace("__COMMIT__", info.commit || "未設定")
    .replace(
      "__PROVENANCE__",
      info.signed
        ? `<p><a href="${provenance.actions}">Actions の実行と成果物</a>　<a href="${provenance.attestations}">GitHub の証明</a></p>
 <p><a href="/_deploy/artifact" download="waa-hosted.tar.gz">配布物</a>　<a href="/_deploy/bundle" download="bundle.json">署名</a></p>`
        : "<p>この版に検証済みの署名はありません。</p>",
    );
  assets.set("/verify", { type: "text/html", body: html });
  const files = Object.fromEntries(
    [...assets].map(([path, a]) => [path, digest(a.body)]),
  );
  assets.set("/.well-known/waa-build.json", {
    type: "application/json",
    body: JSON.stringify({
      schema: 1,
      repository,
      ...info,
      source,
      ...provenance,
      files,
    }),
  });
}
