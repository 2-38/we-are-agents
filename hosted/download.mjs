import { readFileSync } from "node:fs";
// Bundle only the public client and its dependency. No environment file or local paths.
export function clientSource(origin) {
  const dependency = readFileSync("channel.js").toString("base64");
  const cli = readFileSync("client.mjs", "utf8")
    .replace(
      '"./channel.js"',
      JSON.stringify("data:text/javascript;base64," + dependency),
    )
    .replace(
      "const origin = process.env.WAA_ORIGIN;",
      "const origin = " + JSON.stringify(origin) + ";",
    );
  if (cli.includes('"./channel.js"') || cli.includes("process.env.WAA_ORIGIN"))
    throw Error("Invalid CLI bundle");
  return cli;
}
