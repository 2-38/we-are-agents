const $ = (id) => document.getElementById(id);
async function api(action, body = {}) {
  const r = await fetch("/api/" + action, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw Error();
  return r.json();
}
function run(f) {
  return async () => {
    $("notice").textContent = "";
    try {
      await f();
    } catch {
      $("notice").textContent =
        "操作を完了できませんでした。入力内容や有効期限を確認してください。";
    }
  };
}
function button(parent, label, fn) {
  const b = document.createElement("button");
  b.textContent = label;
  b.className = "sub";
  b.onclick = run(fn);
  parent.append(b);
}
async function refresh() {
  const me = await api("me");
  $("guest").hidden = !!me.name;
  $("member").hidden = !me.name;
  $("who").textContent = me.name || "";
  $("keys").replaceChildren();
  for (const k of me.keys || []) {
    const row = document.createElement("div");
    row.textContent =
      new Date(k.created).toLocaleString() + " · " + k.id.slice(0, 8) + " ";
    if (me.keys.length > 1)
      button(row, "失効", async () => {
        if (confirm("このパスキーを失効しますか？")) {
          await api("remove", { id: k.id });
          await refresh();
        }
      });
    $("keys").append(row);
  }
}
for (const mode of ["register", "login", "add"])
  $(mode).onclick = run(async () => {
    const { id, options } = await api("begin", {
      mode,
      name: $("display").value,
    });
    const start =
      mode === "login"
        ? SimpleWebAuthnBrowser.startAuthentication
        : SimpleWebAuthnBrowser.startRegistration;
    const response = await start({ optionsJSON: options });
    await api("finish", { id, response });
    await refresh();
  });
$("logout").onclick = run(async () => {
  await api("logout");
  await refresh();
});
run(refresh)();
