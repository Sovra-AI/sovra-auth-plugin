"use strict";
const $ = (id) => document.getElementById(id);
let revision = 0, ready = false, dirty = false, saving = false;
const ids = ["mode", "name", "issuer", "client", "port", "cluster"];
const snapshot = () => Object.fromEntries(ids.map((id) => [id, $(id).value]));
function render() {
  const mode = $("mode").value;
  $("local").hidden = mode !== "local";
  $("provider").hidden = mode === "local";
  $("cluster-fields").hidden = mode !== "kubernetes";
  $("redirect").textContent = `http://127.0.0.1:${$("port").value || "45876"}/callback`;
  const profile = { name: $("name").value, issuer: $("issuer").value, client_id: $("client").value, callback_port: Number($("port").value), scopes: ["openid", "profile", "email"] };
  if (mode === "kubernetes") profile.cluster_url = $("cluster").value;
  $("profile").textContent = JSON.stringify(profile, null, 2);
  $("next-step").textContent = mode === "service"
    ? "Use Skills → Run authentication for a service. Configure a separate API audience and HTTPS. A desktop ID token is not an API credential."
    : mode === "kubernetes" ? "Use Skills → Connect my Kubernetes account. Review your cluster and issuer before generating an exec configuration."
    : "Use Skills → Sign in with my server. The helper can set up the companion and open your provider's browser login after you ask.";
  $("save").disabled = !ready || saving;
}
function validate(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  if (!["local", "server", "kubernetes", "service"].includes(value.mode)) return null;
  for (const id of ids) if (typeof value[id] !== "string" || value[id].length > 2048) return null;
  return Object.fromEntries(ids.map((id) => [id, value[id]]));
}
async function load() {
  if (saving) return;
  ready = false; render();
  try {
    if (!globalThis.sovra) throw new Error("Open this workspace inside Sovra to load or save choices.");
    const saved = await sovra.readState();
    const value = saved.value == null ? null : validate(saved.value);
    if (saved.value != null && !value) throw new Error("The saved setup could not be read. Your current choices remain on screen.");
    revision = saved.revision;
    if (value) for (const id of ids) $(id).value = value[id];
    ready = true; dirty = false;
    $("status").textContent = "Setup choices loaded. No connection has been made.";
    $("error").textContent = "";
  } catch (error) { $("error").textContent = error.message || "Could not load setup. Retry when connected."; }
  $("confirm-reload").hidden = true; render();
}
for (const id of ids) $(id).addEventListener("input", () => { dirty = true; render(); });
$("setup").addEventListener("submit", async (event) => {
  event.preventDefault(); if (!ready || saving) return;
  const value = snapshot(); saving = true; render();
  try {
    const saved = await sovra.saveState(value, revision); revision = saved.revision;
    dirty = JSON.stringify(snapshot()) !== JSON.stringify(value);
    $("status").textContent = dirty ? "Earlier choices saved; newer edits remain unsaved." : "Setup choices saved. No credentials or connection were saved.";
    $("error").textContent = "";
  } catch { $("error").textContent = "Could not save. Your choices are still here. Retry, or reload the saved choices after reviewing your edits."; }
  saving = false; render();
});
$("reload").addEventListener("click", () => { if (dirty) $("confirm-reload").hidden = false; else load(); });
$("confirm-reload").addEventListener("click", load);
load();
