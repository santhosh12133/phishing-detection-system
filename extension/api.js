// Shared by the popup and the background worker: one call to POST /api/v1/check.
async function phishingSettings() {
  const { server = "", apiKey = "" } = await chrome.storage.sync.get(["server", "apiKey"]);
  return { server: server.replace(/\/+$/, ""), apiKey };
}

async function checkLink(url) {
  const { server, apiKey } = await phishingSettings();
  if (!server || !apiKey) {
    throw new Error("Open the extension's options and enter your server address and API key.");
  }
  const response = await fetch(server + "/api/v1/check", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
    body: JSON.stringify({ url })
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error((body.error && body.error.message) || ("The server answered " + response.status + "."));
  }
  return body;
}
