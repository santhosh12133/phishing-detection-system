const serverInput = document.getElementById("server");
const keyInput = document.getElementById("apiKey");
const status = document.getElementById("status");

chrome.storage.sync.get(["server", "apiKey"]).then(({ server = "", apiKey = "" }) => {
  serverInput.value = server;
  keyInput.value = apiKey;
});

document.getElementById("settings").addEventListener("submit", async (event) => {
  event.preventDefault();
  const server = serverInput.value.trim().replace(/\/+$/, "");
  let origin;
  try { origin = new URL(server).origin; } catch (error) { status.textContent = "Enter a full address, starting with https://"; return; }
  // Ask once for permission to call this server.
  const granted = await chrome.permissions.request({ origins: [origin + "/*"] });
  if (!granted) { status.textContent = "Permission to reach the server was not given."; return; }
  await chrome.storage.sync.set({ server, apiKey: keyInput.value.trim() });
  status.textContent = "Saved.";
});
