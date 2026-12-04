const resultBox = document.getElementById("result");

function show(html, level) {
  resultBox.hidden = false;
  resultBox.className = "result " + (level || "");
  resultBox.innerHTML = html;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function run(url) {
  if (!url) { return; }
  show("Checking… this can take up to 30 seconds.");
  try {
    const r = await checkLink(url);
    const reasons = (r.reasons || []).slice(0, 4).map((item) => "<li>" + escapeHtml(item.text) + "</li>").join("");
    show("<strong>" + escapeHtml(r.verdict) + " · " + r.score + "/100</strong><p>" + escapeHtml(r.headline) + "</p>" +
         (reasons ? "<ul>" + reasons + "</ul>" : "") + "<p class='advice'>" + escapeHtml(r.advice) + "</p>", r.level);
  } catch (error) {
    show(escapeHtml(error.message), "error");
  }
}

document.getElementById("form").addEventListener("submit", (event) => {
  event.preventDefault();
  run(document.getElementById("url").value.trim());
});
document.getElementById("page").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  run(tab && tab.url);
});
document.getElementById("options").addEventListener("click", (event) => {
  event.preventDefault();
  chrome.runtime.openOptionsPage();
});
