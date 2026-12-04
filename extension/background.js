importScripts("api.js");

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: "check-link", title: "Check this link for phishing", contexts: ["link"] });
  chrome.contextMenus.create({ id: "check-page", title: "Check this page for phishing", contexts: ["page"] });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const url = info.menuItemId === "check-link" ? info.linkUrl : (tab && tab.url);
  if (!url) { return; }
  notify("Checking…", url);
  try {
    const result = await checkLink(url);
    notify(result.verdict + " (" + result.score + "/100)", result.headline + "\n" + url);
  } catch (error) {
    notify("Could not check the link", error.message);
  }
});

function notify(title, message) {
  chrome.notifications.create({ type: "basic", iconUrl: "icon128.png", title, message: String(message).slice(0, 300) });
}
