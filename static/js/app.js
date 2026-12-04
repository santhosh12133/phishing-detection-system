/* Progressive enhancements. Every page works without this file.
   Loaded in <head> without defer: the first line must run before first paint. */
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  document.addEventListener("DOMContentLoaded", function () {
    // Mobile menu toggle.
    var toggle = document.querySelector("[data-menu-toggle]");
    var sidebar = document.getElementById("sidebar");
    if (toggle && sidebar) {
      var setOpen = function (open) {
        sidebar.classList.toggle("is-open", open);
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        toggle.querySelector('[data-menu-icon="open"]').hidden = open;
        toggle.querySelector('[data-menu-icon="close"]').hidden = !open;
      };
      toggle.addEventListener("click", function () { setOpen(!sidebar.classList.contains("is-open")); });
      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape" && sidebar.classList.contains("is-open")) { setOpen(false); toggle.focus(); }
      });
    }

    // Busy state: stop double submits and show progress on slow scans.
    document.querySelectorAll("form").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        var button = form.querySelector("button[type=submit][data-busy-label]");
        if (!button || button.getAttribute("aria-busy") === "true") { return; }
        window.setTimeout(function () {
          if (event.defaultPrevented) { return; }
          button.setAttribute("aria-busy", "true");
          button.disabled = true;
          var label = button.querySelector(".button__label");
          if (label) { label.textContent = button.getAttribute("data-busy-label"); }
        }, 0);
      });
    });

    // Link box: clear and paste buttons, example chips.
    var urlInput = document.getElementById("url");
    var clearButton = document.querySelector("[data-clear-input]");
    var pasteButton = document.querySelector("[data-paste-input]");
    if (urlInput && clearButton) {
      var syncClear = function () { clearButton.hidden = urlInput.value === ""; };
      urlInput.addEventListener("input", syncClear);
      syncClear();
      clearButton.addEventListener("click", function () { urlInput.value = ""; syncClear(); urlInput.focus(); });
    }
    if (urlInput && pasteButton && navigator.clipboard && navigator.clipboard.readText) {
      pasteButton.hidden = false;
      pasteButton.addEventListener("click", function () {
        navigator.clipboard.readText().then(function (text) {
          urlInput.value = (text || "").trim();
          urlInput.dispatchEvent(new Event("input"));
          urlInput.focus();
        }).catch(function () { urlInput.focus(); });
      });
    }
    document.querySelectorAll("[data-example]").forEach(function (chip) {
      chip.addEventListener("click", function (event) {
        if (!urlInput || !urlInput.form) { return; }
        event.preventDefault();
        urlInput.value = chip.getAttribute("data-example");
        urlInput.dispatchEvent(new Event("input"));
        if (urlInput.form.requestSubmit) { urlInput.form.requestSubmit(); } else { urlInput.form.submit(); }
      });
    });

    // Progress steps while a link check runs (it can take up to 30 seconds).
    document.querySelectorAll("form[data-progress]").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        var input = form.querySelector("#url");
        if (input && !input.value.trim()) { event.preventDefault(); input.focus(); return; }
        var list = form.querySelector("[data-progress-steps]");
        if (!list) { return; }
        var steps = list.querySelectorAll("li");
        list.hidden = false;
        var index = 0;
        var advance = function () {
          steps.forEach(function (step, position) {
            step.classList.toggle("is-done", position < index);
            step.classList.toggle("is-active", position === index);
          });
          if (index < steps.length - 1) { index += 1; window.setTimeout(advance, 2600); }
        };
        advance();
      });
    });

    // Copy a result as plain text.
    document.querySelectorAll("[data-copy-text]").forEach(function (button) {
      if (!navigator.clipboard || !navigator.clipboard.writeText) { return; }
      button.hidden = false;
      button.addEventListener("click", function () {
        var label = button.querySelector("[data-copy-label]");
        navigator.clipboard.writeText(button.getAttribute("data-copy-text")).then(function () {
          if (label) { label.textContent = "Copied"; window.setTimeout(function () { label.textContent = "Copy result"; }, 2000); }
        });
      });
    });

    // Show stored UTC times in the reader's local time zone.
    var formatter;
    try {
      formatter = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
    } catch (error) { formatter = null; }
    if (formatter) {
      document.querySelectorAll("time[data-local-time]").forEach(function (element) {
        var date = new Date(element.getAttribute("datetime"));
        if (!isNaN(date.getTime())) {
          element.title = element.textContent;
          element.textContent = formatter.format(date);
        }
      });
    }

    // Print button on report pages.
    var print = document.querySelector("[data-print]");
    if (print) { print.addEventListener("click", function () { window.print(); }); }
  });
})();
