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
      form.addEventListener("submit", function () {
        var button = form.querySelector("button[type=submit][data-busy-label]");
        if (!button || button.getAttribute("aria-busy") === "true") { return; }
        window.setTimeout(function () {
          button.setAttribute("aria-busy", "true");
          button.disabled = true;
          var label = button.querySelector(".button__label");
          if (label) { label.textContent = button.getAttribute("data-busy-label"); }
        }, 0);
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
