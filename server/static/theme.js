// Runs before the page paints (loaded without defer): applies saved theme & cursor model so there's no flash.
// Light is the default theme and "lens" is the default custom cursor.
(function () {
  var root = document.documentElement;
  root.classList.add("js");
  try {
    if (localStorage.getItem("ss-theme") === "dark") root.setAttribute("data-theme", "dark");
    var c = localStorage.getItem("ss-cursor") || "lens";
    if (c === "lens" || c === "crosshair" || c === "halo" || c === "system") {
      root.setAttribute("data-cursor", c);
    } else {
      root.setAttribute("data-cursor", "lens");
    }
  } catch (e) { /* storage blocked */ }
})();
