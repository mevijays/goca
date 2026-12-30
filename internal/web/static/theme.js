// Applies the viewer's saved theme before the page first paints, so a viewer
// who picked dark doesn't see a light flash. Loaded in <head>, deliberately
// not inline: the CSP (script-src 'self') blocks inline scripts. With nothing
// saved, data-theme is left unset and the CSS follows the system setting.
(function () {
  "use strict";
  try {
    var t = localStorage.getItem("goca-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* storage blocked: follow the system */ }
})();
