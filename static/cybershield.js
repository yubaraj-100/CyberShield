/* CyberShield local UI clock. No network, no third-party code. */
(function () {
  "use strict";

  var clock = document.querySelector("[data-live-clock]");
  if (!clock) {
    return;
  }

  function pad(value) {
    return String(value).padStart(2, "0");
  }

  function tick() {
    var now = new Date();
    clock.textContent =
      pad(now.getHours()) + ":" + pad(now.getMinutes()) + ":" + pad(now.getSeconds());
  }

  tick();
  window.setInterval(tick, 1000);
})();
