/* Instrument chrome: a UTC clock in the titleblock and a plotter sweep when a scan starts.
   Purely presentational — the dashboard's behaviour lives in app.js. No dependencies. */

(() => {
  "use strict";

  const clock = document.getElementById("clock");
  const pad = (value) => String(value).padStart(2, "0");

  if (clock) {
    const tick = () => {
      const now = new Date();
      clock.textContent = `${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}:${pad(
        now.getUTCSeconds(),
      )} utc`;
    };
    tick();
    window.setInterval(tick, 1000);
  }

  // A scan makes the sheet sweep once, like a plotter passing over the drawing.
  const sweep = () => {
    document.body.classList.remove("is-scanning");
    void document.body.offsetWidth;
    document.body.classList.add("is-scanning");
    window.setTimeout(() => document.body.classList.remove("is-scanning"), 1900);
  };

  for (const id of ["#scanButton", "#sampleButton"]) {
    document.querySelector(id)?.addEventListener("click", sweep);
  }
})();
