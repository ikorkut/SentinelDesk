/*
 * SentinelDesk client-side content protection (deterrent layer).
 *
 * A browser cannot truly prevent OS-level screenshots, phone cameras or a
 * determined user with devtools. This script raises the cost, hides content
 * when the window loses focus, and reports attempts to the server audit log.
 * The server-rendered watermark (#wm) is the attribution control.
 */
(() => {
  "use strict";
  const body = document.body;
  if (!body || !body.classList.contains("protect")) return;

  const hideOnBlur = body.dataset.hide === "1";
  const csrf = body.dataset.csrf || "";
  const shield = document.getElementById("shield");
  const lastReport = {};
  let locked = false;
  let flashTimer = 0;

  function report(name) {
    const now = Date.now();
    if (lastReport[name] && now - lastReport[name] < 10000) return;
    lastReport[name] = now;
    try {
      const fd = new FormData();
      fd.append("csrf", csrf);
      fd.append("event", name);
      navigator.sendBeacon("/client-event", fd);
    } catch (_) { /* best effort */ }
  }

  function setHidden(on, msg) {
    if (locked && !on) return;
    if (on && msg && shield) shield.textContent = msg;
    body.classList.toggle("blurred", on);
  }

  function flash(msg, ms) {
    setHidden(true, msg);
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => {
      if (!hideOnBlur || document.hasFocus()) setHidden(false);
    }, ms || 2500);
  }

  const isField = (t) =>
    !!t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable);
  const stop = (e) => { e.preventDefault(); e.stopPropagation(); };

  // --- copy / cut / context menu / drag / selection -----------------------
  document.addEventListener("copy", (e) => {
    stop(e);
    try { e.clipboardData.setData("text/plain", ""); } catch (_) {}
    report("copy");
  }, true);
  document.addEventListener("cut", (e) => { stop(e); report("copy"); }, true);
  document.addEventListener("contextmenu", stop, true);
  document.addEventListener("dragstart", stop, true);
  document.addEventListener("selectstart", (e) => {
    if (!isField(e.target)) stop(e);
  }, true);

  // --- keyboard shortcuts --------------------------------------------------
  document.addEventListener("keydown", (e) => {
    const k = (e.key || "").toLowerCase();
    const mod = e.ctrlKey || e.metaKey;

    if (mod && (k === "c" || k === "x" || k === "insert")) {
      stop(e); report("copy"); return;
    }
    if (mod && k === "a" && !isField(e.target)) { stop(e); return; }
    if (mod && k === "p") {
      stop(e); report("print"); flash("Printing is disabled.", 2000); return;
    }
    if (mod && k === "s") { stop(e); report("save"); return; }
    if (mod && k === "u") { stop(e); report("devtools"); return; }
    if (
      k === "f12" ||
      (mod && e.shiftKey && (k === "i" || k === "j" || k === "c")) ||
      (e.metaKey && e.altKey && (k === "i" || k === "j" || k === "c"))
    ) {
      stop(e); report("devtools"); return;
    }
    // Windows: Win+Shift+S, macOS: Cmd+Shift+3/4/5 (may not reach the page).
    const snip = e.metaKey && e.shiftKey &&
      ["Digit3", "Digit4", "Digit5", "KeyS"].includes(e.code);
    if (k === "printscreen" || snip) {
      flash("Screenshots are disabled.", 3000); report("screenshot");
    }
  }, true);

  document.addEventListener("keyup", (e) => {
    if ((e.key || "") === "PrintScreen") {
      try { navigator.clipboard.writeText(" "); } catch (_) {}
      flash("Screenshots are disabled.", 3000);
      report("screenshot");
    }
  }, true);

  window.addEventListener("beforeprint", () => report("print"));

  // --- hide content while the window is not focused -----------------------
  if (hideOnBlur) {
    window.addEventListener("blur", () =>
      setHidden(true, "Content hidden while this window is not focused."));
    window.addEventListener("focus", () => setHidden(false));
    document.addEventListener("visibilitychange", () => setHidden(document.hidden));
    if (!document.hasFocus()) {
      setHidden(true, "Content hidden while this window is not focused.");
    }
  }

  // --- watermark integrity -------------------------------------------------
  function integrity() {
    if (locked) return;
    const wm = document.getElementById("wm");
    let ok = !!wm && wm.children.length >= 20 && body.classList.contains("protect");
    if (ok) {
      const cs = getComputedStyle(wm);
      ok = cs.display !== "none" && (
        body.classList.contains("blurred") ||
        (cs.visibility !== "hidden" && parseFloat(cs.opacity) > 0.02)
      );
    }
    if (!ok) {
      locked = true;
      report("tamper");
      body.classList.add("blurred");
      if (shield) shield.textContent = "Page integrity check failed. Reload the page.";
    }
  }
  new MutationObserver(integrity).observe(document.documentElement, {
    childList: true, subtree: true, attributes: true,
    attributeFilter: ["style", "class", "hidden"],
  });
  setInterval(integrity, 2000);
  setTimeout(integrity, 500);
})();
