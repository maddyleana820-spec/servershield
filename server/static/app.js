// ServerShield: copy buttons and chart tooltips. Loaded from our own server only (strict CSP).
"use strict";

const live = () => document.getElementById("live");

function say(message) {
  const region = live();
  if (region) region.textContent = message;
}

function flash(button, text) {
  if (!button.dataset.label) button.dataset.label = button.textContent;
  button.textContent = text;
  clearTimeout(button._reset);
  button._reset = setTimeout(() => { button.textContent = button.dataset.label; }, 1800);
}

// Copy buttons: <button data-copy="id-of-element-with-the-text">
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  const text = source.innerText.replace(/\n+$/, "");
  try {
    await navigator.clipboard.writeText(text);
    flash(button, "Copied");
    say("Copied to the clipboard");
  } catch {
    // No clipboard access (for example over plain HTTP): select the text so Ctrl+C works.
    const range = document.createRange();
    range.selectNodeContents(source);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    flash(button, "Press Ctrl+C");
    say("Text selected. Press Control C to copy.");
  }
});

// Chart tooltips: any SVG element with data-tip-value / data-tip-label.
const tip = document.createElement("div");
tip.className = "tip";
tip.hidden = true;
tip.setAttribute("aria-hidden", "true");   // the same values are in each chart's table view

function showTip(target, x, y) {
  const value = document.createElement("strong");
  value.textContent = target.dataset.tipValue;      // textContent: labels can contain attacker-chosen text
  const label = document.createElement("span");
  label.textContent = target.dataset.tipLabel || "";
  tip.replaceChildren(value, label);
  tip.style.left = `${Math.round(x)}px`;
  tip.style.top = `${Math.round(y)}px`;
  tip.hidden = false;
}

document.addEventListener("DOMContentLoaded", () => document.body.append(tip));
document.addEventListener("pointermove", (event) => {
  const target = event.target.closest && event.target.closest("[data-tip-value]");
  if (target) showTip(target, event.clientX, event.clientY);
  else tip.hidden = true;
});
document.addEventListener("pointerleave", () => { tip.hidden = true; });
window.addEventListener("scroll", () => { tip.hidden = true; }, { passive: true });

// Install page: watch for the first report, then offer the report link.
document.addEventListener("DOMContentLoaded", () => {
  const box = document.querySelector("[data-status-url]");
  if (!box) return;
  const text = box.querySelector(".status-text");
  const started = Date.now();
  const timer = setInterval(async () => {
    if (Date.now() - started > 15 * 60 * 1000) { clearInterval(timer); return; }
    try {
      const response = await fetch(box.dataset.statusUrl, { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const status = await response.json();
      // After a token change, wait for a report newer than the ones that were already there.
      if (!status.has_report || status.report_id <= Number(box.dataset.afterReport || 0)) return;
      clearInterval(timer);
      box.classList.add("received");
      box.querySelector(".spinner")?.remove();
      text.textContent = `Report received: grade ${status.grade}, ${status.score} of 100.`;
      const link = document.createElement("a");
      link.className = "btn btn-small";
      link.href = box.dataset.reportUrl;
      link.textContent = "Open the report";
      box.append(link);
      say(`Report received. Grade ${status.grade}.`);
    } catch {
      // Network hiccup: try again on the next tick.
    }
  }, 3000);
});

// "Save as PDF": open every finding so the printout has all the fixes, then restore.
let reopened = [];
window.addEventListener("beforeprint", () => {
  reopened = [...document.querySelectorAll("details.finding:not([open])")];
  reopened.forEach((d) => { d.open = true; });
});
window.addEventListener("afterprint", () => {
  reopened.forEach((d) => { d.open = false; });
  reopened = [];
});
document.addEventListener("click", (event) => {
  if (event.target.closest("[data-print]")) window.print();
});

// Report page: while waiting for the first report or for an outside check, check quietly in the
// background and reload only when something changed (instead of a timed page refresh).
document.addEventListener("DOMContentLoaded", () => {
  const waiter = document.querySelector("[data-wait-url]");
  if (!waiter) return;
  const started = Date.now();
  const timer = setInterval(async () => {
    if (Date.now() - started > 15 * 60 * 1000) { clearInterval(timer); return; }
    try {
      const response = await fetch(waiter.dataset.waitUrl, { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const status = await response.json();
      const done = waiter.dataset.waitFor === "report" ? status.has_report : status.scan_status !== "running";
      if (done) { clearInterval(timer); window.location.reload(); }
    } catch {
      // try again on the next tick
    }
  }, 4000);
});

// Report page (owner): a quiet check every 10 seconds. When the server sends a report that changes what
// this page shows, offer to show it. No surprise reloads while someone is reading or copying a fix.
document.addEventListener("DOMContentLoaded", () => {
  const bar = document.querySelector("[data-watch-url]");
  if (!bar) return;
  let busy = false;
  const timer = setInterval(async () => {
    if (document.hidden || busy) return;
    busy = true;
    try {
      const response = await fetch(bar.dataset.watchUrl, { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (response.redirected) { clearInterval(timer); return; }   // signed out (sent to the login page): stop
      if (!response.ok) return;
      const status = await response.json();
      if (!status.report_id || status.signature === bar.dataset.signature) return;   // same problems as shown
      clearInterval(timer);
      const same = status.grade === bar.dataset.grade && String(status.score) === bar.dataset.score;
      const text = same
        ? "Your server sent a new report with different results."
        : `New report: grade ${status.grade}, ${status.score} of 100. This page shows ${bar.dataset.grade}, ${bar.dataset.score}.`;
      bar.querySelector(".update-text").textContent = text;
      bar.hidden = false;
      say(text);
    } catch {
      // try again on the next tick
    } finally {
      busy = false;
    }
  }, 10000);
});
document.addEventListener("click", (event) => {
  if (event.target.closest("[data-reload]")) window.location.reload();
});

// Numbers count up from zero when they scroll into view. The real number is already in the page, so
// without JavaScript, or for people who asked for less motion, nothing changes.
(() => {
  if (!matchMedia("(prefers-reduced-motion: no-preference)").matches || !("IntersectionObserver" in window)) return;
  const countUp = (el) => {
    const target = Number(el.dataset.count);
    const final = el.textContent;
    if (!Number.isFinite(target) || target <= 0) return;
    const start = performance.now();
    const duration = Math.min(1400, 500 + target * 6);
    const tick = (now) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - (1 - progress) ** 3;
      el.textContent = Math.round(target * eased).toLocaleString("en-US");
      if (progress < 1) requestAnimationFrame(tick);
      else el.textContent = final;
    };
    requestAnimationFrame(tick);
  };
  const watcher = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      watcher.unobserve(entry.target);
      countUp(entry.target);
    }
  }, { threshold: 0.6 });
  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-count]").forEach((el) => watcher.observe(el));
  });
})();

// Simulation buttons: say what's happening while the server runs the simulation.
document.addEventListener("submit", (event) => {
  const form = event.target.closest("form[data-busy]");
  if (!form) return;
  const button = form.querySelector("button[type='submit']");
  if (button) {
    button.dataset.label = button.textContent;
    button.setAttribute("aria-busy", "true");
    button.textContent = `${form.dataset.busy}…`;
  }
  say(`${form.dataset.busy}. This takes a moment.`);
});
window.addEventListener("pageshow", (event) => {
  if (!event.persisted) return;                 // back to a page from the cache: undo the busy state
  document.querySelectorAll("button[aria-busy='true']").forEach((button) => {
    button.removeAttribute("aria-busy");
    if (button.dataset.label) button.textContent = button.dataset.label;
  });
});

// "Play it again": replay the simulated attack, step by step.
document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-replay]");
  if (!button) return;
  const list = document.getElementById(button.dataset.replay);
  if (!list) return;
  list.classList.remove("playing");
  void list.offsetWidth;                        // restart the animation
  list.classList.add("playing");
  list.scrollIntoView({ behavior: "smooth", block: "nearest" });
});

// Sign-in forms: show/hide the password, and a rough strength meter (length and variety; the server has the final say).
document.querySelectorAll("[data-pw-toggle]").forEach((btn) => {
  const input = btn.parentElement.querySelector("input");
  btn.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.setAttribute("aria-pressed", String(show));
    btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    input.focus();
  });
});
document.querySelectorAll("[data-pw-meter]").forEach((input) => {
  let box = input.parentElement, meter = null;
  for (let i = 0; i < 3 && box && !meter; i++, box = box.parentElement) meter = box.querySelector(".pw-meter");
  if (!meter) return;
  const rate = () => {
    const v = input.value;
    let s = 0;
    if (v.length >= 10) s++;
    if (v.length >= 14) s++;
    if (/[a-z]/i.test(v) && /[^a-z]/i.test(v)) s++;
    if (v.length >= 18 || (/[^a-z0-9]/i.test(v) && v.length >= 12)) s++;
    if (v.length && v.length < 10) s = Math.min(s, 1) || 1;
    meter.dataset.s = String(s);
    meter.style.setProperty("--s", s);
  };
  input.addEventListener("input", rate);
  rate();
});

// Interactive What-If grade simulator on server report pages.
(() => {
  const panel = document.getElementById("whatif-panel");
  if (!panel) return;
  const url = panel.dataset.whatifUrl;
  const scoreEl = document.getElementById("whatif-score");
  const gradeEl = document.getElementById("whatif-grade");
  const deltaEl = document.getElementById("whatif-delta");
  const baseScore = Number(panel.dataset.baseScore || 0);
  const resetBtn = document.getElementById("whatif-reset");

  const update = async () => {
    const fixed = [...panel.querySelectorAll("input[data-whatif-box]:checked")].map((b) => b.value);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fixed }),
      });
      if (!res.ok) return;
      const data = await res.json();
      if (scoreEl) scoreEl.textContent = String(data.score);
      if (gradeEl) gradeEl.textContent = String(data.grade);
      if (deltaEl) {
        const diff = data.score - baseScore;
        deltaEl.textContent = diff > 0 ? `+${diff} pts` : diff < 0 ? `${diff} pts` : "No change";
      }
    } catch {
      // Transient error: keep current preview.
    }
  };

  panel.addEventListener("change", (event) => {
    if (event.target.matches("input[data-whatif-box]")) update();
  });
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      panel.querySelectorAll("input[data-whatif-box]").forEach((b) => { b.checked = false; });
      update();
    });
  }
})();

// Sync Simulation Lab options (horizon, passwords, campaigns) onto preset & server quick-run forms.
document.addEventListener("submit", (event) => {
  const form = event.target.closest("form[data-sim-quick]");
  if (!form) return;
  for (const name of ["horizon", "passwords", "campaigns"]) {
    if (form.querySelector(`input[name="${name}"]`)) continue;
    const checked = document.querySelector(`.builder input[name="${name}"]:checked`);
    if (checked) {
      const hidden = document.createElement("input");
      hidden.type = "hidden";
      hidden.name = name;
      hidden.value = checked.value;
      form.append(hidden);
    }
  }
});

// Ctrl+K / Cmd+K global Command Palette (strict CSP compliant, zero inline styles).
(() => {
  let cachedItems = null;
  let modal = null;
  let activeIdx = 0;
  let filtered = [];

  const ensureModal = () => {
    if (modal) return modal;
    const wrap = document.createElement("div");
    wrap.className = "palette-backdrop";
    wrap.hidden = true;
    wrap.innerHTML = `<div class="palette-box" role="dialog" aria-modal="true" aria-label="Command palette">
      <div class="palette-head">
        <input type="search" class="palette-input" placeholder="Search servers, checks, or pages…" autocomplete="off" aria-label="Search ServerShield">
        <kbd class="palette-esc">Esc</kbd>
      </div>
      <ul class="palette-list" role="listbox"></ul>
    </div>`;
    document.body.append(wrap);
    modal = wrap;
    const input = wrap.querySelector(".palette-input");
    wrap.addEventListener("click", (e) => {
      if (e.target === wrap) close();
    });
    input.addEventListener("input", () => render(input.value));
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { e.preventDefault(); close(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
      else if (e.key === "Enter" && filtered[activeIdx]) {
        e.preventDefault();
        runItem(filtered[activeIdx]);
      }
    });
    return modal;
  };

  const loadItems = async () => {
    const actions = [
      { title: "Toggle Light / Dark Theme", sub: "Switch glass appearance", kind: "Action", action: "theme" },
    ];
    if (cachedItems) return cachedItems;
    try {
      const res = await fetch("/api/palette", { credentials: "same-origin", headers: { Accept: "application/json" } });
      if (res.ok) {
        const data = await res.json();
        cachedItems = [...actions, ...(data.items || [])];
        return cachedItems;
      }
    } catch { /* ignore network errors */ }
    return actions;
  };

  const runItem = (item) => {
    close();
    if (item.action === "theme") {
      document.querySelector("[data-theme-toggle]")?.click();
    } else if (item.url) {
      window.location.href = item.url;
    }
  };

  const render = async (q) => {
    const list = modal.querySelector(".palette-list");
    const all = await loadItems();
    const term = (q || "").trim().toLowerCase();
    filtered = all.filter((it) => !term || it.title.toLowerCase().includes(term) || (it.sub || "").toLowerCase().includes(term) || it.kind.toLowerCase().includes(term)).slice(0, 12);
    activeIdx = 0;
    list.replaceChildren();
    if (!filtered.length) {
      const empty = document.createElement("li");
      empty.className = "palette-empty";
      empty.textContent = "No matching servers, checks, or pages.";
      list.append(empty);
      return;
    }
    filtered.forEach((it, idx) => {
      const li = document.createElement("li");
      li.className = "palette-item" + (idx === 0 ? " is-selected" : "");
      li.setAttribute("role", "option");
      const left = document.createElement("span");
      left.className = "palette-title";
      left.textContent = it.title;
      const right = document.createElement("span");
      right.className = "palette-meta";
      right.textContent = `${it.kind} · ${it.sub}`;
      li.append(left, right);
      li.addEventListener("click", () => runItem(it));
      list.append(li);
    });
  };

  const move = (delta) => {
    if (!filtered.length) return;
    activeIdx = (activeIdx + delta + filtered.length) % filtered.length;
    const rows = modal.querySelectorAll(".palette-item");
    rows.forEach((el, i) => el.classList.toggle("is-selected", i === activeIdx));
    rows[activeIdx]?.scrollIntoView({ block: "nearest" });
  };

  const open = () => {
    ensureModal();
    modal.hidden = false;
    const input = modal.querySelector(".palette-input");
    input.value = "";
    render("");
    requestAnimationFrame(() => input.focus());
  };

  const close = () => {
    if (modal) modal.hidden = true;
  };

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (modal && !modal.hidden) close();
      else open();
    }
  });
  document.addEventListener("click", (e) => {
    if (e.target.closest("[data-open-palette]")) open();
  });
})();

