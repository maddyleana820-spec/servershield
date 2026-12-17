// ServerShield effects. No libraries, no inline code (the CSP allows only this site's own scripts).
//  1. The hex field: a canvas of hexagons behind every page. The cursor warms the cells around it with a
//     smooth gradient and soft glow that fade as it moves on, like a scanner sweeping a honeycomb.
//  2. Glass buttons & cards: as the cursor comes near, a frosted highlight gathers smoothly on the side facing it.
//  3. Responsive native hardware pointer everywhere (zero DOM cursor lag or overlay bugs).
// Everything respects prefers-reduced-motion and pauses cleanly in hidden tabs.
"use strict";

(() => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  const finePointer = window.matchMedia("(pointer: fine)");

  // ------------------------------------------------------------------ 1. the hex field (exact smooth honeycomb gradient)
  const canvas = document.querySelector(".hexfield");
  const ctx = canvas && canvas.getContext("2d");
  const R = 26;                                  // hexagon circumradius, CSS px
  const W = Math.sqrt(3) * R;                    // column spacing (pointy-top hexagons)
  const H = 1.5 * R;                             // row spacing
  const REACH = 230;                             // how far the cursor's light spreads, px
  let NEAR_RGB = [27, 79, 156], FAR_RGB = [30, 136, 229], LINE = "rgba(15, 28, 46, .05)", DARK = false;

  const VALID_CURSORS = new Set(["lens", "crosshair", "halo", "system"]);
  let activeCursorModel = document.documentElement.getAttribute("data-cursor") || "lens";

  function hexToRgb(hex) {
    const m = /^#?([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex.trim());
    return m ? [parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16)] : null;
  }

  function readColours() {
    const css = getComputedStyle(document.documentElement);
    NEAR_RGB = hexToRgb(css.getPropertyValue("--accent")) || NEAR_RGB;
    FAR_RGB = hexToRgb(css.getPropertyValue("--accent-soft")) || FAR_RGB;
    LINE = css.getPropertyValue("--hex-line").trim() || LINE;
    DARK = document.documentElement.getAttribute("data-theme") === "dark";
  }

  let dpr = 1, vw = 0, vh = 0, cols = 0, rows = 0;
  let grid = null;                               // off-screen canvas with the faint outlines, drawn once per resize
  const lit = new Map();                         // "col,row" -> {x, y, a (strength 0..1), t (gradient position 0..1)}
  const pointer = { x: -9999, y: -9999, moved: false, inside: false };
  const glow = { x: -9999, y: -9999, a: 0 };
  let running = false;
  let idleT = Math.random() * 1000;

  function hexPath(c, x, y, r) {
    c.beginPath();
    for (let i = 0; i < 6; i++) {
      const ang = Math.PI / 180 * (60 * i - 30);
      const px = x + r * Math.cos(ang), py = y + r * Math.sin(ang);
      i ? c.lineTo(px, py) : c.moveTo(px, py);
    }
    c.closePath();
  }

  function centre(col, row) {
    return { x: col * W + (row & 1 ? W / 2 : 0), y: row * H };
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 1.75);
    vw = window.innerWidth; vh = window.innerHeight;
    canvas.width = Math.round(vw * dpr); canvas.height = Math.round(vh * dpr);
    cols = Math.ceil(vw / W) + 2; rows = Math.ceil(vh / H) + 2;
    grid = document.createElement("canvas");
    grid.width = canvas.width; grid.height = canvas.height;
    const g = grid.getContext("2d");
    g.scale(dpr, dpr);
    g.lineWidth = 1;
    g.strokeStyle = LINE;
    // The outlines fade towards the bottom of the screen, so content there reads calmly.
    for (let row = -1; row < rows; row++) {
      g.globalAlpha = 1 - Math.min(1, Math.max(0, row * H / vh)) * 0.55;
      for (let col = -1; col < cols; col++) {
        const p = centre(col, row);
        hexPath(g, p.x, p.y, R - 1.5);
        g.stroke();
      }
    }
    draw();
  }

  function mix(a, b, t) {
    return `${Math.round(a[0] + (b[0] - a[0]) * t)}, ${Math.round(a[1] + (b[1] - a[1]) * t)}, ${Math.round(a[2] + (b[2] - a[2]) * t)}`;
  }

  function lightAround(x, y, strength) {
    const reach = activeCursorModel === "halo" ? REACH * 1.25 : activeCursorModel === "system" ? REACH * 0.8 : REACH;
    const c0 = Math.floor((x - reach) / W) - 1, c1 = Math.ceil((x + reach) / W) + 1;
    const r0 = Math.floor((y - reach) / H) - 1, r1 = Math.ceil((y + reach) / H) + 1;
    for (let row = r0; row <= r1; row++) {
      for (let col = c0; col <= c1; col++) {
        const p = centre(col, row);
        const d = Math.hypot(p.x - x, p.y - y);
        if (d > reach) continue;
        const t = d / reach;
        const a = Math.pow(1 - t, 2.2) * strength;
        const key = col + "," + row;
        const cell = lit.get(key);
        if (!cell) lit.set(key, { x: p.x, y: p.y, a, t });
        else if (a > cell.a) { cell.a = a; cell.t = t; }
      }
    }
  }

  function draw() {
    if (!ctx) return;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (grid) ctx.drawImage(grid, 0, 0);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const reach = activeCursorModel === "halo" ? REACH * 1.3 : activeCursorModel === "system" ? REACH * 0.85 : REACH;
    const boost = activeCursorModel === "crosshair" ? 1.2 : activeCursorModel === "system" ? 0.55 : 1.0;

    if (glow.a > 0.01) {
      const r = ctx.createRadialGradient(glow.x, glow.y, 0, glow.x, glow.y, reach * 1.5);
      r.addColorStop(0, `rgba(${NEAR_RGB.join(",")}, ${(glow.a * (DARK ? 0.14 : 0.09) * boost).toFixed(3)})`);
      r.addColorStop(1, `rgba(${FAR_RGB.join(",")}, 0)`);
      ctx.fillStyle = r;
      ctx.fillRect(glow.x - reach * 1.5, glow.y - reach * 1.5, reach * 3, reach * 3);
    }
    for (const cell of lit.values()) {
      const rgb = mix(NEAR_RGB, FAR_RGB, cell.t);
      hexPath(ctx, cell.x, cell.y, R - 3);
      ctx.fillStyle = `rgba(${rgb}, ${(cell.a * (DARK ? 0.16 : 0.08) * boost).toFixed(3)})`;
      ctx.fill();
      ctx.strokeStyle = `rgba(${rgb}, ${Math.min(1, cell.a * (DARK ? 0.9 : 0.7) * boost).toFixed(3)})`;
      ctx.lineWidth = 1.1;
      ctx.stroke();
    }
  }

  function frame() {
    if (document.hidden) { running = false; return; }
    if (reduce.matches) {
      lit.clear();
      if (pointer.inside) lightAround(pointer.x, pointer.y, 0.8);
      pointer.moved = false;
      draw();
      running = false;
      return;
    }
    if (pointer.inside) {
      glow.x += (pointer.x - glow.x) * 0.18;
      glow.y += (pointer.y - glow.y) * 0.18;
      glow.a = Math.min(1, glow.a + 0.08);
    } else {
      glow.a *= 0.92;
    }
    if (pointer.inside && pointer.moved) {
      lightAround(pointer.x, pointer.y, 1);
      pointer.moved = false;
    } else if (!pointer.inside && !finePointer.matches) {
      idleT += 0.004;
      lightAround(vw * (0.5 + 0.42 * Math.sin(idleT)), vh * (0.22 + 0.1 * Math.sin(idleT * 1.7)), 0.55);
    }
    for (const [key, cell] of lit) {
      cell.a *= 0.93;
      if (cell.a < 0.012) lit.delete(key);
    }
    draw();
    const settled = Math.abs(glow.x - pointer.x) < 0.5 && Math.abs(glow.y - pointer.y) < 0.5 && glow.a > 0.99;
    if (lit.size === 0 && finePointer.matches && (settled || (!pointer.inside && glow.a < 0.01))) {
      running = false;
      return;
    }
    requestAnimationFrame(frame);
  }

  function wake() {
    if (!running && !document.hidden && ctx) { running = true; requestAnimationFrame(frame); }
  }

  if (ctx) {
    readColours();
    resize();
    new MutationObserver(() => { readColours(); resize(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    let resizeTimer;
    window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(resize, 120); });
    window.addEventListener("pointermove", (e) => {
      if (e.pointerType === "touch") return;
      if (!pointer.inside) { glow.x = e.clientX; glow.y = e.clientY; }
      pointer.x = e.clientX; pointer.y = e.clientY; pointer.moved = true; pointer.inside = true;
      wake();
    }, { passive: true });
    document.documentElement.addEventListener("pointerleave", () => { pointer.inside = false; wake(); });
    document.addEventListener("visibilitychange", wake);
    if (!finePointer.matches && !reduce.matches) wake();
  }

  // ------------------------------------------------------------------ 2. glass buttons & cards that sense the cursor smoothly
  const NEAR = 120;
  const SELECTOR = ".btn, .copy, .glass-target";
  const GLASS_CARD = ".card, .panel, .finding > summary, .kpi, .tile, .door, .grade-card, .lab-server, .settings-card, .signin, .float, .glass-bar";
  let targets = [];
  let active = new Set();
  let queued = false;
  let last = { x: -9999, y: -9999 };
  let hoverTarget = null;
  let hoverEl = null;

  function collect() { targets = [...document.querySelectorAll(SELECTOR)]; }

  function update() {
    queued = false;
    const next = new Set();
    for (const el of targets) {
      const r = el.getBoundingClientRect();
      if (r.bottom < -NEAR || r.top > window.innerHeight + NEAR || r.width === 0) continue;
      const dx = Math.max(r.left - last.x, 0, last.x - r.right);
      const dy = Math.max(r.top - last.y, 0, last.y - r.bottom);
      const d = Math.hypot(dx, dy);
      if (d > NEAR) continue;
      const near = 1 - d / NEAR;
      el.style.setProperty("--near", near.toFixed(3));
      el.style.setProperty("--mx", `${(last.x - r.left).toFixed(0)}px`);
      el.style.setProperty("--my", `${(last.y - r.top).toFixed(0)}px`);
      next.add(el);
    }
    for (const el of active) if (!next.has(el)) el.style.setProperty("--near", "0");
    active = next;

    const nextGlass = hoverTarget && hoverTarget.closest ? hoverTarget.closest(GLASS_CARD) : null;
    if (nextGlass !== hoverEl) {
      if (hoverEl) hoverEl.style.setProperty("--ga", "0");
      hoverEl = nextGlass;
    }
    if (hoverEl) {
      const gr = hoverEl.getBoundingClientRect();
      hoverEl.style.setProperty("--gx", `${(last.x - gr.left).toFixed(0)}px`);
      hoverEl.style.setProperty("--gy", `${(last.y - gr.top).toFixed(0)}px`);
      hoverEl.style.setProperty("--ga", DARK ? ".07" : ".13");
    }
  }

  if (finePointer.matches) {
    collect();
    new MutationObserver(() => collect()).observe(document.body, { childList: true, subtree: true });
    window.addEventListener("pointermove", (e) => {
      if (e.pointerType === "touch") return;
      last = { x: e.clientX, y: e.clientY };
      hoverTarget = e.target;
      if (!queued) { queued = true; requestAnimationFrame(update); }
    }, { passive: true });
    window.addEventListener("scroll", () => { if (!queued) { queued = true; requestAnimationFrame(update); } }, { passive: true });
    document.documentElement.addEventListener("pointerleave", () => {
      if (hoverEl) { hoverEl.style.setProperty("--ga", "0"); hoverEl = null; }
      for (const el of active) el.style.setProperty("--near", "0");
      active.clear();
    });
  }

  // ------------------------------------------------------------------ 3. cards rise in once as they appear
  const CARDS = ".content .card, .content .panel, .content .finding, .content .server-list > li, .content .lab-server, " +
    ".content .preset, .content .learn-card, .content .area, .content .tile, .content .report-band, .content .headline-risk, " +
    ".content .settings-card, .content .ai-shell, .content .install-status, .content .steps-install > li, .content .home-card, " +
    ".content .kpi, .content .plan-step, .content .story-step, .content .model-block, .content .explained-item, .content .rv";
  const reveal = [...document.querySelectorAll(CARDS)];
  if (reveal.length && "IntersectionObserver" in window && !reduce.matches) {
    reveal.forEach((el) => {
      el.classList.add("rv");
      const siblings = el.parentElement ? [...el.parentElement.children] : [];
      el.style.setProperty("--d", `${Math.min(siblings.indexOf(el), 8) * 0.06}s`);
    });
    const seen = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { e.target.classList.add("in"); seen.unobserve(e.target); }
    }, { rootMargin: "0px 0px -6% 0px", threshold: 0.05 });
    reveal.forEach((el) => seen.observe(el));
  } else {
    reveal.forEach((el) => el.classList.add("in"));
  }

  // ------------------------------------------------------------------ 3b. a ripple where a button is pressed
  if (!reduce.matches) {
    document.addEventListener("pointerdown", (e) => {
      const button = e.target.closest(".btn");
      if (!button) return;
      const r = button.getBoundingClientRect();
      const size = Math.max(r.width, r.height);
      const dot = document.createElement("span");
      dot.className = "ripple";
      dot.style.cssText = `width:${size}px;height:${size}px;left:${e.clientX - r.left - size / 2}px;top:${e.clientY - r.top - size / 2}px`;
      button.append(dot);
      setTimeout(() => dot.remove(), 650);
    });
  }

  // ------------------------------------------------------------------ 3b2. table rows open their page when clicked
  document.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-href]");
    if (!row || e.target.closest("a, button, input, select")) return;
    window.location.href = row.dataset.href;
  });
  const focusAdd = () => { if (location.hash === "#add") { const name = document.querySelector("#add input[name=name]"); if (name) name.focus(); } };
  focusAdd();
  window.addEventListener("hashchange", focusAdd);

  // ------------------------------------------------------------------ 3c. today's date in the header, in the visitor's own time zone
  const today = document.querySelector("[data-today] span");
  if (today) today.textContent = new Date().toLocaleDateString([], { weekday: "short", day: "numeric", month: "short", year: "numeric" });

  // ------------------------------------------------------------------ 4. light / dark toggle
  for (const button of document.querySelectorAll("[data-theme-toggle]")) {
    const sync = () => button.setAttribute("aria-pressed", String(document.documentElement.getAttribute("data-theme") === "dark"));
    sync();
    button.addEventListener("click", () => {
      const dark = document.documentElement.getAttribute("data-theme") !== "dark";
      if (dark) document.documentElement.setAttribute("data-theme", "dark");
      else document.documentElement.removeAttribute("data-theme");
      try { localStorage.setItem("ss-theme", dark ? "dark" : "light"); } catch (err) { /* storage blocked */ }
      sync();
    });
  }

  // ------------------------------------------------------------------ 5. home page dial, orbit and floating glass
  const ports = document.querySelectorAll("[data-orbit]");
  ports.forEach((el, i) => el.style.setProperty("--a", `${(360 / ports.length) * i}deg`));

  const gauge = document.querySelector("[data-gauge]");
  if (gauge) {
    const target = Math.max(0, Math.min(100, Number(gauge.dataset.gauge) || 0));
    if (reduce.matches) gauge.style.setProperty("--p", target);
    else {
      const start = performance.now() + 350;
      const tick = (now) => {
        const t = Math.min(1, Math.max(0, (now - start) / 1400));
        gauge.style.setProperty("--p", (target * (1 - Math.pow(1 - t, 3))).toFixed(2));
        if (t < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
  }

  const scene = document.querySelector(".scene");
  if (scene && finePointer.matches && !reduce.matches) {
    const tilt = scene.querySelector("[data-tilt]");
    const layers = scene.querySelectorAll("[data-depth]");
    let raf = 0;
    window.addEventListener("pointermove", (e) => {
      if (raf) return;
      raf = requestAnimationFrame(() => {
        raf = 0;
        const r = scene.getBoundingClientRect();
        const x = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / (r.width / 2)));
        const y = Math.max(-1, Math.min(1, (e.clientY - (r.top + r.height / 2)) / (r.height / 2)));
        if (tilt) tilt.style.transform = `rotateY(${(x * 12).toFixed(2)}deg) rotateX(${(-y * 12).toFixed(2)}deg)`;
        layers.forEach((l) => {
          const d = Number(l.dataset.depth) || 0;
          l.style.transform = `translate(${(x * d).toFixed(1)}px, ${(y * d).toFixed(1)}px)`;
        });
      });
    }, { passive: true });
  }

  // ------------------------------------------------------------------ 6. hex gradient intensity preference (always pure native cursor)
  const applyCursorModel = (model) => {
    activeCursorModel = VALID_CURSORS.has(model) ? model : "lens";
    document.documentElement.setAttribute("data-cursor", activeCursorModel);
    try { localStorage.setItem("ss-cursor", activeCursorModel); } catch (err) { /* storage blocked */ }
    for (const input of document.querySelectorAll("[data-cursor-choice]")) {
      input.checked = input.dataset.cursorChoice === activeCursorModel;
    }
    if (ctx) wake();
  };
  applyCursorModel(activeCursorModel);
  document.addEventListener("change", (e) => {
    const choice = e.target.closest("[data-cursor-choice]");
    if (choice) applyCursorModel(choice.dataset.cursorChoice);
  });
})();
