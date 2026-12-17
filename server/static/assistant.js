// The assistant chat. The conversation lives in this page only; each question sends it to the dashboard, which
// asks the AI provider. Replies are rendered from a small, safe subset of Markdown by building DOM nodes with
// textContent: nothing the model writes is ever parsed as HTML.
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.querySelector("[data-ai]");
  if (!root) return;
  const thread = root.querySelector("[data-ai-thread]");
  const empty = root.querySelector("[data-ai-empty]");
  const form = root.querySelector("[data-ai-form]");
  const input = form.querySelector("textarea");
  const send = form.querySelector("button[type=submit]");
  const reset = root.querySelector("[data-ai-new]");
  const serverSelect = document.querySelector("[data-ai-server]");
  const history = [];
  let busy = false;

  // ------------------------------------------------------------------ Markdown subset -> DOM
  function inline(text, parent) {
    // `code` and **bold**; everything else is plain text.
    const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) parent.append(text.slice(last, m.index));
      const token = m[0];
      const el = document.createElement(token.startsWith("`") ? "code" : "strong");
      el.textContent = token.startsWith("`") ? token.slice(1, -1) : token.slice(2, -2);
      parent.append(el);
      last = m.index + token.length;
    }
    if (last < text.length) parent.append(text.slice(last));
  }

  function codeBlock(code) {
    const wrap = document.createElement("div");
    wrap.className = "cmd";
    const pre = document.createElement("pre");
    const el = document.createElement("code");
    el.textContent = code.replace(/\n$/, "");
    pre.append(el);
    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "copy";
    copy.textContent = "Copy";
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(el.textContent); copy.textContent = "Copied"; }
      catch { copy.textContent = "Select and copy"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1600);
    });
    wrap.append(pre, copy);
    return wrap;
  }

  function render(markdown) {
    const box = document.createDocumentFragment();
    const parts = markdown.split(/```[^\n]*\n?/);
    parts.forEach((part, i) => {
      if (i % 2 === 1) { box.append(codeBlock(part)); return; }
      for (const block of part.split(/\n{2,}/)) {
        const lines = block.split("\n").filter((l) => l.trim());
        if (!lines.length) continue;
        const bullet = lines.every((l) => /^\s*[-*•]\s+/.test(l));
        const numbered = lines.every((l) => /^\s*\d+[.)]\s+/.test(l));
        if (bullet || numbered) {
          const list = document.createElement(numbered ? "ol" : "ul");
          for (const l of lines) {
            const li = document.createElement("li");
            inline(l.replace(/^\s*(?:[-*•]|\d+[.)])\s+/, ""), li);
            list.append(li);
          }
          box.append(list);
        } else {
          const p = document.createElement("p");
          lines.forEach((l, j) => {
            const heading = l.match(/^#{1,4}\s+(.*)$/);
            if (heading) { const s = document.createElement("strong"); s.textContent = heading[1]; p.append(s); }
            else inline(l, p);
            if (j < lines.length - 1) p.append(document.createElement("br"));
          });
          box.append(p);
        }
      }
    });
    return box;
  }

  // ------------------------------------------------------------------ the conversation
  function bubble(kind, content) {
    if (empty) empty.hidden = true;
    const el = document.createElement("div");
    el.className = `ai-msg ai-${kind}`;
    if (kind === "bot") el.append(render(content));
    else el.textContent = content;
    thread.append(el);
    thread.scrollTop = thread.scrollHeight;
    return el;
  }

  async function ask(question) {
    if (busy || !question.trim()) return;
    busy = true;
    send.disabled = true;
    send.setAttribute("aria-busy", "true");
    history.push({ role: "user", content: question.trim() });
    bubble("user", question.trim());
    input.value = "";
    const typing = document.createElement("div");
    typing.className = "ai-msg ai-bot ai-typing";
    typing.setAttribute("aria-label", "The assistant is writing");
    typing.append(document.createElement("i"), document.createElement("i"), document.createElement("i"));
    thread.append(typing);
    thread.scrollTop = thread.scrollHeight;
    try {
      const server = serverSelect && serverSelect.value ? Number(serverSelect.value) : null;
      const response = await fetch(root.dataset.askUrl, {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ messages: history, server_id: server }),
      });
      const data = await response.json().catch(() => ({}));
      typing.remove();
      if (response.ok && data.reply) {
        history.push({ role: "assistant", content: data.reply });
        bubble("bot", data.reply);
      } else {
        history.pop();                       // the question wasn't answered: let it be asked again
        bubble("error", data.error || `The dashboard couldn't get an answer (HTTP ${response.status}).`);
        input.value = question;
      }
    } catch {
      typing.remove();
      history.pop();
      bubble("error", "The dashboard couldn't be reached. Check your connection, then ask again.");
      input.value = question;
    } finally {
      busy = false;
      send.disabled = false;
      send.removeAttribute("aria-busy");
      if (reset) reset.hidden = history.length === 0;
      input.focus();
    }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); ask(input.value); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); ask(input.value); }
  });
  for (const b of root.querySelectorAll("[data-ai-suggest]")) b.addEventListener("click", () => ask(b.textContent));
  if (reset) reset.addEventListener("click", () => {
    history.length = 0;
    for (const m of thread.querySelectorAll(".ai-msg")) m.remove();
    if (empty) empty.hidden = false;
    reset.hidden = true;
    input.focus();
  });
  if (serverSelect) serverSelect.addEventListener("change", () => {
    // A different server is a different conversation.
    if (history.length) reset.click();
  });
  if (input.value) input.focus();
});

// Settings: show the API address only for a custom provider, and the chosen provider's default model.
document.addEventListener("DOMContentLoaded", () => {
  const select = document.querySelector("[data-provider-select]");
  if (!select) return;
  const base = document.querySelector("[data-base-url]");
  const model = document.querySelector("[data-model-input]");
  const update = () => {
    base.hidden = select.value !== "custom";
    const fallback = select.selectedOptions[0].dataset.defaultModel;
    model.placeholder = fallback || "The model name from your provider";
  };
  select.addEventListener("change", update);
  update();
});
