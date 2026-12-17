"""
The ServerShield assistant: an AI that answers questions about your servers, using an API key you provide.

  * The key is stored in the dashboard's SQLite database, is never sent back to the browser, and is only used for
    requests to the provider you chose.
  * Requests go from the dashboard to the provider, never from the browser, and never follow redirects (a redirect
    could carry the key to another address).
  * When you ask about a server, the assistant sees its name, operating system, grade and findings (with their fixes),
    with IP addresses removed. It never sees SSH key fingerprints, successful logins or the agent's token.

Providers: Anthropic's Claude API, and anything that speaks the OpenAI chat-completions format (OpenAI, Google
Gemini's OpenAI endpoint, OpenRouter, or a custom address such as a local model server).
"""

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

PROVIDERS = {
    # key: (label, base URL, default model, API style)
    "anthropic": ("Anthropic (Claude)", "https://api.anthropic.com/v1", "claude-sonnet-5-5", "anthropic"),
    "openai": ("OpenAI", "https://api.openai.com/v1", "", "openai"),
    "gemini": ("Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "", "openai"),
    "openrouter": ("OpenRouter", "https://openrouter.ai/api/v1", "", "openai"),
    "custom": ("Another OpenAI-compatible API", "", "", "openai"),
}
ANTHROPIC_VERSION = "2023-06-01"
MAX_TOKENS = 1600
TIMEOUT = 55                      # below gunicorn's 60-second worker timeout
MAX_MESSAGES = 24
MAX_MESSAGE_CHARS = 6000
MAX_TOTAL_CHARS = 40000

SYSTEM_PROMPT = """You are the ServerShield assistant, built into a dashboard that checks Linux servers for security \
problems. You help the server's owner understand what was found and fix it safely.

How to answer:
- Be direct and practical. Lead with the answer, then the steps.
- Give exact commands in fenced code blocks, for Ubuntu/Debian unless the report shows another system.
- Before any change to SSH, the firewall or logins, tell the owner how not to lock themselves out (keep the current \
session open, test a new login in a second terminal, keep the provider's web console ready).
- Say when something depends on details you can't see, and how the owner can check.
- If a report is attached, ground your answer in it. Don't invent findings it doesn't contain.
- Only help secure servers the owner controls. Don't help attack, scan or break into systems that aren't theirs.
- Keep answers short enough to act on: usually under 250 words plus commands."""

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE = re.compile(r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f.]*(?:%\w+)?")


class AssistantError(Exception):
    """Something the owner should read: what went wrong and what to do about it."""


def mask_key(key):
    key = key or ""
    return f"…{key[-4:]}" if len(key) >= 12 else "saved"


# ---------------------------------------------------------------- settings checks

def check_base_url(url):
    """None if the address is acceptable for a custom provider, otherwise what's wrong with it."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "That isn't a web address."
    if not host or parts.scheme not in ("https", "http") or parts.username or parts.password:
        return "Use an address like https://api.example.com/v1"
    if parts.scheme == "http":
        local = host == "localhost"
        try:
            local = local or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not local:
            return "Use https:// so your API key is encrypted on the way. (http:// is only allowed for a model on this machine.)"
    return None


def resolve(config):
    """(style, base URL, model) for a saved configuration, or raise AssistantError saying what's missing."""
    provider = config.get("provider") or "anthropic"
    if provider not in PROVIDERS:
        raise AssistantError("Choose an AI provider in Settings.")
    label, base, default_model, style = PROVIDERS[provider]
    if provider == "custom":
        base = (config.get("base_url") or "").rstrip("/")
        problem = check_base_url(base) if base else "Add your provider's API address in Settings."
        if problem:
            raise AssistantError(problem)
    model = (config.get("model") or default_model).strip()
    if not model:
        raise AssistantError(f"Add the name of the {label} model to use in Settings.")
    if not config.get("api_key"):
        raise AssistantError("Add your API key in Settings to use the assistant.")
    return style, base, model


# ---------------------------------------------------------------- what the assistant may see about a server

def _ipv6_or_keep(match):
    token = match.group(0)
    try:
        ipaddress.ip_address(token.split("%", 1)[0])
    except ValueError:
        return token                    # a time like 12:04:00, or anything else with colons
    return "[address]"


def scrub(text):
    """Remove IP addresses: the assistant doesn't need to know where the server is."""
    return IPV6_CANDIDATE.sub(_ipv6_or_keep, IPV4.sub("[address]", str(text)))


def report_context(server_name, facts, findings, grade, score):
    """A plain-text summary of one server's latest report for the assistant."""
    os_name = (facts.get("os") or {}).get("pretty_name") or "Linux"
    lines = [f"Server: {scrub(server_name)}", f"System: {scrub(os_name)}",
             f"Grade: {grade} ({score}/100). Each danger costs 20 points, each warning 8, each notice 2.", "",
             "Findings, most serious first:"]
    if not findings:
        lines.append("- None. Every check passed.")
    for f in findings:
        lines.append(f"- [{f.get('severity')}] {scrub(f.get('title', ''))} (id: {f.get('id')})")
        if f.get("why"):
            lines.append(f"  What was found: {scrub(f['why'])}")
        if f.get("warning"):
            lines.append(f"  Caution: {scrub(f['warning'])}")
        for line in f.get("fix") or []:
            lines.append(f"  Fix: {scrub(line)}")
    attacks = (facts.get("ssh_activity") or {}).get("failed_attempts")
    if isinstance(attacks, int):
        lines += ["", f"Failed SSH logins in the last 24 hours: {attacks}"]
    return "\n".join(lines)[:20000]


def clean_messages(messages):
    """The conversation from the browser, checked: user and assistant turns that alternate, ending with the user,
    within size limits. Raises AssistantError if it can't be used."""
    if not isinstance(messages, list) or not messages:
        raise AssistantError("Type a question first.")
    out = []
    for m in messages[-MAX_MESSAGES:]:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant") or not isinstance(m.get("content"), str):
            raise AssistantError("The conversation couldn't be read. Start a new one.")
        content = m["content"].strip()[:MAX_MESSAGE_CHARS]
        if not content:
            continue
        if out and out[-1]["role"] == m["role"]:
            out[-1]["content"] += "\n\n" + content
        else:
            out.append({"role": m["role"], "content": content})
    while out and out[0]["role"] != "user":
        out.pop(0)
    if not out or out[-1]["role"] != "user":
        raise AssistantError("Type a question first.")
    while sum(len(m["content"]) for m in out) > MAX_TOTAL_CHARS and len(out) > 1:
        out = out[2:] if len(out) > 2 else out[1:]
    return out


# ---------------------------------------------------------------- calling the provider

class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AssistantError("The AI provider answered with a redirect, so the request was stopped to protect your key. "
                             "Check the API address in Settings.")


def _post(url, headers, body):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "ServerShield-Assistant/1.0",
                                              **headers})
    opener = urllib.request.build_opener(_NoRedirects)
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return json.loads(response.read(2_000_000).decode())
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            data = json.loads(exc.read(20000).decode())
            err = data.get("error") if isinstance(data, dict) else None
            detail = (err.get("message") if isinstance(err, dict) else err) or ""
        except (ValueError, AttributeError):
            pass
        raise AssistantError(http_message(exc.code, str(detail)[:300])) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssistantError(f"Couldn't reach the AI provider ({type(exc).__name__}). Check the dashboard's internet "
                             "connection and the API address in Settings.") from None
    except ValueError:
        raise AssistantError("The AI provider sent an answer that couldn't be read.") from None


def http_message(code, detail):
    if code in (401, 403):
        text = "The AI provider refused the API key. Check it in Settings."
    elif code == 404:
        text = "The AI provider doesn't know that model or address. Check both in Settings."
    elif code == 429:
        text = "The AI provider says you've hit a rate or spending limit. Wait a moment, or check your plan."
    elif code >= 500:
        text = "The AI provider had a problem. Try again in a minute."
    else:
        text = f"The AI provider refused the request (HTTP {code})."
    return f"{text} ({detail})" if detail else text


def ask(config, system, messages):
    """Send the conversation and return the reply text."""
    style, base, model = resolve(config)
    if style == "anthropic":
        data = _post(base + "/messages",
                     {"x-api-key": config["api_key"], "anthropic-version": ANTHROPIC_VERSION},
                     {"model": model, "max_tokens": MAX_TOKENS, "system": system, "messages": messages})
        parts = [b.get("text", "") for b in data.get("content", []) if isinstance(b, dict) and b.get("type") == "text"]
    else:
        data = _post(base + "/chat/completions", {"Authorization": f"Bearer {config['api_key']}"},
                     {"model": model, "messages": [{"role": "system", "content": system}] + messages})
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            content = None
        parts = [content] if isinstance(content, str) else []
    reply = "".join(parts).strip()
    if not reply:
        raise AssistantError("The AI provider sent an empty answer. Try asking again.")
    return reply
