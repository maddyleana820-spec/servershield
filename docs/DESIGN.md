# ServerShield design (v5.0)

## Material
Two kinds of surface, each with one job:
- **Neumorphic** (soft, moulded from the `#e8edf4` page with a light and a dark shadow): things you work with. Cards, KPI tiles, finding cards, buttons (which press in on click), and inputs and tables (sunken).
- **Glass** (`backdrop-filter` blur over translucent white or navy): things that float. Sidebar, header, banners, toasts, assistant replies, and the home page's bar and cards.
- `.blobs` behind everything: three blurred colour lights that drift slowly.
- Tokens: `--neu`, `--neu-sm`, `--neu-lg`, `--neu-in`, `--neu-in-sm`, `--glass-*` in style.css. Surface rules live in `soft.css`, loaded last.

## Home
A standalone page with a glass bar. The centrepiece is a raised dial: its inset ring is a conic gradient driven by `--p` (set from `data-gauge` in fx.js) and its ports orbit on a dashed ring (`--a` set per chip). Glass cards with `data-depth` move with the cursor, and the dial (`data-tilt`) tilts in 3D.


**A light service-desk app.** Modelled on the RTC Service Desk: a navy sidebar, a light workspace, white cards with
soft shadows, KPI tiles, clean tables and an orange / blue / green stripe. No dark theme.

## Tokens

| Name | Value | Use |
|---|---|---|
| Navy | `#0a1d37` | Sidebar, the home and sign-in panel, code blocks |
| Workspace | `#f4f6f9` | Page background, under a faint hex grid |
| Card | `#ffffff`, border `#e4e8ee`, radius 10px | Every surface |
| Ink / secondary / muted | `#0f1c2e` / `#334155` / `#667085` | Text |
| Brand blue | `#1b4f9c` (hover `#163f7d`) | Primary buttons, links, focus |
| Stripe | `#f37021` / `#1e88e5` / `#2e9b4f` | Top of the sidebar, report header, logo mark |
| Orange | `#f37021` | "Add server", the current page marker in the sidebar |
| Danger, warning, notice, safe | `#c62828`, `#d97706`, `#1e6fd9`, `#15803d` | Severity, KPI tiles, badges |

Type: Inter (self-hosted) at 14.5px for text; JetBrains Mono for commands, ports and server names.

## Layout

- **Sidebar** (264px): brand, sections (Monitor, Help, Account), owner card. On small screens it becomes a top bar.
- **Header**: breadcrumb, today's date, "Add server".
- **Workspace**: KPI tiles, then cards and tables.
- **Home and sign-in**: a split screen, navy panel left, white panel right.

## Less text

Each finding opens to **What we found** and **Fix**; the explanation is folded under **Why it matters**. Section
introductions are a line at most.

## Motion

Sidebar and header slide in; cards and rows rise in one after another as they appear; numbers count up; sparklines
draw; buttons ripple and gather a glassy highlight near the cursor; the hex grid glows under the cursor; the stripe
sweeps in. Everything switches off with reduced motion.

## Where it lives

- `server/static/style.css`: page layouts and tokens.
- `server/static/theme.css`: the shell, cards, KPI tiles, tables, buttons, forms, split screens, assistant, motion.
- `server/static/fx.js`: hex grid, glass buttons, reveals, ripples, clickable rows, the date.
