# Hyperbox UI — Design System Reference

Source: `crates/tokens/data/tokens.json` in [daedlock/hyperbox](https://github.com/daedlock/hyperbox) (GPL-3.0-or-later), a fast, local-first Rust/QML email client. This file is a compact human-readable digest of that token file — the kind of DESIGN.md a coding agent would drop into a repo to build in Hyperbox's visual style.

- **System name:** Hyperbox UI, version 1
- **Stack:** Rust core + Qt 6/QML UI (`Hyperbox.Ui` component kit), `crates/tokens/` reads `tokens.json`, converts OKLCH → sRGB, and generates `Theme.qml` / `Icons.qml`
- **Philosophy:** monochrome-first interface, a single accent color for things that need attention. Every color is authored in OKLCH so tints/states/text stay in the same hue family — only lightness moves.

## Themes

Four themes share one token set: `dark`, `light`, `system-dark`, `system-light` (the System pair tracks the desktop's Material You palette and accent/surface tint, adjusting lightness only where needed to hold contrast).

**Contrast rules:** all text meets WCAG AAA (7:1) against every surface it can sit on, including muted/subtle text and status colors; controls and input borders meet 3:1.

## Color

141 color tokens, grouped as:

| Group          | Tokens                                                                                                                                                                      | Purpose                                                                                                                                                                              |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Surfaces       | `canvas`, `surface`, `surface-card(-hover/-pressed)`, `surface-raised(-hover/-selected)`, `surface-hover/-selected/-pressed`                                                | Reader pane, lists, in-flow cards, floating layers (menus/palette/toasts)                                                                                                            |
| Islands/chrome | `chrome(-hover/-selected/-pressed)`, `island(-card)(-hover/-pressed)`, `island-hover/-selected/-pressed`, `inverted-chrome-*`, `inverted-island-*`                          | "Islands" layout: rail + sidebar sit on a darker `chrome` ground, panels float as lighter `island`s. Inverted variants support Hyperbox's alternate (JetBrains-style) stacking order |
| Controls/lines | `control-thumb`, `control-off/-hover/-locked/-locked-fill`, `line`, `line-strong`                                                                                           | Switches, dividers, borders                                                                                                                                                          |
| Text           | `fg`, `fg-muted`, `fg-subtle`, `fg-disabled`, `fg-on-primary`                                                                                                               | Foreground hierarchy                                                                                                                                                                 |
| Primary/accent | `primary(-hover/-active)`, `accent`, `accent-solid`, `accent-soft`, `accent-on-soft`, `highlight`                                                                           | Primary action color + the single accent hue                                                                                                                                         |
| Status         | `danger(-soft/-on-soft)`, `warning`, `success`, `star`                                                                                                                      | Semantic states                                                                                                                                                                      |
| Code           | `code-name/-attr/-value/-mark`                                                                                                                                              | Syntax-style highlighting                                                                                                                                                            |
| Accounts       | `acct-1` … `acct-12`                                                                                                                                                        | Per-account color marks (12 distinct, solved for ≥3:1 contrast)                                                                                                                      |
| Compose/send   | `send-edge-base/-still/-failed`, `send-seal`, `send-halo`, `send-failed-tint`                                                                                               | Compose/send-state visuals                                                                                                                                                           |
| Attachments    | `mark-face-top/-left/-right`, `mark-stroke`                                                                                                                                 | 3D-folded file/attachment icon                                                                                                                                                       |
| Calendar       | `cal-off-hours`, `cal-today`, `cal-on-today`, and per-calendar families `cal-1`…`cal-4` (`-fill/-hover/-bar`, `×2`, `×3` variants, `-past`, `-past-ink`, `-on-bar`, `-ink`) | Calendar event coloring across up to 4 calendars with overlap tiers                                                                                                                  |
| `scrim`        | —                                                                                                                                                                           | Modal/overlay backdrop                                                                                                                                                               |

**Representative values (OKLCH, dark / light):**

| Token                  | Dark                           | Light                          |
| ---------------------- | ------------------------------ | ------------------------------ |
| `canvas`               | `oklch(0.1810 0.0064 285.0)`   | `oklch(1.0000 0 0)`            |
| `surface`              | `oklch(0.2030 0.0061 285.0)`   | `oklch(0.9830 0.0040 285.0)`   |
| `chrome`               | `oklch(0.1800 0.0060 285.0)`   | `oklch(0.9370 0.0050 285.0)`   |
| `island`               | `oklch(0.2150 0.0060 285.0)`   | `oklch(1.0000 0 0)`            |
| `fg`                   | `oklch(0.9764 0.0013 285.0)`   | `oklch(0.1452 0.0021 285.0)`   |
| `fg-muted`             | `oklch(0.9073 0.0027 285.0)`   | `oklch(0.3313 0.0105 285.0)`   |
| `accent`               | `oklch(0.8514 0.0743 280.0)`   | `oklch(0.3931 0.1609 280.0)`   |
| `accent-solid`         | `oklch(0.6653 0.1809 280.0)`   | `oklch(0.5426 0.2327 280.0)`   |
| `danger`               | `oklch(0.8551 0.0789 16.9)`    | `oklch(0.3983 0.1422 24.2)`    |
| `warning`              | `oklch(0.8499 0.1222 80.6)`    | `oklch(0.3831 0.0841 85.0)`    |
| `success`              | `oklch(0.8350 0.0861 163.1)`   | `oklch(0.3722 0.0830 157.1)`   |
| `line` / `line-strong` | `0.2815` / `0.3528` (285° hue) | `0.9167` / `0.8605` (285° hue) |

Neutrals share one hue per theme (285° in Dark/Light); the accent family shares its own accent hue (280°) across all its tints and states.

## Typography

Families: `sans` → `"Geist", "Inter", system-ui, sans-serif`; `mono` → `"Geist Mono", "JetBrains Mono", ui-monospace, monospace`.

**Interface group (sans), 12 styles:**

| Style           | Size/Line-height | Weight              | Usage                                               |
| --------------- | ---------------- | ------------------- | --------------------------------------------------- |
| `text-title`    | 20/28px          | 600                 | Thread subject, screen titles                       |
| `text-subtitle` | 15/22px          | 600                 | Sheet/dialog titles, palette input                  |
| `text-heading`  | 14/20px          | 600                 | Pane headers, settings rows                         |
| `text-body`     | 14/22px          | 400                 | Message bodies, descriptions                        |
| `text-row`      | 13/18px          | 400 (600 if unread) | Thread rows and lists                               |
| `text-label`    | 13/16px          | 500                 | Buttons, segmented controls, menu items             |
| `text-control`  | 13/16px          | 400                 | List-style controls: menus, palette, search, toasts |
| `text-label-sm` | 12/16px          | 500                 | Badges, tooltips, small buttons, chips              |
| `text-caption`  | 12/16px          | 400                 | Meta lines, helper text                             |
| `text-micro`    | 10/12px          | 600                 | Small avatar initials, thumbnail extensions         |
| `text-initials` | 12/16px          | 600                 | Avatar initials at 28–32px                          |
| `text-axis`     | 11/14px          | 400                 | Calendar axis labels                                |

**Mono group:** `mono-key` (11/14px, 500 — kbd keys), `mono-query` (12/16px, 500 — search operators/query chips).

## Spacing (4px grid)

`space-1` 4px · `space-2` 8px · `space-3` 12px · `space-4` 16px · `space-6` 24px · `space-8` 32px · `space-12` 48px — panes and rows snap to this scale.

## Radius

`radius-xs` 4px (smallest controls) · `radius-sm` 6px (chips, badges, segments) · `radius-md` 8px (buttons, inputs, rail items) · `radius-lg` 12px (cards, settings groups) · `radius-xl` 16px (floating layers) · `radius-full` 9999px (avatars, switches, unread dot).

## Size (fixed heights/widths for layout alignment)

| Token                                               | Value              | Notes                                                         |
| --------------------------------------------------- | ------------------ | ------------------------------------------------------------- |
| `control-sm` / `control-md`                         | 26px / 32px        | Toolbar/small vs. default control height                      |
| `row-compact` / `row-comfortable`                   | 34px / 56px        | Thread row density                                            |
| `rail-width`                                        | 76px               | Nav rail (hosts macOS window buttons)                         |
| `sidebar-width` (min/max)                           | 240px (208–400px)  | Expanded sidebar, drag range                                  |
| `list-width` (min/max)                              | 420px (372–600px)  | Mail list column                                              |
| `reader-width-min` / `reader-column-max`            | 600px / 820px      | Reader pane sizing                                            |
| `width-compact` / `width-medium` / `width-expanded` | 360 / 916 / 1212px | Responsive breakpoints: phone → list+reader → +docked sidebar |
| `touch-target`                                      | 44px               | Minimum hit area on touch                                     |
| `bottom-bar`                                        | 56px               | Touch/compact bottom bar height                               |
| `row-action-width`                                  | 72px               | Swipe-action width per thread row                             |

## Shadow (Linear-style elevation)

Composed of a translucent 1px ring + faint top highlight (dark themes) + two soft shadows (contact + ambient) — never a solid border plus a shadow.

- `shadow-card` — in-flow cards on `surface-card`
- `shadow-popover` — floating layers (palette, menus, dialogs, compose, toasts)
- `shadow-focus` — a canvas-colored gap ring plus an accent-colored outer ring for keyboard focus

## Motion

- **Durations:** `duration-instant` → `duration-slow`, plus `duration-toast`, `duration-exit`, `duration-spin`, `duration-pulse`, nav `duration-push` (200ms) / `duration-pop` (160ms) / `duration-settle` (320ms), `stagger-enter` (30ms). All scaled by `motion-scale` (reads the desktop's reduced-motion setting; 0 removes movement).
- **Easing:** `ease-standard` (in-place resize), `ease-enter` (arrivals), `ease-exit` (departures), `ease-pulse` (looping pulses), `ease-linear` (progress only).
- **Springs** (UIKit/SwiftUI-style `spring(response, damping)`): `spring-smooth` (no bounce — layout/size changes), `spring-snappy` (small bounce — arrivals), `spring-bouncy` (moments of joy — sent checkmark), `spring-quick`, `spring-shell` (reply-box → toast transition).
- **Timing (never scaled by motion-scale):** tooltip delay 500ms, skeleton delay 300ms, spinner delay 400ms (min shown 600ms), toast life 6s (error 10s), undo-send window 5s, "copied" confirmation 1.5s.
- **Gesture tuning:** 8px axis-lock, 0.4 commit fraction, 500px/s flick threshold, 0.55 rubber-band resistance, 1.6× pinch-zoom step, 1.08× icon threshold scale.

## Notes on using this system elsewhere

- Colors are authored in OKLCH; convert to sRGB/hex for web/CSS use.
- The "Islands" visual language (darker `chrome` ground under lighter floating `island` panels) is the signature layout idea — worth preserving if restyling another app "in the style of Hyperbox."
- Full source (all 141 color tokens with exact values and usage notes) lives in `crates/tokens/data/tokens.json` in the repo if you need the complete file rather than this digest.
