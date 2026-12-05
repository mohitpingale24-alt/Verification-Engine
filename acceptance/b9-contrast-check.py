#!/usr/bin/env python3
"""B9 dark-theme contrast check (fix round, Phase 6 verdict FAIL).

Parses the ACTUAL token values from frontend/src/design-system/tokens.css
AND the ACTUAL var() references in frontend/src/styles.css, then computes
WCAG 2.x contrast ratios for every text/fill pair the CSS uses (button fills,
badges, banners, nav, breadcrumbs, ...), both themes.
Exit 0 only if every listed pair is >= 4.5:1.

Usage: python3 b9-contrast-check.py [--candidates]
  --candidates also prints white-on-candidate ratios for proposed fills and
  ratios for proposed light --nav-active-bar values.
"""
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent / "frontend" / "src"
TOKENS = BASE / "design-system" / "tokens.css"
STYLES = BASE / "styles.css"

def parse_tokens(path):
    text = path.read_text()
    themes = {}
    for whole, name, block in re.findall(r"(\[data-theme=\"(light|dark)\"\]|:root)\s*\{([^}]*)\}", text):
        theme = name if name else "light"
        d = {}
        for var, val in re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", block):
            d[var] = val.lower()
        themes.setdefault(theme, {}).update(d)
    return themes["light"], themes["dark"]

def rule_var(css, selector, prop):
    """Return the var(--x) token (or literal) used for `prop` in `selector`."""
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert m, f"rule not found: {selector}"
    m2 = re.search(r"(?<![\w-])" + prop + r"\s*:\s*([^;]+);", m.group(1))
    assert m2, f"{prop} not found in {selector}"
    v = m2.group(1).strip()
    vm = re.match(r"var\(--([\w-]+)\)", v)
    return ("--" + vm.group(1)) if vm else v

def lum(hexcol):
    hexcol = hexcol.lower()
    if len(hexcol) == 4:  # expand #rgb -> #rrggbb
        hexcol = "#" + "".join(c * 2 for c in hexcol[1:])
    r, g, b = (int(hexcol[i:i+2], 16) / 255 for i in (1, 3, 5))
    def lin(c):
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = lin(r), lin(g), lin(b)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b

def ratio(fg, bg):
    l1, l2 = sorted((lum(fg), lum(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)

LIGHT, DARK = parse_tokens(TOKENS)
CSS = STYLES.read_text()

# Resolve the fill / separator roles from the live stylesheet, not from
# assumptions: which token each rule actually references.
PRIMARY_FILL = rule_var(CSS, ".button.primary", "background")
PRIMARY_TEXT = rule_var(CSS, ".button.primary", "color")
PRIMARY_HOVER_FILL = rule_var(CSS, ".button.primary:hover", "background")
DANGER_FILL = rule_var(CSS, ".button.danger", "background")
DANGER_TEXT = rule_var(CSS, ".button.danger", "color")
CRUMB_SEP = rule_var(CSS, ".ds-crumb-sep", "color")
PATH_DIV = rule_var(CSS, ".path-divider", "color")

def resolve(theme, spec):
    if spec.startswith("#"):
        return spec
    return theme[spec[2:]]

# (label, background spec, foreground spec) -- token names or literal hex.
PAIRS = [
    # --- D1/D2: button fills with their text (roles resolved from styles.css) ---
    ("primary fill vs text (.button.primary)", PRIMARY_FILL, PRIMARY_TEXT),
    ("primary hover fill vs text (.button.primary:hover)", PRIMARY_HOVER_FILL, PRIMARY_TEXT),
    ("danger fill vs text (.button.danger)", DANGER_FILL, DANGER_TEXT),
    # --- other fills carrying white / light text ---
    ("nav active bg vs white (.nav-item.active, .nav-counter, .avatar)", "--nav-active-bg", "#ffffff"),
    ("nav bg vs white (.brand)", "--nav-bg", "#ffffff"),
    ("nav bg vs #dbe4ec (.toast, .profile-card strong)", "--nav-bg", "#dbe4ec"),
    ("nav bg-soft vs nav-active-bar (.brand-symbol icon)", "--nav-bg-soft", "--nav-active-bar"),
    ("nav-active-bg vs nav-active-bar (active nav icon)", "--nav-active-bg", "--nav-active-bar"),
    ("nav bg vs nav-active-bar (.toast icon)", "--nav-bg", "--nav-active-bar"),
    # --- D3: breadcrumb / path separators (colour resolved from styles.css) ---
    ("breadcrumb sep vs surface (.ds-crumb-sep)", "--surface", CRUMB_SEP),
    ("path divider vs surface (.path-divider)", "--surface", PATH_DIV),
    # --- accent / bad / good / warn / info as TEXT (Step 5 F1 pairs) ---
    ("accent text on surface (.eyebrow, .text-button, tabs)", "--surface", "--accent"),
    ("accent-strong text on surface (.text-button:hover)", "--surface", "--accent-strong"),
    ("accent text on accent-soft (badge-info, topbar-avatar, step no.)", "--accent-soft", "--accent"),
    ("bad text on bad-soft (.error-banner, .ds-error, badge.bad)", "--bad-soft", "--bad"),
    ("bad text on surface (.danger-quiet, .result-symbol.bad)", "--surface", "--bad"),
    ("good text on good-soft (.badge.good, .jobs-indicator)", "--good-soft", "--good"),
    ("good text on surface (.result-symbol)", "--surface", "--good"),
    ("warn text on warn-soft (.badge.warn, .gap-card, .inline-warning)", "--warn-soft", "--warn"),
    ("warn text on surface (.metric-warn strong, .result-symbol.warn)", "--surface", "--warn"),
    ("info text on info-soft (.badge, .resource-kind)", "--info-soft", "--info"),
    # --- neutrals ---
    ("ink on surface", "--surface", "--ink"),
    ("ink-strong on surface", "--surface", "--ink-strong"),
    ("muted on surface", "--surface", "--muted"),
    ("muted on surface-muted (.step-number, thead)", "--surface-muted", "--muted"),
    ("faint on surface (.ds-crumbs, .topbar-path)", "--surface", "--faint"),
    ("faint on bg (.workspace-footer)", "--bg", "--faint"),
    ("faint on surface-muted (.upload-zone span, graph label)", "--surface-muted", "--faint"),
    # --- nav text ---
    ("nav-ink on nav-bg (.nav-item)", "--nav-bg", "--nav-ink"),
    ("nav-ink-dim on nav-bg (nav group, brand small)", "--nav-bg", "--nav-ink-dim"),
    ("nav-active-ink on nav-active-bg (active nav text)", "--nav-active-bg", "--nav-active-ink"),
]

def main():
    show_candidates = "--candidates" in sys.argv
    print(f"tokens: {TOKENS}")
    print(f"styles: {STYLES}")
    print(f".button.primary  background={PRIMARY_FILL} text={PRIMARY_TEXT}; hover background={PRIMARY_HOVER_FILL}")
    print(f".button.danger   background={DANGER_FILL} text={DANGER_TEXT}")
    print(f".ds-crumb-sep    color={CRUMB_SEP}; .path-divider color={PATH_DIV}")
    print(f"light --accent={LIGHT.get('accent')} --accent-strong={LIGHT.get('accent-strong')} --bad={LIGHT.get('bad')} --nav-active-bar={LIGHT.get('nav-active-bar')}")
    print(f"dark  --accent={DARK.get('accent')} --accent-strong={DARK.get('accent-strong')} --bad={DARK.get('bad')} --nav-active-bar={DARK.get('nav-active-bar')}")
    print(f"light --accent-fill={LIGHT.get('accent-fill')} --accent-fill-hover={LIGHT.get('accent-fill-hover')} --bad-fill={LIGHT.get('bad-fill')}")
    print(f"dark  --accent-fill={DARK.get('accent-fill')} --accent-fill-hover={DARK.get('accent-fill-hover')} --bad-fill={DARK.get('bad-fill')}")
    print()
    worst = []
    for theme_name, theme in (("light", LIGHT), ("dark", DARK)):
        print(f"== {theme_name} ==")
        for label, bg_spec, fg_spec in PAIRS:
            bg = resolve(theme, bg_spec)
            fg = resolve(theme, fg_spec)
            r = ratio(fg, bg)
            flag = "PASS" if r >= 4.5 else "** FAIL **"
            if r < 4.5:
                worst.append((theme_name, label, r))
            print(f"  {r:5.2f}:1  {flag:10s} {label}  ({fg} on {bg})")
        print()
    if show_candidates:
        print("== candidate dark fills, white text ==")
        for cand in ["#2769a9", "#2b6cb0", "#25639f", "#1f66a8",
                     "#1d5a92", "#174f82", "#1a5488",
                     "#b53428", "#c0392b", "#b93226", "#c23b2e"]:
            print(f"  white on {cand}: {ratio('#ffffff', cand):5.2f}:1")
        print("== candidate light --nav-active-bar (icon) on light nav bgs ==")
        for cand in ["#5b9bd5", "#6ea8d8", "#79aede", "#7fb2dd", "#82b6e2", "#86b8e4", "#8fbde6"]:
            rs = [ratio(cand, bg) for bg in ("#23405a", "#1e3449", "#16283a")]
            print(f"  {cand} on #23405a/#1e3449/#16283a: " +
                  " / ".join(f"{r:5.2f}:1" for r in rs))
        print()
    if worst:
        print(f"RESULT: FAIL — {len(worst)} pair(s) below 4.5:1")
        for t, label, r in worst:
            print(f"  {t}: {label} {r:.2f}:1")
        return 1
    print("RESULT: PASS — all listed pairs >= 4.5:1 in both themes")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
