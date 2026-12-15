"""Render results/combined_draft.md (written by fill.py) as the report's two HTML pages in
the analysis series' style: index.html (results) and methods.html (the draft's appendix),
at the repository root, which GitHub Pages serves. The pages link assets/series.css and
assets/fonts.css.

It also writes assets/social-card.html, the source of the share preview image
(assets/social-card.jpg, rendered by scripts/report/social_card.py), from the same chart
data as Table 1a, and puts Open Graph and Twitter card tags on both pages.

Run from the repository root, after fill.py:
    .venv/bin/python -I scripts/report/build_pages.py
"""

import hashlib
import html
import math
import posixpath
import re
import sys
from pathlib import Path

from markdown_it import MarkdownIt
from mdit_py_plugins.footnote import footnote_plugin

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python -I leaves it out
import numfmt  # noqa: E402
from round6 import WALLETS  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
# The published site, for the share tags, which need absolute URLs.
SITE_URL = "https://kdmukai-bot.github.io/post-quantum-signature-benchmarks/"
CARD_IMAGE = "assets/social-card.jpg"
CARD_SRC = ROOT / "assets" / "social-card.html"
# The share card's table (owner, 2026-12-12: Table 1a, each signature's typical time, in
# place of Table 1b), and its chart as summary_chart drew it, for the card and its alt
# text.
CARD_TABLE = "1a"
CARD = dict()
SRC = ROOT / "results" / "combined_draft.md"
OUT = ROOT / "index.html"
# The masthead's Updated date: bump it with every substantive change to the published
# pages, in the same edit as its entry in the corrections section.
UPDATED = "2026-12-15"

# The part break goes before the first second-level heading that matches this pattern:
# everything above it is for a general reader, everything below it is detail to check.
PARTBREAK_AT = re.compile(r"^(\d+\.?\s*)?(Detailed results|Detail)", re.I)

# Table layout: one alignment per column, and no line breaks inside a
# value. A column is numeric when every cell that holds a value starts with a number;
# cells that hold no value (empty, n/a, pending, a dash) do not decide it. Numeric
# columns, header included, are right-aligned and never wrap, except that a trailing
# footnote marker may move to a second line. Row labels and headers break only after a
# comma or colon, before a parenthesis, and (headers) between "Pi Zero 2" and its "W".
VALUE_CELL = re.compile(r"^[~<>≈±+\-−]?\s*\.?\d")
NEUTRAL_CELL = re.compile(r"^(n/a|pending|[-−–—]|)$", re.I)
TRAIL_FN = re.compile(r'((?:\s*<a class="fnref" href="#fn-\d+">\[\d+\]</a>)+)\s*$')
LABEL_BREAKS = r"((?<=[,:]) | (?=\())"
HEAD_BREAKS = r"((?<=[,:]) | (?=\()|(?<=Pi Zero 2) (?=W\b))"
VALUE_MAX = 24  # a longer cell is a description (a clock with notes), so its column wraps
LABEL_SEG_MAX = 40  # longer unbreakable stretches wrap normally instead
HEAD_SEG_MAX = 30

EXTRA_CSS = """
/* Page width: 55rem, close to GitHub's 980px content width at the laptop font size;
   phones are unaffected, since the column already fills the screen there. */
:root{ --measure:55rem; }
/* Section headings outrank every table and chart title. The number is set in the title's
   own face, size, and weight, so it reads as part of the heading rather than as a note,
   and a dark rule marks where each section starts. Phones get a smaller size, which keeps
   the part title ("The measurements in full") above the section headings. */
h2, .partbreak ~ h2{ font-size:1.62rem; font-weight:700; line-height:1.2;
  padding-top:1.1rem; border-top:2px solid var(--ink); }
h2 .num{ font-family:var(--sans); font-size:1em; font-weight:700; letter-spacing:0;
  margin-right:.45em; font-variant-numeric:tabular-nums; }
@media (max-width:639px){ h2, .partbreak ~ h2{ font-size:1.45rem; } }
/* Tables of four or more columns run wider than the text column (the wide layout), and
   section headings and part titles span the same width, so a table never sticks out past
   the heading above it: the section number lines up with the table titles' left edge,
   while paragraphs stay in the column. The wide layout is set here in rem, the same width
   as the stylesheet's 104ch of body text, because ch would change with a heading's larger
   type. On phones the two widths are equal and nothing moves. */
:root{ --wide:min(60rem, calc(100vw - 2.2rem));
  --col:calc(min(var(--measure), 100vw) - 2.2rem);
  --out:calc((var(--wide) - var(--col)) / 2); }
.wide{ width:var(--wide); }
h2, .partbreak{ margin-left:calc(-1 * var(--out)); margin-right:calc(-1 * var(--out)); }
.partbreak > p:not(.eyebrow){ margin-left:var(--out); margin-right:var(--out); }
.tablewrap td.num, .tablewrap th.num{ text-align:right; }
.tablewrap th{ white-space:normal; font-family:var(--sans); font-size:.86rem;
  letter-spacing:0; text-transform:none; color:var(--ink); font-weight:650;
  line-height:1.3; vertical-align:bottom; }
.tablewrap .nw{ white-space:nowrap; }
.tablewrap tr.gap td{ height:1.1rem; padding:0; border:0; background:none; }
.tablewrap td.child{ padding-left:1.9rem; }
.tablewrap.summary{ max-width:36rem; }
.tablewrap.summary table{ font-size:1.12rem; }
.tablewrap.summary td{ padding:.6rem 1rem; vertical-align:baseline; }
.tablewrap.summary td.child{ padding-left:2rem; }
.tablewrap.summary td.num{ font-family:var(--sans); font-size:1.4rem; font-weight:700;
  color:var(--ink); font-variant-numeric:tabular-nums; }
.cbars{ margin:1.6rem 0; }
/* Table and chart titles sit a step below the section headings, about the size of a
   subsection heading. */
.cbar-title{ font-family:var(--sans); font-size:.98rem; font-weight:650; line-height:1.35;
  color:var(--ink); padding:.7rem .75rem .65rem; background:var(--raised);
  border-top:2px solid var(--accent); }
.cbar-grid{ display:grid; grid-template-columns:max-content 1fr; }
/* Tables 1b and 1c share one label width, so their zero lines align. */
@media (min-width:561px){
  .cbars .cbar-grid{ grid-template-columns:minmax(16rem, max-content) 1fr; } }
.cbar-row{ display:contents; }
.cbar-name, .cbar-plot{ border-bottom:1px solid var(--rule); }
.cbar-name{ padding:.55rem .75rem; font-size:1.04rem; line-height:1.3; white-space:nowrap;
  display:flex; align-items:center; }
.cbar-plot{ position:relative; min-height:2.6rem; }
.cbar-plot::before{ content:""; position:absolute; top:0; bottom:-1px; left:var(--x0);
  margin-left:-1px; border-left:2px solid var(--ink); }
.cbar-axis .cbar-name, .cbar-axis .cbar-plot{ border-bottom:1px solid var(--rule-strong); }
.cbar-axis .cbar-plot{ min-height:2rem; }
@media (max-width:560px){
  .cbar-grid{ grid-template-columns:1fr; }
  .cbar-name{ white-space:normal; border-bottom:0; padding:.5rem .5rem 0; }
  .cbar-axis .cbar-name{ display:none; }
  .cbar-plot{ min-height:2.3rem; }
}
.cbar{ position:absolute; top:50%; height:20px; margin-top:-10px; }
.cbar.ours, .cbar.other{ border-radius:0 4px 4px 0; min-width:2px; }
.cbar.ours{ background:var(--b1); }
.cbar.other{ background:var(--faint); }
.cbar-key{ display:flex; flex-wrap:wrap; gap:.2rem 1.4rem; font-size:.88rem;
  color:var(--ink); margin:.1rem 0 .7rem; }
.cbar-key span{ white-space:nowrap; }
.cbar-key i{ display:inline-block; width:.75rem; height:.75rem; border-radius:2px;
  margin-right:.4rem; vertical-align:-.06rem; }
.cbar-key i.ours{ background:var(--b1); }
.cbar-key i.other{ background:var(--faint); }
.cbar-val{ position:absolute; top:50%; transform:translateY(-50%);
  white-space:nowrap; }
.cbar-val{ font-weight:700; font-size:1.12rem; color:var(--ink);
  font-variant-numeric:tabular-nums; }
.cbar-val.muted{ font-weight:400; color:var(--muted); font-size:1rem; }
.cbar-ghead{ grid-column:1 / -1; padding:.9rem .75rem .35rem; font-size:.94rem;
  font-weight:650; color:var(--ink); border-bottom:1px solid var(--rule); }
.cbar-gnote{ margin-left:.5rem; font-size:.84rem; font-weight:400; color:var(--muted); }
/* A step chart's unit, on a line of its own under its title. */
.cbar-unit{ display:block; margin-top:.15rem; font-size:.86rem; font-weight:400;
  color:var(--muted); }
.cbar-table summary{ cursor:pointer; font-size:.86rem; color:var(--muted); }
/* Section 3's sub-parts under each board (stateless signing, key generation, P-521): a
   small label a step below the board's heading, distinct from the boxed table and chart
   titles. A board's heading, followed by its sub-parts, is set larger than other
   subsection headings so that it outranks them. */
h3:has(+ h4){ font-size:1.32rem; font-weight:700; margin-top:2.8rem; }
h4{ scroll-margin-top:1.4rem; font-family:var(--sans); font-size:.78rem; font-weight:700;
  letter-spacing:.07em; text-transform:uppercase; color:var(--accent-ink);
  margin:2.1rem 0 .7rem; padding-bottom:.35rem;
  border-bottom:1px solid var(--rule-strong); }
/* Charts whose labels carry a second line (section 3's steps, with each step's factor;
   Tables 2a to 2e, with each figure's setup): labels wrap. */
.cbars.labeled{ margin:.6rem 0 1.2rem; }
.cbars.labeled .cbar-name{ white-space:normal; font-size:.98rem; }
.cbar-sub{ display:block; font-size:.84rem; color:var(--muted); }
@media (min-width:561px){
  .cbars.labeled .cbar-grid{ grid-template-columns:minmax(14rem, 21rem) 1fr; } }
/* Our boards' color in the bar charts, light and dark. */
:root{ --b1:#257de0; }
@media (prefers-color-scheme:dark){ :root:not([data-theme="light"]){ --b1:#338ced; } }
:root[data-theme="dark"]{ --b1:#338ced; }
.whole{ white-space:nowrap; }
.tablewrap.summary td.num.up{ color:var(--pass); }
.tablewrap.summary td.num.down{ color:var(--accent); }
.tablewrap.summary th{ font-size:1rem; }
.tablewrap caption{ caption-side:top; text-align:left; font-family:var(--sans);
  font-size:.98rem; font-weight:650; line-height:1.35; color:var(--ink);
  padding:.7rem .75rem .65rem; background:var(--raised);
  border-top:2px solid var(--accent); }
.tablewrap tr.group td{ background:var(--raised); color:var(--ink); padding-top:.5rem;
  padding-bottom:.5rem; border-top:1px solid var(--rule-strong);
  border-bottom:1px solid var(--rule-strong); }
.tablewrap .fnwrap{ white-space:normal; }
section.footnotes{ margin-top:3rem; font-size:.86rem; color:var(--muted); }
section.footnotes ol{ padding-left:1.4rem; }
hr.footnotes-sep{ border:0; border-top:1px solid var(--rule); margin:3rem 0 1rem; }
.footnote-ref a, .footnote-backref{ text-decoration:none; }
"""


def slugify(text, used):
    """GitHub's heading anchors, which the draft's in-page links use: lowercase, drop
    everything but letters, digits, underscores, spaces, and hyphens, spaces to hyphens,
    and -1, -2 on repeats."""
    base = re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-") or "section"
    slug, n = base, 1
    while slug in used:
        slug, n = f"{base}-{n}", n + 1
    used.add(slug)
    return slug


def whole(text):
    """Keep "P-521" on one line in a heading or the contents list."""
    return text.replace("P-521", '<span class="whole">P-521</span>')


def strip_tags(s):
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def render(md_text):
    md = MarkdownIt("commonmark", {"html": True}).enable("table").use(footnote_plugin)
    body = md.render(md_text)

    # Title and standfirst: the first h1 and the first paragraph after it.
    title = "Draft"
    m = re.search(r"<h1>(.*?)</h1>\s*", body, re.S)
    if m:
        title = strip_tags(m.group(1))
        body = body[: m.start()] + body[m.end():]
    standfirst = ""
    m = re.match(r"\s*<p>(.*?)</p>\s*", body, re.S)
    if m:
        standfirst = m.group(1)
        body = body[m.end():]

    # Numbered, self-linking h2 headings; a contents list; the part break.
    used, toc, part = set(), [], 1
    counter = [0]

    def h2(match):
        text = match.group(1)
        plain = strip_tags(text)
        numm = re.match(r"^(\d+)\.?\s+", plain)
        plain_nonum = re.sub(r"^\d+(\.\d+)*\.?\s+", "", plain)
        text_nonum = re.sub(r"^\d+(\.\d+)*\.?\s+", "", text)
        # Keep the draft's own section numbers (its text cites them); count otherwise.
        counter[0] = int(numm.group(1)) if numm else counter[0] + 1
        slug = slugify(plain, used)
        brk = ""
        nonlocal part
        if part == 1 and PARTBREAK_AT.match(plain_nonum):
            part = 2
            brk = (
                '<div class="partbreak">\n  <p class="eyebrow">Detail</p>\n'
                '  <h2 class="parttitle">The measurements in full</h2>\n'
                "  <p>Everything above is the summary. What follows is every measured figure"
                " with its run count and inputs, written to be checked rather"
                " than read.</p>\n</div>\n"
            )
        toc.append((part, slug, plain_nonum, counter[0]))
        return (
            f'{brk}<h2 id="{slug}"><a class="anchor" href="#{slug}">'
            f'<span class="num">{counter[0]}</span>{whole(text_nonum)}</a></h2>'
        )

    body = re.sub(r"<h2>(.*?)</h2>", h2, body, flags=re.S)

    def h3(match):
        text = match.group(1)
        slug = slugify(strip_tags(text), used)
        return f'<h3 id="{slug}"><a class="anchor" href="#{slug}">{text}</a></h3>'

    body = re.sub(r"<h3>(.*?)</h3>", h3, body, flags=re.S)

    def h4(match):
        slug = slugify(strip_tags(match.group(1)), used)
        return f'<h4 id="{slug}">{match.group(1)}</h4>'

    body = re.sub(r"<h4>(.*?)</h4>", h4, body, flags=re.S)

    # Footnotes are a list of "[n] ..." items under the Footnotes heading: give each an
    # id, then link every other "[n]" marker to it.
    body = re.sub(r"<li>\[(\d{1,3})\]", r'<li id="fn-\1">[\1]', body)
    body = re.sub(r"(?<!<li id=\"fn-)(?<![\w>])\[(\d{1,3})\](?!\()",
                  r'<a class="fnref" href="#fn-\1">[\1]</a>', body)
    # Undo the link inside each footnote's own label.
    body = re.sub(r'(<li id="fn-\d+">)<a class="fnref" href="#fn-\d+">(\[\d+\])</a>',
                  r"\1\2", body)

    # Tables: scroll wrapper, wide layout past five columns, layout rules above.
    def split_marks(inner):
        m = TRAIL_FN.search(inner)
        return (inner[: m.start()], m.group(1).strip()) if m else (inner, "")

    def with_marks(core, marks):
        return core + (f'<span class="fnwrap"> {marks}</span>' if marks else "")

    def keep_together(inner, breaks, seg_max):
        """Wrap inner in no-wrap spans, allowing a line break only where breaks matches in
        text outside any element; leave inner alone if a stretch would exceed seg_max."""
        segs, cur, depth = [], "", 0
        for part in re.split(r"(<[^>]+>)", inner):
            if part.startswith("<"):
                cur += part
                if part.startswith("</"):
                    depth -= 1
                elif not part.endswith("/>") and not re.match(r"<(br|img|hr|wbr)\b", part):
                    depth += 1
            elif depth:
                cur += part
            else:
                bits = re.split(breaks, part)
                for k, b in enumerate(bits):
                    if k % 2:
                        segs += [cur, b]
                        cur = ""
                    else:
                        cur += b
        segs.append(cur)
        if max(len(strip_tags(s)) for s in segs[::2]) > seg_max:
            return inner
        return "".join(f'<span class="nw">{s}</span>' if k % 2 == 0 and s else s
                       for k, s in enumerate(segs))

    def cell_value(inner):
        s = re.sub(r"\[\d+\]", "", strip_tags(inner)).replace("*", "").replace("†", "")
        return s.strip()

    def table(match):
        t = match.group(0)
        head = re.search(r"<thead>(.*?)</thead>", t, re.S)
        heads = re.findall(r"<th([^>]*)>(.*?)</th>", head.group(1), re.S) if head else []
        ncols = len(heads)
        body = re.search(r"<tbody>(.*?)</tbody>", t, re.S)
        rows = [re.findall(r"<td([^>]*)>(.*?)</td>", r, re.S)
                for r in re.findall(r"<tr>(.*?)</tr>", body.group(1), re.S)] if body else []

        def is_group(cells):
            return (len(cells) > 1 and cells[0][1].strip().startswith("<strong>")
                    and not any(strip_tags(c[1]) for c in cells[1:]))

        numeric = [False] * ncols
        for j in range(1, ncols):
            vals = [cell_value(r[j][1]) for r in rows if len(r) > j and not is_group(r)]
            numeric[j] = (any(VALUE_CELL.match(v) for v in vals)
                          and all((VALUE_CELL.match(v) and len(v) <= VALUE_MAX)
                                  or NEUTRAL_CELL.match(v) for v in vals))

        def th_html(j, attrs, inner):
            core, marks = split_marks(inner)
            core = keep_together(core, HEAD_BREAKS, HEAD_SEG_MAX)
            cls = ' class="num"' if numeric[j] else ""
            return f"<th{attrs}{cls}>{with_marks(core, marks)}</th>"

        def td_html(j, attrs, inner, child=False):
            core, marks = split_marks(inner)
            if numeric[j]:
                # Summary ranking: + (faster than the baseline) green, − (slower) red.
                sign = strip_tags(core).strip()[:1]
                tone = (" up" if summary and sign == "+" else
                        " down" if summary and sign in "−-" and sign else "")
                return f'<td{attrs} class="num{tone}">{with_marks(core, marks)}</td>'
            # Labels and short text cells (a chip and clock, a source and date) break only
            # after a comma or colon; prose cells with longer stretches wrap normally.
            core = keep_together(core, LABEL_BREAKS, LABEL_SEG_MAX)
            if j == 0 and child:
                attrs += ' class="child"'
            return f"<td{attrs}>{with_marks(core, marks)}</td>"

        out = ["<table>"]
        cap = re.search(r"<caption>(.*?)</caption>", t, re.S)
        # Tables 1a to 1g are the summary rankings for casual readers, and Tables 2a to
        # 2e each board's fastest signing times: drawn as charts.
        summary = bool(cap and re.match(r"\s*Table (1[a-g]|2[a-e])\.",
                                        strip_tags(cap.group(1))))
        if cap:
            out.append(f"<caption>{cap.group(1)}</caption>")
        if head:
            out.append("<thead>\n<tr>\n" + "\n".join(
                th_html(j, a, i) for j, (a, i) in enumerate(heads)) + "\n</tr>\n</thead>")
        if body:
            out.append("<tbody>")
            in_group = False  # rows under a category heading are indented
            for k, r in enumerate(rows):
                if is_group(r):
                    if k:
                        out.append(f'<tr class="gap" aria-hidden="true"><td colspan="{ncols}">'
                                   "</td></tr>")
                    out.append(f'<tr class="group"><td colspan="{ncols}">{r[0][1]}</td></tr>')
                    in_group = True
                else:
                    # A baseline row stands on its own, between the groups.
                    child = in_group and not strip_tags(r[0][1]).endswith("(baseline)")
                    out.append("<tr>\n" + "\n".join(
                        td_html(j, a, i, child) for j, (a, i) in enumerate(r)) + "\n</tr>")
            out.append("</tbody>")
        out.append("</table>")
        # Values never wrap, so a table of four or more columns gets the wide layout.
        cls = ("tablewrap summary" if summary else
               "tablewrap wide" if ncols >= 4 else "tablewrap")
        table_html = f'<div class="{cls}">' + "\n".join(out) + "</div>"
        if summary:
            return summary_chart(cap.group(1), heads, rows, is_group, table_html)
        # Section 3's step tables (a board's time for one operation, step by step):
        # charts too, each under an unnumbered title that names the board, so a
        # screenshot of one stands alone.
        if (len(heads) == 3 and strip_tags(heads[0][1]) == "Step"
                and re.search(r"\btime\b", strip_tags(heads[1][1]), re.I)):
            return summary_chart(cap.group(1) if cap else "", heads, rows, is_group,
                                 table_html, steps=True)
        return table_html

    # Table titles: a paragraph that is only a bold line ("Table X. ..." or, over section
    # 3's step charts, an unnumbered title), directly above a table, becomes the table's
    # caption, so the title (processor, what, unit, configuration) sits inside the table's
    # frame and a screenshot of the table carries it.
    body = re.sub(r"<p><strong>((?:(?!</strong>).)*)</strong></p>\s*<table>",
                  r"<table><caption>\1</caption>", body, flags=re.S)
    body = re.sub(r"<table>.*?</table>", table, body, flags=re.S)
    return title, standfirst, body, toc


def summary_chart(title, heads, rows, is_group, table_html, steps=False):
    """Tables 1a to 1g and 2a to 2e as horizontal bar charts of time: one row per device
    or signature, in the table's order (fastest first), each bar starting at zero on a
    linear scale, so bar lengths match the printed times. A value carries its own unit
    ("24.3 ms", "1.00 s") or takes the one the value column's heading names (", ms",
    otherwise seconds). A group row of the table becomes a heading across the chart. A
    group whose longest bar is under a tenth of the chart's longest gets its own scale, on
    which that bar spans a quarter of the width, and its heading says so. Our results and
    the other signing devices' get one color each, named in a key above the bars when a
    chart has both. No bar is cut short: a bar too short to see is a finding, and its
    value is printed. Every value is printed at its bar's tip in text color; the table
    stays available behind a disclosure for screen readers and copying. CARD_TABLE's chart
    also goes on the share card. A third column headed "Setup" (Tables 2a to 2e) goes on a
    second line under each label.

    Bar geometry is CSS calc, so the value labels keep fixed room at the right at any
    width: --pr holds the labels, --u is the plot's width, --x0 is the zero line.

    With steps, section 3's step tables: rows in the table's order (the order of the
    steps), an unnumbered title naming the board with the unit on a line under it, one
    scale for every group, so that the bars show how far each step took the time down,
    and each label carries the table's third column (its factor over the step before) on
    a second line."""
    wallet_names = set(WALLETS.values())

    def plain(name):
        return re.sub(r"\s*\[\d+\]$", "", strip_tags(name)).strip()

    setups = len(heads) > 2 and strip_tags(heads[2][1]) == "Setup"
    unit = "ms" if len(heads) > 1 and re.search(r",\s*ms\b", strip_tags(heads[1][1])) else "s"
    items = []
    for r in rows:
        if is_group(r):
            items.append(dict(name=r[0][1], kind="group", w=0.0, val=""))
            continue
        if len(r) < 2:
            continue
        name, val = r[0][1], strip_tags(r[1][1]).strip()
        if steps:
            name = re.sub(r"(?<![\w-])(-O\d)\b", r'<span class="whole">\1</span>', name)
        if steps and len(r) > 2 and strip_tags(r[2][1]).strip():
            name += (f' <span class="cbar-sub">{strip_tags(r[2][1]).strip()} times as fast '
                     "as the step before</span>")
        elif setups and len(r) > 2:
            # A footnote mark stays on the line of the word before it.
            sub = re.sub(r" (?=<a class=\"fnref\")", "&nbsp;", r[2][1])
            name += f' <span class="cbar-sub">{sub}</span>'
        m = re.fullmatch(r"([\d.,]+)\s*(ms|s)?", val)
        if not m:
            items.append(dict(name=name, kind="pending", w=0.0, val=val))
            continue
        secs = float(m.group(1).replace(",", ""))
        if m.group(2):
            secs /= 1e3 if m.group(2) == "ms" else 1
        else:
            val = f"{val} {unit}"
        kind = "other" if plain(name) in wallet_names else "ours"
        items.append(dict(name=name, kind=kind, w=secs, val=val))
    span = max([it["w"] for it in items] or [1.0])
    # Each bar's length as a share of the plot's width, on its group's scale.
    runs = [[]]
    for it in items:
        if it["kind"] == "group":
            runs.append([])
        runs[-1].append(it)
    for run in runs:
        top = max([it["w"] for it in run if it["kind"] in ("ours", "other")] or [0.0])
        own = 0 < top < span / 10 and not steps
        for it in run:
            it["frac"] = it["w"] / top * 0.25 if own else it["w"] / span
            it["own"] = own

    def u(x):
        return f"var(--u) * {x:.4f}"

    marks = " ".join(re.findall(r'<a class="fnref"[^>]*>\[\d+\]</a>',
                                heads[1][1] if len(heads) > 1 else ""))
    # A step chart's unit goes on a line of its own under the title, from the value
    # column's heading: "Signing time, s" gives "Signing time in seconds; shorter is
    # better".
    unit_line = ""
    um = re.fullmatch(r"(.*?),\s*(ms|s)", plain(heads[1][1])) if steps else None
    if um:
        unit_line = (f'<span class="cbar-unit">{um.group(1)} in '
                     f'{"milliseconds" if um.group(2) == "ms" else "seconds"}; shorter is '
                     "better</span>")
    # Room at the right for the longest bar's value, which a four-digit "1,210 ms" needs
    # more of than the usual "5.09 s".
    longest = max([it for it in items if it["kind"] in ("ours", "other")],
                  key=lambda it: it["w"], default=None)
    pr = max(4.6, round(0.62 * len(longest["val"]) + 0.6, 2)) if longest else 4.6
    geo = (f"--pl:0rem; --pr:{pr}rem; --u:calc(100% - var(--pl) - var(--pr)); "
           "--x0:var(--pl)")
    kinds = set(it["kind"] for it in items)
    key = ""
    if "ours" in kinds and "other" in kinds:
        others = sum(1 for it in items if it["kind"] == "other")
        wallets = ("Other signing devices, published figures" if others > 1 else
                   "Other signing device, published figure")
        key = ('<p class="cbar-key"><span><i class="ours"></i>SeedSigner ecosystem boards, '
               f'optimized code</span><span><i class="other"></i>{wallets}</span></p>')
    out = [f'<figure class="cbars{" labeled" if steps or setups else ""}" style="{geo}">',
           (f'<figcaption class="cbar-title">{title}{" " + marks if marks else ""}'
            f"{unit_line}</figcaption>" if title else ""),
           key, '<div class="cbar-grid">']
    for it in items:
        who, kind, val, f = plain(it["name"]), it["kind"], it["val"], it["frac"]
        if kind == "group":
            note = ' <span class="cbar-gnote">own scale</span>' if it["own"] else ""
            out.append(f'<div class="cbar-ghead">{it["name"]}{note}</div>')
            continue
        if kind == "pending":
            plot = f'<span class="cbar-val muted" style="left:calc(var(--x0) + .45rem)">{val}</span>'
        else:
            plot = (f'<span class="cbar {kind}" style="left:var(--x0);width:calc({u(f)})" '
                    f'title="{html.escape(f"{who}: {val}")}"></span>'
                    f'<span class="cbar-val" style="left:calc(var(--x0) + {u(f)} + .45rem)">'
                    f"{val}</span>")
        out.append(f'<div class="cbar-row"><div class="cbar-name"><span>{it["name"]}</span>'
                   f'</div><div class="cbar-plot">{plot}</div></div>')
    out.append("</div>")
    if re.match(rf"\s*Table {CARD_TABLE}\.", strip_tags(title)):
        CARD.update(title=" ".join(strip_tags(title).split()), geo=geo,
                    grid="\n".join(out[2:]),
                    items=[(plain(it["name"]), it["val"]) for it in items
                           if it["kind"] != "group"])
    out.append(f"<details class=\"cbar-table\"><summary>Show as a table</summary>{table_html}"
               "</details>")
    out.append("</figure>")
    return "\n".join(out)


def toc_html(toc, labels=None):
    if not toc:
        return ""
    out = ['<nav class="toc">', '  <span class="tag">Contents</span>']
    current = None
    for part, slug, text, num in toc:
        if part != current:
            if current is not None:
                out.append("  </ol>")
            if labels:
                out.append(f'  <p class="tocpart">{labels[part]}</p>')
            out.append(f'  <ol start="{num}">')
            current = part
        out.append(f'    <li><a href="#{slug}">{whole(html.escape(text))}</a></li>')
    out.append("  </ol>")
    out.append("</nav>")
    return "\n".join(out)


def share_tags(title, description, url, alt, version):
    """Open Graph and Twitter card tags: the page's title and description, and the share
    card image (1200x630) with its alt text. The image address carries a version, a hash
    of the card's source, so that sites which cache preview images by address fetch the
    new card whenever it changes."""
    image = f"{SITE_URL}{CARD_IMAGE}?v={version}"
    tags = [("name", "description", description), ("property", "og:type", "article"),
            ("property", "og:title", title), ("property", "og:description", description),
            ("property", "og:url", url), ("property", "og:image", image),
            ("property", "og:image:width", "1200"),
            ("property", "og:image:height", "630"), ("property", "og:image:alt", alt),
            ("name", "twitter:card", "summary_large_image"),
            ("name", "twitter:image", image), ("name", "twitter:image:alt", alt)]
    return "\n".join(f'<meta {k}="{v}" content="{html.escape(c)}">' for k, v, c in tags)


def page(title, standfirst, body, toc, meta, provenance="", toc_labels=None, share=""):
    """One page as the published site will show it: no preview banner, no build details.
    meta is a list of (label, html) pairs for the masthead's facts row; share is the
    head's share tags."""
    meta_html = "\n".join(f"    <div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in meta)
    stand = f'  <p class="standfirst">{standfirst}</p>\n' if standfirst else ""
    prov = (f'  <div class="note"><span class="tag">Provenance</span>\n  <p>{provenance}</p>'
            "</div>\n" if provenance else "")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
{share}
<link rel="stylesheet" href="assets/fonts.css">
<link rel="stylesheet" href="assets/series.css">
<style>{EXTRA_CSS}</style>
</head>
<body>
<button class="themetoggle" type="button" aria-label="Toggle light and dark theme">&#9681;</button>
<div class="wrap">

<header class="masthead">
  <p class="eyebrow">Benchmark &middot; Post-quantum signatures on signing-device hardware</p>
  <h1>{html.escape(title)}</h1>
{stand}  <dl class="meta">
{meta_html}
  </dl>
{prov}</header>

{toc_html(toc, toc_labels)}

{body}

<footer></footer>
</div>
<script>
(function () {{
  var b = document.querySelector('.themetoggle');
  if (!b) return;
  b.addEventListener('click', function () {{
    var cur = document.documentElement.getAttribute('data-theme');
    if (!cur) cur = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
  }});
}})();
</script>
</body>
</html>
"""

# The share card: 1200x630, mostly seen at about a third of that size, so nothing is set
# below 19px. It follows the analysis series' cards (an accent bar down the left edge, the
# write-up's title set large, a footer with the address) and uses the page's own fonts,
# colors, and chart CSS, with only the sizes changed.
CARD_CSS = """
html, body{ margin:0; padding:0; background:var(--ground); }
body{ width:1200px; height:630px; overflow:hidden; box-sizing:border-box;
  position:relative; padding:38px 60px 30px 68px; display:grid;
  grid-template-rows:auto 1fr auto;
  font-family:var(--sans); color:var(--ink); }
body::before{ content:""; position:absolute; left:0; top:0; bottom:0; width:8px;
  background:var(--accent); }
h1{ font-size:50px; line-height:1.04; letter-spacing:-.015em; font-weight:650;
  margin:0 0 16px; text-wrap:balance; }
.cbars{ margin:0; align-self:center; --pl:0px; --pr:110px; }
.chart-label{ font-size:23px; font-weight:600; color:var(--muted); margin:0 0 4px; }
.cbar-name{ font-size:21px; padding:0 22px 0 0; }
.cbar-plot{ min-height:32px; }
.cbar-axis .cbar-plot{ min-height:25px; }
.cbar-row:last-child > *{ border-bottom:0; }
.cbar{ height:18px; margin-top:-9px; }
.cbar-val{ font-size:22px; }
.cbar-key{ font-size:19px; margin:2px 0 10px; }
.foot{ display:flex; justify-content:space-between; align-items:baseline;
  border-top:1px solid var(--rule); padding-top:12px; margin-top:10px;
  font-family:var(--mono); font-size:19px; color:var(--muted); }
.foot b{ font-weight:400; color:var(--faint); }
"""


def social_card_html(page_title, n_boards):
    """assets/social-card.html: the page title, then CARD_TABLE's chart under the chart's
    own title, with a footer giving the board count and the site address. Dark by default;
    ?theme=light renders the light version from the same file, and ?scale=2 renders it at
    twice the size."""
    chart_title = re.sub(r"^Table \S+\.\s*", "", CARD["title"])
    grid = re.sub(r'\s*<a class="fnref"[^>]*>\[\d+\]</a>', "", CARD["grid"])
    geo = re.sub(r"--pl:[^;]*; --pr:[^;]*; ", "", CARD["geo"])
    facts = "Benchmark" + (f" &middot; {n_boards} boards" if n_boards else "")
    host, path = SITE_URL.split("://", 1)[1].rstrip("/").split("/", 1)
    return f"""<!doctype html>
<!-- Source of assets/social-card.jpg (1200x630), written by scripts/report/build_pages.py
     from Table {CARD_TABLE}'s chart; render it with scripts/report/social_card.py. -->
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<title>{html.escape(page_title)}: share card</title>
<script>
  var q = new URLSearchParams(location.search);
  document.documentElement.setAttribute('data-theme',
    q.get('theme') === 'light' ? 'light' : 'dark');
  // ?scale=2 lays the card out at twice the size, for a sharper render to downsample.
  if (q.get('scale')) document.documentElement.style.zoom = q.get('scale');
</script>
<link rel="stylesheet" href="fonts.css">
<link rel="stylesheet" href="series.css">
<style>{EXTRA_CSS}{CARD_CSS}</style>
</head>
<body>
<h1>{html.escape(page_title)}</h1>
<figure class="cbars" style="{geo}">
<p class="chart-label">{html.escape(chart_title)}</p>
{grid}
</figure>
<div class="foot"><span>{facts}</span><span><b>{host}/</b>{path}</span></div>
</body>
</html>
"""


def results_links(body):
    """The draft lives in results/ and links files relative to it; the pages sit at the
    repository root, so those links gain the results/ prefix."""
    def fix(m):
        target = m.group(1)
        if re.match(r"(https?:|mailto:|#|index\.html|methods\.html|assets/)", target):
            return m.group(0)
        return f'href="{posixpath.normpath("results/" + target)}"'
    return re.sub(r'href="([^"]+)"', fix, body)


def split_draft(text):
    """The draft as the published site divides it: the results page, its provenance
    statement (masthead), and the methods page (the draft's appendix). The draft's opening
    status line is internal and is dropped."""
    main_md, _, methods_md = text.partition("\n## Appendix")
    head, sep, rest = main_md.partition("\n## ")
    paras = re.split(r"\n\s*\n", head)
    provenance = ""
    kept = []
    for p in paras:
        if p.strip().startswith("Generated by `scripts/report/fill.py`"):
            continue
        if p.strip().startswith("Provenance:"):
            provenance = " ".join(p.strip()[len("Provenance:"):].split())
            provenance = provenance[:1].upper() + provenance[1:]
            continue
        kept.append(p)
    main_md = "\n\n".join(kept) + sep + rest
    methods_md = methods_md.split("\n", 1)[1] if methods_md else ""
    methods_md = re.sub(r"^###", "##", methods_md, flags=re.M)
    methods_md = "# Methods\n\n" + methods_md
    return main_md, provenance, methods_md


def board_count(md_text):
    m = re.search(r"^\| Board(?: \[\d+\])? \| Processor \|.*\n\|[-| :]+\|\n((?:\|.*\n)+)",
                  md_text, re.M)
    return len(m.group(1).strip().split("\n")) if m else None


def cross_link(body, own_ids, other_ids, other_page, aliases):
    """Point in-page links whose target lives on the other page at that page."""
    def fix(m):
        target = m.group(1)
        if target in aliases:
            return f'href="{aliases[target]}"'
        if target not in own_ids and target in other_ids:
            return f'href="{other_page}#{target}"'
        return m.group(0)
    return re.sub(r'href="#([^"]+)"', fix, body)


# Every heading address the results page has had as published (the git history of
# index.html to 2026-12-13), so that a link to any of them keeps working.
PUBLISHED_IDS = (
    "1-broad-findings", "2-benchmarking-the-shrincs-and-p-521-proposal",
    "2-boards-and-levels", "21-processors-and-levels", "22-optimized-code",
    "3-boards-and-levels", "3-detailed-results",
    "31-hash-based-signing-and-key-generation", "31-processors-and-levels",
    "310-the-proposals-signatures-every-operation", "32-optimized-code",
    "32-verification", "33-lattice-schemes", "34-peak-stack-and-heap",
    "35-two-cores-against-one",
    "36-reproducibility-cost-of-safeguards-and-jade-firmware-calibration",
    "37-elliptic-curves-p-521-and-secp256k1", "38-stateful-shrincs-the-current-draft",
    "39-optimized-code-stateless-shrincs-and-p-521", "4-detailed-results", "4-footnotes",
    "43-optimized-code-stateless-shrincs-and-p-521",
    "41-hash-based-signing-and-key-generation",
    "410-the-proposals-signatures-every-operation", "42-verification",
    "43-lattice-schemes", "44-peak-stack-and-heap", "45-two-cores-against-one",
    "46-reproducibility-cost-of-safeguards-and-jade-firmware-calibration",
    "47-elliptic-curves-p-521-and-secp256k1", "48-stateful-shrincs-the-current-draft",
    "49-optimized-code-stateless-shrincs-and-p-521", "5-footnotes", "5-not-measured",
    "6-data-and-reproduction", "6-not-measured", "7-corrections",
    "7-data-and-reproduction", "8-corrections", "can-the-wallets-go-faster",
    "how-the-signatures-compare",
    "seedsigners-current-and-future-hardware-signs-in-seconds",
    "shrincs-signing-compared-with-hardware-wallets", "signing-time-by-scheme-and-board",
    "stateful-shrincs-and-p-521", "verification-and-key-generation", "what-was-tested",
)
# Headings whose title changed, by their address now: the addresses they take over.
RENAMED = {
    "shrincs-across-signing-devices":
        ("seedsigners-current-and-future-hardware-signs-in-seconds",
         "shrincs-signing-compared-with-hardware-wallets"),
    "how-the-signatures-compare": ("2-benchmarking-the-shrincs-and-p-521-proposal",),
    "3-optimizations-by-board": ("22-optimized-code", "32-optimized-code"),
    "43-optimized-code-shrincs-and-p-521":
        ("39-optimized-code-stateless-shrincs-and-p-521",
         "43-optimized-code-stateless-shrincs-and-p-521",
         "49-optimized-code-stateless-shrincs-and-p-521"),
    "can-other-signing-devices-go-faster": ("can-the-wallets-go-faster",),
}


def keep_old_addresses(body):
    """Links to earlier addresses keep working: each published address the page no longer
    has goes, as an empty anchor, before the heading that holds that content now. That is
    the heading with the same title once its section number is set aside ("37-..." and
    "47-..." are now "41-elliptic-curves-p-521-and-secp256k1", and "32-verification" is
    "52-verification"), or the one RENAMED names. Applied after the
    report's own links are checked, so that a link to an old number is still caught.
    Returns the page and the published addresses it could not place."""
    ids = re.findall(r'<h[234] id="([^"]+)"', body)
    bare = dict()
    for i in ids:
        bare.setdefault(re.sub(r"^\d+-", "", i), []).append(i)
    target = dict((old, new) for new, olds in RENAMED.items() for old in olds)
    lost = []
    for old in PUBLISHED_IDS:
        if old in ids or old in target:
            continue
        same = bare.get(re.sub(r"^\d+-", "", old), [])
        if len(same) == 1:
            target[old] = same[0]
        else:
            lost.append(old)

    def add(m):
        olds = sorted(o for o, n in target.items() if n == m.group(2))
        return "".join(f'<span id="{o}"></span>' for o in olds) + m.group(0)
    return re.sub(r'<(h[234]) id="([^"]+)"', add, body), lost


def main():
    main_md, provenance, methods_md = split_draft(SRC.read_text())
    title, standfirst, body, toc = render(main_md)
    m_title, _, m_body, m_toc = render(methods_md)
    ids = set(re.findall(r'id="([^"]+)"', body))
    m_ids = set(re.findall(r'id="([^"]+)"', m_body))
    to_methods = dict((i, "methods.html") for i in re.findall(r'href="#(appendix[^"]*)"', body))
    body = results_links(cross_link(body, ids, m_ids, "methods.html", to_methods))
    m_body = results_links(cross_link(m_body, m_ids, ids, "index.html", {}))
    prov = MarkdownIt("commonmark").renderInline(provenance) if provenance else ""
    updated = UPDATED
    rev = "<span data-deploy-rev>working copy</span>"
    pages = '<a href="index.html">Results</a> &middot; <a href="methods.html">Methods</a>'
    n = board_count(main_md)
    meta = ([("Updated", updated), ("Revision", rev)] + ([("Boards", str(n))] if n else [])
            + [("Pages", pages)])
    cap = re.sub(r"^Table \S+\.\s*", "", CARD.get("title", ""))
    alt = (f"Bar chart: {cap[:1].lower() + cap[1:]}. "
           + "; ".join(f"{who} {val}" for who, val in CARD.get("items", [])) + ".")
    words = "one two three four five six seven eight nine ten".split()
    count = words[n - 1] if n and n <= len(words) else str(n)
    desc = (f"Post-quantum signature schemes timed on {count} boards in the SeedSigner "
            "ecosystem and compared with published figures for other signing devices.")
    m_desc = ("How the post-quantum signature benchmarks were built, run, timed, and "
              "checked.")
    kept, lost = keep_old_addresses(body)
    card = social_card_html(title, n)
    version = hashlib.sha256(card.encode()).hexdigest()[:10]
    OUT.write_text(page(title, standfirst, kept, toc, meta, prov,
                        {1: "Summary", 2: "Detail"},
                        share_tags(title, desc, SITE_URL, alt, version)))
    m_meta = [("Updated", updated), ("Revision", rev), ("Pages", pages)]
    m_full = f"{m_title}: {title}"
    (OUT.parent / "methods.html").write_text(
        page(m_full, "", m_body, m_toc, m_meta, prov,
             share=share_tags(m_full, m_desc, SITE_URL + "methods.html", alt, version)))
    CARD_SRC.write_text(card)
    unresolved = sorted(set(
        re.findall(r'href="#([^"]+)"', body)) - ids) + sorted(set(
        re.findall(r'href="#([^"]+)"', m_body)) - m_ids)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(toc)} sections, {body.count('<table>')} "
          f"tables) and methods.html ({len(m_toc)} sections, {m_body.count('<table>')} "
          f"tables); in-page links that resolve nowhere: {unresolved or 'none'}; "
          f"published addresses with no heading: {lost or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
