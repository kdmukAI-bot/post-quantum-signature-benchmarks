"""Build the report's Markdown (results/combined_draft.md) and results/summary.csv.

Rounds 1 to 4 are kept as compiled: their figures stand in draft_template.md as published,
and their rows in summary.csv are carried over unchanged. Round 5 (the elliptic-curve
baselines) and round 6 (the current SHRINCS draft) are computed here from their run logs
by round5.py and round6.py, round 7 (optimized code) by round7.py, and round 8
(optimized verification) by round8.py; they fill the template's {{r5...}}, {{r6...}},
{{r7...}}, and {{r8...}} placeholders. The run stops if an output of
any of these rounds fails its correctness check or a placeholder is left over. A board
without round 6 captures shows "pending".

Run from the repository root, before build_pages.py:
    .venv/bin/python -I scripts/report/fill.py
"""
import csv
import io
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # python -I leaves the script's directory out
import round5  # noqa: E402
import round6  # noqa: E402
import round7  # noqa: E402
import round8  # noqa: E402

ROOT = HERE.parents[1]
TEMPLATE = HERE / "draft_template.md"
DRAFT = ROOT / "results" / "combined_draft.md"
SUMMARY = ROOT / "results" / "summary.csv"


def check_numbering(text):
    """Table titles and footnotes: each number once, every citation defined."""
    titles = re.findall(r"^\*\*Table (\w+)\.", text, re.M)
    notes = re.findall(r"^- \[(\d+)\]", text, re.M)
    for what, found in (("table", titles), ("footnote", notes)):
        twice = sorted(set(x for x in found if found.count(x) > 1))
        if twice:
            sys.exit(f"{what} numbers used twice: {twice}")
    cited = set(re.findall(r"(?<![\w\]])\[(\d+)\](?!\()", text))
    if cited - set(notes):
        sys.exit(f"footnotes cited but not defined: {sorted(cited - set(notes), key=int)}")
    return len(titles), len(notes)


def reflow(text):
    """Rewrap the prose at 90 columns, since filled figures change its line lengths."""
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "draft.md"
        f.write_text(text)
        subprocess.run([sys.executable, "-I", str(HERE / "reflow_md.py"), str(f)], check=True)
        return f.read_text()


def main():
    with open(SUMMARY, newline="") as f:
        reader = csv.DictReader(f)
        cols = reader.fieldnames
        kept = [r for r in reader if r["round"] not in ("r5", "r6", "r7", "r8")]
    r5 = round5.Round5(kept)
    r6 = r5.round6 = round6.Round6(r5.shrincs, kept)
    r7 = r5.round7 = round7.Round7(r5.shrincs, r5.shrincs_levels)
    r8 = r5.round8 = round8.Round8(r5)
    # Round 7's tables carry round-5 placeholders, so it fills first.
    text = r8.fill(r6.fill(r5.fill(r7.fill(TEMPLATE.read_text()))))
    text = reflow(text)
    if "{{" in text:
        sys.exit("placeholders left: " + ", ".join(re.findall(r"\{\{[^}]*\}\}", text)))
    tables, notes = check_numbering(text)
    new = (r5.summary_rows(cols) + r6.summary_rows(cols) + r7.summary_rows(cols)
           + r8.summary_rows(cols))
    buf = io.StringIO()
    w = csv.DictWriter(buf, cols, lineterminator="\n")
    w.writeheader()
    w.writerows(kept + new)
    DRAFT.write_text(text)
    SUMMARY.write_text(buf.getvalue())
    print(f"wrote {DRAFT.relative_to(ROOT)} ({tables} tables, {notes} footnotes) and "
          f"{SUMMARY.relative_to(ROOT)} ({len(kept)} rows kept, {len(new)} from rounds 5 to 8)")


if __name__ == "__main__":
    main()
