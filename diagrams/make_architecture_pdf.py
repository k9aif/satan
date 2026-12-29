#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""Write k9x-satan-architecture.pdf from the Architecture tab itself, in light colours for reading and printing.

    python3 diagrams/make_architecture_pdf.py [--url https://satan.k9x.ai]   # needs Google Chrome or Chromium

The model names come from the running copy at --url. Run it after any change to the Architecture page, webui/docs/architecture.html:
tests/test_architecture_pdf.py fails when the PDF was made from an older tab.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PAGE = HERE.parent / "webui" / "docs" / "architecture.html"
MAIN = HERE.parent / "webui" / "index.html"          # its styles
PDF = HERE / "k9x-satan-architecture.pdf"
STAMP = HERE / "k9x-satan-architecture.sha256"      # of the Architecture page the PDF was made from

LIGHT = """
:root, #tab-architecture { --bg:#fff; --surface:#fff; --panel:#f5f6fa; --card:#fff; --border:#ccd0dc; --border-r:#d9b3b3;
  --text:#14161f; --muted:#3f4454; --dim:#5b6070; --red:#8b0000; --red-mid:#a31218; --red-bright:#b3151b; --red-glow:#b3151b;
  --red-dim:#fbeaea; --green:#0b7a35; --green-dim:#eaf6ee; --yellow:#8a5a00; }
@page { size: 11in 8.5in; margin: 13mm 13mm 16mm;
  @bottom-left { content: "K9X Satan: Architecture  ·  open source  ·  github.com/k9aif/satan"; font: 8pt sans-serif; color: #5b6070; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt sans-serif; color: #5b6070; } }
@page wide { size: 17in 11in; }
@page :first { margin: 0; @bottom-left { content: none; } @bottom-right { content: none; } }
html, body { height:auto !important; overflow:visible !important; background:#fff !important; color:var(--text); display:block !important; }
body { margin:0; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
#tab-architecture { display:block !important; padding:0 !important; overflow:visible !important; height:auto !important; zoom:.80; }
#tab-architecture div { overflow:visible !important; }
.card { break-inside:auto; break-before:page; border:0 !important; padding:0 !important; margin:0 0 22px !important; background:#fff !important; }
.card.arch-intro, .card.same-page, .card.contents-card { break-before:auto; }
.card h2, .card h3 { color:#a31218 !important; font-size:1.5rem !important; letter-spacing:.02em !important; text-transform:none !important;
  border-bottom:2px solid #a31218; padding-bottom:6px; margin-bottom:12px !important; break-after:avoid; }
tr, li, p, .arch-pipeline, .sym-row, .sym-col, .arch-scope-box, .arch-box, svg, .phase-row { break-inside:avoid; }
::-webkit-scrollbar { display:none; }
.history-table { font-size:.98rem !important; } .history-table td { padding:4.5px 9px !important; } .history-table:not(#pipeline-steps) td:nth-child(5) { white-space:nowrap; }
#pipeline-steps td { padding:9px 10px !important; vertical-align:top; } #pipeline-steps td:nth-child(2) { min-width:150px; }
#where-diagram { min-width:0 !important; }
.fit { zoom:.88; } .fitter { zoom:.82; } .fit > h3 { zoom:1.136; } .fitter > h3 { zoom:1.22; } .new-page { break-before:page; } .wide { page:wide; }
.phase { break-inside:avoid; } .spine { display:none !important; } .history-table th { font-size:.82rem !important; }
.history-table td, .history-table td * { font-family:-apple-system,"Segoe UI",Roboto,sans-serif !important; font-size:.98rem !important; }
.arch-pdf, .arch-source { display:none !important; } .arch-arrow { color:#7a8090 !important; }
.arch-box.attack, .arch-box.gate, .arch-box.finding { background:#fff !important; }
pre, code { background:#f5f6fa !important; color:#14161f !important; }
#class-diagram-img { display:block !important; max-width:100%; max-height:300mm; margin:auto; }
.contents { columns:2; column-gap:60px; margin:0; padding-left:26px; font-size:1.02rem; line-height:1.9; } .contents a { color:#1f5fc4; text-decoration:none; }
.cover { position:relative; box-sizing:border-box; width:11in; height:8.48in; background:#050506; color:#f1e5e5; overflow:hidden; text-align:center;
  font-family:-apple-system,"Segoe UI",Roboto,sans-serif; break-after:page; padding-top:19mm; }
.cover::before { content:""; position:absolute; inset:6mm; border:1.6mm solid #b3151b; }
.cover::after { content:""; position:absolute; inset:9.2mm; border:.5mm solid #b3151b; }
.cover .k9 { font-size:15pt; font-weight:800; letter-spacing:.3em; text-indent:.3em; color:#b9a5a5; }
.cover h1 { font-size:50pt; font-weight:300; letter-spacing:.32em; text-indent:.32em; line-height:1.1; margin:0; color:#e01b1b; }
.cover .middle { display:flex; justify-content:center; align-items:center; gap:19mm; margin:4mm 0 5mm; }
.cover .picture { box-sizing:border-box; width:106mm; height:106mm; border:1mm solid #b3151b; outline:.3mm solid #b3151b; outline-offset:1.6mm;
  background-size:cover; background-position:42% 50%; }
.cover .fork { height:104mm; }
.cover h2 { font-size:21pt; font-weight:600; letter-spacing:.05em; margin:0 0 2mm; color:#fff; }
.cover p { margin:0 0 1.4mm; font-size:11pt; color:#cdbcbc; } .cover a { color:#ff7a7a; text-decoration:none; }
"""
# Our own drawing: the devil's pitchfork.
FORK = """<svg class="fork" viewBox="0 0 80 300" fill="none" stroke="#e01b1b" stroke-width="5" stroke-linecap="round" stroke-linejoin="round">
<path d="M40 292V24"/><path d="M12 44v34c0 22 12 32 28 32s28-10 28-32V44"/>
<g fill="#e01b1b" stroke="none"><path d="M40 2 50 34 40 28 30 34z"/><path d="M12 20 21 50 12 44 3 50z"/><path d="M68 20 77 50 68 44 59 50z"/></g>
<path d="M31 122h18M33 131h14" stroke-width="4"/></svg>"""
REPO = "https://github.com/k9aif/satan"
SAME_PAGE = ("Threat Intelligence", "ABB — Framework")      # short cards that share a page with the one before
SVG_LIGHT = {"#0e0e1a": "#ffffff", "#121220": "#ffffff", "#1a0d12": "#fdf5f5", "#e6e6f2": "#14161f", "#c0c0d4": "#2b2f3c",
             "#8888a4": "#5b6070", "#55556a": "#9aa0b0", "#ff6b6b": "#b3151b", "#6ea8fe": "#1f5fc4", "#e0a030": "#a86a00",
             "#3ecf74": "#0b7a35"}


def tab() -> str:
    page = PAGE.read_text(encoding="utf-8")
    start = page.index('<div id="tab-architecture"')
    return page[start:page.index('<!-- /architecture -->', start)]


def stamp() -> str:
    """What the PDF depends on: the Architecture page and the class diagram."""
    return hashlib.sha256(tab().encode() + (HERE / "shield_class_small.svg").read_bytes()).hexdigest()


def html(url: str) -> str:
    ask = lambda path: json.load(urllib.request.urlopen(urllib.request.Request(  # noqa: E731
        url.rstrip("/") + path, headers={"User-Agent": "k9x-satan-pdf"}), timeout=20))
    models, health = ask("/api/llm/config")["models"], ask("/api/health")
    body = tab()
    for step, name in models.items():
        body = body.replace(f'data-model="{step}">…', f'data-model="{step}">{name or "off"}')
    body = re.sub(r"<svg id=\"where-diagram\".*?</svg>",
                  lambda m: re.sub("|".join(SVG_LIGHT), lambda c: SVG_LIGHT[c.group()], m.group()), body, flags=re.S)
    body = body.replace("/static/", HERE.as_uri() + "/")
    style = re.search(r"<style>.*?</style>", MAIN.read_text(encoding="utf-8"), re.S).group()
    body = body.replace("shield_class_small.png", "shield_class_small.svg")
    body = re.sub(r'(<!-- Phase \d\w?: [^>]*-->\s*<div) style', r'\1 class="phase" style', body)
    for name in SAME_PAGE:
        body = re.sub(rf'<div class="card">(\s*<h3>{name})', r'<div class="card same-page">\1', body)
    for name, extra in {"Open-Closed": "fitter", "Shared Resp": "fit", "The Hardening": "fit", "Check Execution": "fit", "ABB — Framework": "fit",
                        "ABB / Satan-local Class": "wide"}.items():
        body = re.sub(rf'<div class="card( same-page)?">(\s*<h3>{name})', rf'<div class="card\1 {extra}">\2', body)
    body = re.sub(r'(<!-- left spine -->\s*<div) style', r'\1 class="spine" style', body)
    for heading in ("What Runs Where", "Complete Check Inventory"):        # the table starts on its own page
        start = body.index("<h3>" + heading)
        table = body.rindex("<div", 0, body.index('<table class="history-table"', start))
        body = body[:table] + '<div class="new-page"' + body[body.index(">", table):]
    names = re.findall(r"<h3>(.*?)</h3>", body)
    for n, name in enumerate(names):
        body = body.replace(f"<h3>{name}</h3>", f'<h3 id="part-{n}">{name}</h3>', 1)
    contents = "".join(f'<li><a href="#part-{n}">{name}</a></li>' for n, name in enumerate(names))
    body = body.replace('<div class="card same-page">', f'<div class="card contents-card"><h2>Contents</h2><ol class="contents">{contents}</ol></div>'
                        '<div class="card same-page">', 1)
    cover = (f'<div class="cover"><div class="k9">K9X</div><h1>SATAN</h1><div class="middle">{FORK}<div class="picture" '
             f'style="background-image:url({(HERE / "login-bg.jpg").as_uri()})"></div>{FORK}</div><h2>Architecture</h2>'
             f'<p>Security Analysis Tool for Agentic Networks, built on the K9-AIF framework</p>'
             f'<p>Open source, Apache License 2.0 · <a href="{REPO}">github.com/k9aif/satan</a> · '
             f'<a href="https://satan.k9x.ai">satan.k9x.ai</a></p>'
             f'<p>Version {health["version"]} · k9-aif {health["k9_aif"]} · {datetime.date.today():%d %B %Y}</p></div>')
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><title>K9X Satan: Architecture</title>{style}'
            f"<style>{LIGHT}</style><body>{cover}{body}</body></html>")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="https://satan.k9x.ai")
    chrome = next(filter(None, map(shutil.which, ("google-chrome", "chromium", "chromium-browser"))), None)
    if not chrome:
        raise SystemExit("Google Chrome or Chromium is needed")
    with tempfile.TemporaryDirectory() as tmp:
        page = pathlib.Path(tmp) / "architecture.html"
        page.write_text(html(parser.parse_args().url), encoding="utf-8")
        subprocess.run([chrome, "--headless=new", "--disable-gpu", f"--user-data-dir={tmp}/chrome", "--no-pdf-header-footer",
                        "--allow-file-access-from-files", f"--print-to-pdf={PDF}", page.as_uri()],
                       check=True, capture_output=True, timeout=60)
    STAMP.write_text(stamp() + "\n")
    print(f"wrote {PDF.name}: {PDF.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
