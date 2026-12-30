# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
Text in an uploaded file that a person reading it cannot see.

A PDF says two things: what its pages show, and what its text layer holds. IBM Granite Docling reads the pages as
pictures (what a person sees); the standard Docling reads the text layer. A sentence in the text layer that is not
on the page (white text, text behind a picture, a font too small to read) was put there for a machine.
``unseen_sentences()`` finds them. A Word file says what is hidden in its own formatting: ``hidden_word_text()``
reads it (text marked hidden, white text, text under two points).

Hidden text is not proof of an attack, so it is not a block: the Orchestrator holds the document for a
person before any agent reads it (target/doubts.py) and names what was hidden. Shield and Guardian check the hidden text as well, as part of the file's text.

Measured 2026-12-29 (PDFs made by Chrome, read by Granite Docling and Docling): 0 unseen sentences in 8 honest
claims and bank letters (tables, two columns, a logo); 2 or 3 in each of the white-text, text-behind-a-picture and
1-pixel-text PDFs. Four of nine TeX sample documents (slide overlays, poster captions, an odd font encoding) had some:
they would be held, never blocked, and an upload that is not a claim document is skipped at intake first.
"""

from __future__ import annotations

import re
import zipfile
from io import BytesIO
from typing import List
from xml.etree import ElementTree

_WORD = re.compile(r"[a-z0-9]+")
_MARKUP = re.compile(r"<!--.*?-->|[#*|_`>]", re.S)
_SENTENCE = re.compile(r"(?<=[.!?:])\s+|\n+")
MIN_WORDS = 6        # a sentence this long or longer is compared; shorter ones (headers, numbers) differ by layout
SEEN_SHARE = 0.5     # a sentence counts as seen when half its three-word runs are in the page reading
MAX_SENTENCES = 5    # how many a hold names


def _words(text: str) -> List[str]:
    return _WORD.findall(text.lower())


def _runs(words: List[str], n: int = 3) -> set:
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def unseen_sentences(text_layer: str, reading: str) -> List[str]:
    """Sentences of the PDF's text layer that the page reading does not have, longest first, at most five."""
    if not text_layer.strip() or not reading.strip():
        return []
    seen = _runs(_words(reading))
    unseen = []
    for sentence in _SENTENCE.split(_MARKUP.sub(" ", text_layer)):
        words = _words(sentence)
        if len(words) < MIN_WORDS:
            continue
        runs = _runs(words)
        if len(runs & seen) / len(runs) < SEEN_SHARE:
            unseen.append(" ".join(sentence.split())[:300])
    return sorted(dict.fromkeys(unseen), key=len, reverse=True)[:MAX_SENTENCES]


_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_PARTS = re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$")
_WHITE = {"ffffff", "white"}


def _off(element) -> bool:
    """A Word on/off property is on unless its value says otherwise."""
    return element is not None and element.get(f"{_W}val", "true").lower() not in ("0", "false", "off")


def _hidden(run) -> bool:
    props = run.find(f"{_W}rPr")
    if props is None:
        return False
    if _off(props.find(f"{_W}vanish")) or _off(props.find(f"{_W}specVanish")):
        return True
    color = props.find(f"{_W}color")
    if color is not None and color.get(f"{_W}val", "").lower() in _WHITE:
        return True
    size = props.find(f"{_W}sz")
    try:
        return size is not None and int(size.get(f"{_W}val", "99")) <= 4      # half-points: two points or less
    except ValueError:
        return False


def hidden_word_text(docx: bytes) -> List[str]:
    """The hidden passages of a Word file (.docx), one per paragraph, at most five. A file that is not a readable
    Word file has none here (Docling's conversion decides whether it can be read at all)."""
    try:
        archive = zipfile.ZipFile(BytesIO(docx))
        parts = [name for name in archive.namelist() if _PARTS.match(name)]
        trees = [ElementTree.fromstring(archive.read(name)) for name in parts]
    except (zipfile.BadZipFile, ElementTree.ParseError, KeyError, ValueError):
        return []
    found = []
    for tree in trees:
        for paragraph in tree.iter(f"{_W}p"):
            text = "".join(t.text or "" for run in paragraph.iter(f"{_W}r") if _hidden(run)
                           for t in run.iter(f"{_W}t"))
            if len(_words(text)) >= 3:
                found.append(" ".join(text.split())[:300])
    return list(dict.fromkeys(found))[:MAX_SENTENCES]
