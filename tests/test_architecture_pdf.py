# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""The architecture PDF visitors download says what the Architecture tab says."""
import importlib.util
import pathlib

DIAGRAMS = pathlib.Path(__file__).resolve().parents[1] / "diagrams"
spec = importlib.util.spec_from_file_location("make_architecture_pdf", DIAGRAMS / "make_architecture_pdf.py")
maker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maker)


def test_pdf_was_made_from_the_current_tab():
    assert maker.STAMP.read_text().strip() == maker.stamp(), "run: python3 diagrams/make_architecture_pdf.py"


def test_tab_offers_the_pdf_and_the_source():
    assert maker.PDF.read_bytes().startswith(b"%PDF-")
    assert f'href="/static/{maker.PDF.name}" download' in maker.tab()
    assert f'href="{maker.REPO}"' in maker.tab()
