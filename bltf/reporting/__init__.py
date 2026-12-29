"""PDF reporting for the BLVA framework.

Renders an assessment result (the dict produced by the rules engine / the
FastAPI /assess response) into a formatted PDF report.
"""
from .pdf_report import build_pdf, write_pdf

__all__ = ["build_pdf", "write_pdf"]
