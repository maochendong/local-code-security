"""Deterministic report projections from authoritative contract JSON."""

from .markdown import render_markdown
from .sarif import ReportProjectionError, render_sarif

__all__ = ["ReportProjectionError", "render_markdown", "render_sarif"]
