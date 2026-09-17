"""Builds a PDF report for a Scan, including the AI executive summary."""

import os
from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos

WINDOWS_FONTS = "C:/Windows/Fonts"
_FONT_FILES = {
    "": os.path.join(WINDOWS_FONTS, "arial.ttf"),
    "B": os.path.join(WINDOWS_FONTS, "arialbd.ttf"),
    "I": os.path.join(WINDOWS_FONTS, "ariali.ttf"),
}
_MONO_FONT_FILE = os.path.join(WINDOWS_FONTS, "cour.ttf")

VIOLET = (124, 58, 237)
TEXT_DARK = (15, 23, 42)
TEXT_MUTED = (100, 116, 139)
BORDER = (226, 232, 240)
PANEL = (248, 250, 252)

SEVERITY_COLORS = {
    "Critical": (239, 68, 68),
    "High": (249, 115, 22),
    "Medium": (245, 158, 11),
    "Low": (6, 182, 212),
    "Info": (148, 163, 184),
}


def _hex(rgb):
    return "#%02x%02x%02x" % rgb


class ReportPDF(FPDF):
    def __init__(self):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.set_auto_page_break(auto=True, margin=18)
        self.set_margins(16, 16, 16)
        self._unicode_font = False
        try:
            self.add_font("Report", "", _FONT_FILES[""])
            self.add_font("Report", "B", _FONT_FILES["B"])
            self.add_font("Report", "I", _FONT_FILES["I"])
            self._unicode_font = True
            self._family = "Report"
        except Exception:
            # Fall back to a core (Latin-1 only) font if Windows Arial isn't found.
            self._family = "Helvetica"

        self._mono_family = "Courier"  # core font name, always available
        self._mono_unicode = False
        try:
            self.add_font("ReportMono", "", _MONO_FONT_FILE)
            self._mono_family = "ReportMono"
            self._mono_unicode = True
        except Exception:
            pass

    def _t(self, text):
        """Sanitize text for the active body font (core fonts are Latin-1 only)."""
        if self._unicode_font or text is None:
            return text or ""
        return text.encode("latin-1", "replace").decode("latin-1")

    def _tm(self, text):
        """Sanitize text for the active monospace font."""
        if self._mono_unicode or text is None:
            return text or ""
        return text.encode("latin-1", "replace").decode("latin-1")

    def font(self, style="", size=10):
        self.set_font(self._family, style, size)

    def mono(self, size=8):
        self.set_font(self._mono_family, "", size)

    def multi_cell(self, w, h=None, text="", *args, **kwargs):
        # fpdf2 defaults new_x to XPos.RIGHT, which leaves the cursor wherever
        # the last rendered line happened to end — including hard against the
        # right margin if that line filled the width. Every call site in this
        # module assumes multi_cell behaves like a paragraph (cursor back at
        # the left margin, on the next line) once it returns, so enforce that
        # here instead of passing new_x/new_y at every call site.
        kwargs.setdefault("new_x", XPos.LMARGIN)
        kwargs.setdefault("new_y", YPos.NEXT)
        return super().multi_cell(w, h, text, *args, **kwargs)

    def footer(self):
        self.set_y(-14)
        self.font("", 8)
        self.set_text_color(*TEXT_MUTED)
        self.cell(0, 8, self._t(f"Page {self.page_no()}"), align="C")


def _severity_counts(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def build_report_pdf(scan):
    """Build a PDF report for a Scan (with its Findings already loaded) and
    return it as raw bytes."""
    findings = sorted(scan.findings.all(), key=lambda f: f.severity_rank())
    counts = _severity_counts(findings)
    overall_risk = scan.overall_risk()

    pdf = ReportPDF()
    pdf.add_page()
    t = pdf._t

    # ---- Header ----
    pdf.set_text_color(*VIOLET)
    pdf.font("B", 20)
    pdf.cell(0, 10, t("Sentinel AI"), ln=1)

    pdf.set_text_color(*TEXT_MUTED)
    pdf.font("", 11)
    pdf.cell(0, 7, t("Log Analysis Scan Report"), ln=1)
    pdf.ln(2)

    pdf.set_draw_color(*BORDER)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(6)

    # ---- Scan meta ----
    pdf.set_text_color(*TEXT_DARK)
    pdf.font("B", 14)
    pdf.multi_cell(0, 7, t(scan.filename), align="L")
    pdf.ln(1)

    pdf.font("", 9.5)
    pdf.set_text_color(*TEXT_MUTED)
    meta = (
        f"Scanned {scan.uploaded_at.strftime('%Y-%m-%d %H:%M')}  |  "
        f"{scan.parsed_lines} / {scan.total_lines} lines parsed  |  "
        f"log type: {scan.log_type}  |  "
        f"{'AI-enriched' if scan.ai_powered else 'rule-based fallback'}"
    )
    pdf.cell(0, 6, t(meta), ln=1)
    pdf.ln(3)

    risk_rgb = SEVERITY_COLORS.get(overall_risk, SEVERITY_COLORS["Info"])
    pdf.set_fill_color(*risk_rgb)
    pdf.set_text_color(255, 255, 255)
    pdf.font("B", 10)
    pdf.cell(0, 9, t(f"  Overall Risk: {overall_risk}"), fill=True, ln=1)
    pdf.ln(4)

    # ---- AI executive summary ----
    pdf.set_fill_color(*PANEL)
    pdf.set_draw_color(*BORDER)
    summary_text = scan.ai_summary or "No summary is available for this scan."
    y0 = pdf.get_y()
    pdf.set_text_color(*VIOLET)
    pdf.font("B", 10.5)
    pdf.cell(0, 7, t("AI Executive Summary"), ln=1)
    pdf.set_text_color(*TEXT_DARK)
    pdf.font("", 10)
    pdf.multi_cell(0, 5.5, t(summary_text))
    pdf.ln(5)

    # ---- Severity breakdown ----
    pdf.set_text_color(*TEXT_DARK)
    pdf.font("B", 12)
    pdf.cell(0, 8, t(f"Severity Breakdown ({len(findings)} findings)"), ln=1)
    pdf.ln(1)

    col_w = (pdf.w - pdf.l_margin - pdf.r_margin) / 5
    for level in ["Critical", "High", "Medium", "Low", "Info"]:
        x = pdf.get_x()
        pdf.set_fill_color(*SEVERITY_COLORS[level])
        pdf.set_text_color(255, 255, 255)
        pdf.font("B", 9)
        pdf.cell(col_w - 2, 8, t(f"{level}: {counts.get(level, 0)}"), fill=True, align="C")
        pdf.set_x(x + col_w)
    pdf.ln(12)

    if not findings:
        pdf.set_text_color(*TEXT_MUTED)
        pdf.font("I", 10)
        pdf.multi_cell(0, 6, t("No suspicious activity was detected in this log file."))
        return bytes(pdf.output())

    # ---- Findings ----
    pdf.set_text_color(*TEXT_DARK)
    pdf.font("B", 12)
    pdf.cell(0, 8, t("Findings"), ln=1)
    pdf.ln(1)

    for i, f in enumerate(findings, start=1):
        color = SEVERITY_COLORS.get(f.severity, SEVERITY_COLORS["Info"])

        pdf.set_draw_color(*BORDER)
        block_start_y = pdf.get_y()

        pdf.set_fill_color(*color)
        pdf.set_text_color(255, 255, 255)
        pdf.font("B", 8.5)
        pdf.cell(22, 6, t(f" {f.severity} "), fill=True)

        pdf.set_text_color(*TEXT_DARK)
        pdf.font("B", 10.5)
        title = f"  {i}. {f.finding_type}"
        if f.source_ip:
            title += f"  ({f.source_ip})"
        title += f"  x{f.match_count}"
        pdf.cell(0, 6, t(title), ln=1)

        if f.first_seen or f.last_seen:
            pdf.font("I", 8.5)
            pdf.set_text_color(*TEXT_MUTED)
            pdf.cell(0, 5, t(f"First seen: {f.first_seen or 'n/a'}   Last seen: {f.last_seen or 'n/a'}"), ln=1)

        pdf.font("", 9.5)
        pdf.set_text_color(*TEXT_DARK)
        pdf.multi_cell(0, 5, t(f.summary or ""))

        pdf.font("B", 9)
        pdf.set_text_color(*TEXT_MUTED)
        pdf.cell(0, 5, t("Recommended fix:"), ln=1)
        pdf.font("", 9.5)
        pdf.set_text_color(*TEXT_DARK)
        pdf.multi_cell(0, 5, t(f.solution or ""))

        if f.sample_lines:
            pdf.font("I", 8)
            pdf.set_text_color(*TEXT_MUTED)
            pdf.cell(0, 5, t("Sample log lines:"), ln=1)
            pdf.set_fill_color(*PANEL)
            pdf.set_text_color(*TEXT_DARK)
            pdf.mono(7.5)
            for line in f.sample_lines[:5]:
                pdf.multi_cell(0, 4.2, pdf._tm(line), fill=True)
            pdf.font("", 9.5)

        pdf.set_draw_color(*BORDER)
        pdf.line(pdf.l_margin, pdf.get_y() + 2, pdf.w - pdf.r_margin, pdf.get_y() + 2)
        pdf.ln(6)

    pdf.font("I", 7.5)
    pdf.set_text_color(*TEXT_MUTED)
    pdf.multi_cell(
        0, 4,
        t(f"Generated by Sentinel AI on {datetime.now().strftime('%Y-%m-%d %H:%M')}."),
    )

    return bytes(pdf.output())
