"""Executive summary report downloads (PDF / DOCX / TXT / MD)."""
from __future__ import annotations

import io
import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

router = APIRouter(tags=["Reports"])

ReportFormat = Literal["pdf", "docx", "txt", "md"]

_FORMAT_TO_MIME = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
}


class ReportDownloadRequest(BaseModel):
    markdown: str = Field(..., description="Executive summary markdown content")
    fmt: ReportFormat = Field(..., description="Output format")
    domain: str = Field(default="report", description="Used in the filename")


def _safe_filename(domain: str, fmt: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (domain or "report").strip()) or "report"
    stamp = datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    return f"executive_summary_{base}_{stamp}.{fmt}"


def _md_to_plain_text(md: str) -> str:
    """Strip common markdown syntax for a clean .txt output."""
    text = md or ""
    text = re.sub(r"```.*?```", lambda m: m.group(0).replace("```", ""), text, flags=re.DOTALL)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"^#{1,6}\s*", "", text, flags=re.MULTILINE)
    text = re.sub(r"(\*\*|__)(.*?)\1", r"\2", text)
    text = re.sub(r"(\*|_)(.*?)\1", r"\2", text)
    text = re.sub(r"^\s*[-*+]\s+", "• ", text, flags=re.MULTILINE)
    text = re.sub(r"^\s*>\s?", "", text, flags=re.MULTILINE)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip() + "\n"


def _build_docx(md: str, domain: str) -> bytes:
    from docx import Document
    from docx.shared import Pt

    doc = Document()
    title = doc.add_heading("Executive Summary", level=0)
    title.alignment = 1  # centered

    meta = doc.add_paragraph()
    meta.add_run(f"Target: {domain}\n").bold = True
    meta.add_run(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")

    for raw_line in (md or "").splitlines():
        line = raw_line.rstrip()
        if not line:
            doc.add_paragraph("")
            continue
        h = re.match(r"^(#{1,6})\s+(.*)", line)
        if h:
            level = min(len(h.group(1)), 4)
            doc.add_heading(h.group(2).strip(), level=level)
            continue
        if re.match(r"^\s*[-*+]\s+", line):
            doc.add_paragraph(re.sub(r"^\s*[-*+]\s+", "", line), style="List Bullet")
            continue
        num = re.match(r"^\s*(\d+)\.\s+(.*)", line)
        if num:
            doc.add_paragraph(num.group(2), style="List Number")
            continue
        p = doc.add_paragraph()
        # very light inline bold support
        for chunk, is_bold in _inline_bold_chunks(line):
            run = p.add_run(chunk)
            run.bold = is_bold
            run.font.size = Pt(11)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _inline_bold_chunks(line: str):
    """Yield (text, is_bold) tuples splitting on **...** markers."""
    parts = re.split(r"(\*\*[^*]+\*\*)", line)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            yield part[2:-2], True
        else:
            yield part, False


def _build_pdf(md: str, domain: str) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate,
        Paragraph,
        Spacer,
        ListFlowable,
        ListItem,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=f"Executive Summary — {domain}",
    )
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=11, leading=15)
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=20, spaceAfter=12)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=15, spaceAfter=8)
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=12, spaceAfter=6)
    meta_style = ParagraphStyle("meta", parent=styles["BodyText"], fontSize=9, textColor="#666666")

    story = []
    story.append(Paragraph("Executive Summary", h1))
    story.append(Paragraph(f"Target: <b>{_escape_xml(domain)}</b>", meta_style))
    story.append(
        Paragraph(
            f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
            meta_style,
        )
    )
    story.append(Spacer(1, 0.5 * cm))

    bullet_buffer: list[str] = []

    def flush_bullets():
        if not bullet_buffer:
            return
        items = [ListItem(Paragraph(_inline_md_to_html(b), body)) for b in bullet_buffer]
        story.append(ListFlowable(items, bulletType="bullet", leftIndent=18))
        bullet_buffer.clear()

    for raw_line in (md or "").splitlines():
        line = raw_line.rstrip()
        if not line:
            flush_bullets()
            story.append(Spacer(1, 0.2 * cm))
            continue
        h_match = re.match(r"^(#{1,6})\s+(.*)", line)
        if h_match:
            flush_bullets()
            level = len(h_match.group(1))
            text = _inline_md_to_html(h_match.group(2).strip())
            style = h1 if level == 1 else h2 if level == 2 else h3
            story.append(Paragraph(text, style))
            continue
        if re.match(r"^\s*[-*+]\s+", line):
            bullet_buffer.append(re.sub(r"^\s*[-*+]\s+", "", line))
            continue
        flush_bullets()
        story.append(Paragraph(_inline_md_to_html(line), body))

    flush_bullets()
    doc.build(story)
    return buf.getvalue()


def _escape_xml(s: str) -> str:
    return (
        (s or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _inline_md_to_html(line: str) -> str:
    """Convert minimal inline markdown (**bold**, `code`) to reportlab's mini-HTML."""
    safe = _escape_xml(line)
    safe = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", safe)
    safe = re.sub(r"`([^`]+)`", r'<font face="Courier">\1</font>', safe)
    return safe


@router.post("/reports/download")
async def download_report(request: ReportDownloadRequest) -> StreamingResponse:
    """Convert an executive summary markdown blob into a downloadable file."""
    md = (request.markdown or "").strip()
    if not md:
        raise HTTPException(status_code=400, detail="No executive summary available to download.")

    fmt = request.fmt
    try:
        if fmt == "md":
            payload = md.encode("utf-8")
        elif fmt == "txt":
            payload = _md_to_plain_text(md).encode("utf-8")
        elif fmt == "docx":
            payload = _build_docx(md, request.domain)
        elif fmt == "pdf":
            payload = _build_pdf(md, request.domain)
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {fmt}")
    except HTTPException:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        raise HTTPException(status_code=500, detail=f"Report generation failed: {exc}") from exc

    filename = _safe_filename(request.domain, fmt)
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Content-Length": str(len(payload)),
        "Cache-Control": "no-store",
    }
    return StreamingResponse(
        io.BytesIO(payload),
        media_type=_FORMAT_TO_MIME[fmt],
        headers=headers,
    )
