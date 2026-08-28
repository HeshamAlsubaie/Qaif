"""A dependency-free, deterministic PDF writer that renders the report FROM the JSON only.

There is no independent data path: :func:`render_pdf` takes the report dict (the JSON record of
record) and nothing else, and :func:`document_lines` derives every line of the human-facing document
from that dict — so the PDF can contain no fact absent from the JSON. Output is a valid PDF 1.7 with
a title page and the report's sections, uncompressed text (Helvetica / Helvetica-Bold), and the
report integrity hash printed. It is deterministic (no embedded clock), so the same report always
renders to the same bytes.
"""

from __future__ import annotations

from typing import Any

# US-Letter geometry and per-style typography (font, size, line advance).
_PAGE_W, _PAGE_H = 612, 792
_LEFT, _TOP, _BOTTOM, _WRAP = 54, 744, 54, 96
_STYLES: dict[str, tuple[str | None, int, int]] = {
    "title": ("F2", 18, 26),
    "heading": ("F2", 14, 20),
    "subheading": ("F2", 11, 16),
    "body": ("F1", 10, 13),
    "spacer": (None, 0, 8),
}


def _fmt_ids(ids: list[int]) -> str:
    return "[" + ", ".join(str(i) for i in ids) + "]" if ids else "[]"


def document_lines(report: dict[str, Any]) -> list[tuple[str, str]]:
    """Derive the ordered ``(style, text)`` lines of the PDF from the report dict ONLY.

    Every line is composed from values already present in *report*; nothing is fetched elsewhere, so
    the PDF cannot introduce a fact the JSON does not contain.
    """
    body = report["report"]
    integrity = report["integrity"]
    case = body["case"]
    gen = body["generation"]
    lines: list[tuple[str, str]] = []
    add = lines.append

    add(("title", "QAIF FORENSIC CASE REPORT"))
    add(("subheading", f"Case #{case['case_number']} - {case['title']}"))
    add(
        (
            "body",
            f"Case ID: {case['case_id']}    Status: {case['status']}    "
            f"Classification: {case['classification']}",
        )
    )
    add(("body", f"Opened: {case['opened_at']} by {case['opened_by']}"))
    add(
        (
            "body",
            f"Generated: {gen['generated_at']} ({gen['generated_at_original_tz']})    "
            f"QAIF {gen['qaif_version']} @ {gen['qaif_commit']}",
        )
    )
    add(("body", f"Report integrity ({integrity['algorithm']}): {integrity['hash']}"))
    add(
        (
            "body",
            "The JSON is the authoritative record of record; this PDF is derived from it and "
            "cannot disagree with it.",
        )
    )
    add(("spacer", ""))

    add(("heading", "1. EVIDENCE MANIFEST"))
    for item in body["evidence_manifest"]:
        add(
            (
                "subheading",
                f"Evidence {item['evidence_id']}: {item['original_filename']} "
                f"({item['evidence_type']})",
            )
        )
        add(("body", f"  SHA-256: {item['sha256']}"))
        add(
            (
                "body",
                f"  Size: {item['size_bytes']} bytes   Acquired: {item['acquired_at']} "
                f"({item['acquired_at_original_tz']}) by {item['acquired_by']}",
            )
        )
        add(
            (
                "body",
                f"  Source: {item['source']}   Custody chain verified: {item['custody_verified']}",
            )
        )
        for entry in item["custody_chain"]:
            add(
                (
                    "body",
                    f"    [{entry['sequence']}] {entry['action']} by {entry['actor']} at "
                    f"{entry['recorded_at']}  entry_hash={entry['entry_hash']}",
                )
            )
    add(("spacer", ""))

    add(("heading", "2. CONFIRMED FINDINGS"))
    confirmed = body["findings"]["confirmed"]
    if not confirmed:
        add(("body", "  (none)"))
    for finding in confirmed:
        add(("subheading", f"[CONFIRMED] {finding['title']}  (severity: {finding['severity']})"))
        add(("body", f"  {finding['description']}"))
        add(
            (
                "body",
                f"  Cited evidence: {_fmt_ids(finding['cited_evidence_ids'])}   "
                f"Module: {finding['module_id']}",
            )
        )
    add(("spacer", ""))

    add(("heading", "3. PROBABILISTIC FINDINGS"))
    add(("body", body["findings"]["probabilistic_notice"]))
    prob = body["findings"]["probabilistic"]
    if not prob:
        add(("body", "  (none)"))
    for finding in prob:
        flag = "" if finding.get("supported", True) else "  [UNSUPPORTED - no traceable evidence]"
        add(
            (
                "subheading",
                f"[PROBABILISTIC] {finding['title']}  (confidence: {finding['confidence']}){flag}",
            )
        )
        add(("body", f"  {finding['description']}"))
        add(("body", f"  Method: {finding['method_description']}"))
        add(("body", f"  Limitations: {finding['limitations']}"))
        add(("body", f"  Cited evidence: {_fmt_ids(finding['cited_evidence_ids'])}"))
    add(("spacer", ""))

    _entities_and_relationships(add, body)
    _timeline(add, body)
    _correlations(add, body)
    _ai_suggestions(add, body)
    _accountability(add, body)
    return lines


def _entities_and_relationships(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    add(("heading", "4. ENTITIES"))
    for entity in body["entities"]:
        flag = "" if entity["supported"] else "  [UNSUPPORTED - orphan, no evidence]"
        add(
            (
                "body",
                f"  #{entity['entity_id']} {entity['entity_type']} '{entity['value']}' "
                f"({entity['tier']})  cites {_fmt_ids(entity['cited_evidence_ids'])}{flag}",
            )
        )
    add(("heading", "5. RELATIONSHIPS"))
    for rel in body["relationships"]:
        flag = "" if rel["supported"] else "  [UNSUPPORTED]"
        add(
            (
                "body",
                f"  #{rel['relationship_id']} {rel['source_entity_id']} -{rel['rel_type']}-> "
                f"{rel['target_entity_id']} ({rel['tier']})  cites "
                f"{_fmt_ids(rel['cited_evidence_ids'])}{flag}",
            )
        )
    add(("spacer", ""))


def _timeline(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    timeline = body["timeline"]
    add(("heading", "6. TIMELINE (reconciled, ambiguities shown)"))
    if timeline["summary"]:
        add(("body", f"  {timeline['summary']}"))
    for event in timeline["events"]:
        assumed = "  [ASSUMED TZ]" if event["tz_assumed"] else ""
        add(
            (
                "body",
                f"  {event['utc']} ({event['precision']}) {event['event_kind']} "
                f"[{event['source_module']}] cites "
                f"{_fmt_ids(event['cited_evidence_ids'])}{assumed}",
            )
        )
    if timeline["ambiguities"]:
        add(("subheading", "  Timing ambiguities (NOT hidden):"))
        for amb in timeline["ambiguities"]:
            add(("body", f"    [{amb['kind'].upper()}] {amb['summary']}"))
    add(("spacer", ""))


def _correlations(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    correlations = body["correlations"]
    add(("heading", "7. CORRELATIONS (machine-inferred, probabilistic)"))
    add(("body", correlations["notice"]))
    for item in correlations["items"]:
        add(
            (
                "body",
                f"  {item['source_entity']} ~ {item['target_entity']}  "
                f"signals={item['signal_kinds']} independent={item['independent_signal_count']} "
                f"confidence={item['confidence']}  cites {_fmt_ids(item['cited_evidence_ids'])}",
            )
        )
    add(("spacer", ""))


def _ai_suggestions(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    ai = body["ai_suggestions"]
    add(("heading", "8. AI SUGGESTIONS - AI-GENERATED, UNVERIFIED, NOT EVIDENCE"))
    add(("body", ai["notice"]))
    for suggestion in ai["items"]:
        promoted = " [HUMAN-APPROVED / PROMOTED]" if suggestion["promoted"] else " [UNVERIFIED]"
        add(
            (
                "subheading",
                f"  Suggestion #{suggestion['suggestion_id']} "
                f"({suggestion['provider']}/{suggestion['model_name']}) "
                f"status={suggestion['status']}{promoted}",
            )
        )
        add(("body", f"    {suggestion['output_text']}"))
        add(("body", f"    Reasoning: {suggestion['reasoning']}"))
    add(("spacer", ""))


def _accountability(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    audit = body["audit_summary"]
    add(("heading", "9. AUDIT SUMMARY (case handling accountability)"))
    add(("body", f"  {audit['count']} recorded action(s):"))
    for action in audit["actions"]:
        add(
            (
                "body",
                f"    {action['occurred_at']}  {action['action']} on {action['target']} "
                f"by {action['actor']}",
            )
        )
    if body["report_errors"]:
        add(("heading", "REPORT ERRORS (integrity issues found while rendering)"))
        for err in body["report_errors"]:
            add(("body", f"  [{err['kind']}] {err.get('detail', '')}"))
    if body["unsupported"]:
        add(("heading", "UNSUPPORTED ITEMS (could not be traced to evidence)"))
        for item in body["unsupported"]:
            add(("body", f"  [{item['kind']} #{item.get('ref', '?')}] {item.get('detail', '')}"))


# -- PDF encoding -----------------------------------------------------------


def _escape(text: str) -> str:
    ascii_text = text.encode("ascii", "replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int) -> list[str]:
    indent = len(text) - len(text.lstrip(" "))
    prefix = " " * indent
    words = text.strip().split(" ")
    if not words or words == [""]:
        return [prefix]
    out: list[str] = []
    current = prefix + words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            out.append(current)
            current = prefix + word
    out.append(current)
    return out


def _placed_lines(report: dict[str, Any]) -> list[tuple[str, int, str]]:
    """Expand the document into wrapped draw units: ``(font, size, text)`` or advance-only."""
    placed: list[tuple[str, int, str]] = []
    for style, text in document_lines(report):
        font, size, _lead = _STYLES[style]
        if font is None:
            placed.append(("", 0, ""))  # spacer
            continue
        for wrapped in _wrap(text, _WRAP):
            placed.append((font, size, wrapped))
    return placed


def render_pdf(report: dict[str, Any]) -> bytes:
    """Render the report dict to PDF bytes. Derives ONLY from *report* (no other data source)."""
    # Paginate: assign each draw unit an (x, y), breaking when the cursor passes the margin.
    pages: list[list[tuple[int, int, str, int, str]]] = [[]]
    y = _TOP
    for font, size, text in _placed_lines(report):
        lead = size + 3 if font else 8
        if font and y < _BOTTOM:
            pages.append([])
            y = _TOP
        if font:
            pages[-1].append((_LEFT, y, font, size, text))
        y -= lead
        if y < _BOTTOM:
            pages.append([])
            y = _TOP
    if not pages[-1]:
        pages.pop()
    if not pages:
        pages = [[]]

    return _encode_pdf(pages)


def _encode_pdf(pages: list[list[tuple[int, int, str, int, str]]]) -> bytes:
    objects: list[bytes] = []

    def add_object(payload: str) -> int:
        objects.append(payload.encode("latin-1"))
        return len(objects)  # 1-based object number

    # Object 1: Catalog, Object 2: Pages, Objects 3/4: fonts (fixed numbers by add order).
    catalog_num = add_object("<< /Type /Catalog /Pages 2 0 R >>")
    pages_num = add_object("")  # placeholder, filled after we know the kids
    font1 = add_object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    font2 = add_object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_nums: list[int] = []
    for page in pages:
        parts = [
            f"BT /{font} {size} Tf {x} {yy} Td ({_escape(text)}) Tj ET"
            for (x, yy, font, size, text) in page
        ]
        stream = "\n".join(parts)
        content_num = add_object(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
        page_num = add_object(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
            f"/Resources << /Font << /F1 {font1} 0 R /F2 {font2} 0 R >> >> "
            f"/Contents {content_num} 0 R >>"
        )
        page_nums.append(page_num)

    kids = " ".join(f"{num} 0 R" for num in page_nums)
    objects[pages_num - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_nums)} >>".encode(
        "latin-1"
    )

    # Assemble the file with a cross-reference table.
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for index, payload in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode("latin-1") + payload + b"\nendobj\n"
    xref_pos = len(out)
    count = len(objects) + 1
    out += f"xref\n0 {count}\n".encode("latin-1")
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode("latin-1")
    out += (
        f"trailer\n<< /Size {count} /Root {catalog_num} 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ).encode("latin-1")
    return bytes(out)
