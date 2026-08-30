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
    the PDF cannot introduce a fact the JSON does not contain. The document opens with a COVER page
    (its own page, via a ``pagebreak``), then the sections in court order. Two isolation rules are
    honoured in the RENDERING, not just the JSON: the AI-suggestions section is EXCLUDED from the
    official exhibit (pre-review, R6 — never in the report), and the analyst working board is not a
    report artefact at all (scratch, outside custody). Both exclusions are stated on the cover, so
    the omission is explicit, never silent.
    """
    body = report["report"]
    integrity = report["integrity"]
    case = body["case"]
    gen = body["generation"]
    stats = body["statistics"]
    lines: list[tuple[str, str]] = []
    add = lines.append

    # -- COVER (own page) ---------------------------------------------------
    # Dependency-free/deterministic module: the cover mark is a vector-free QAIF text wordmark (the
    # raster logo asset lives in the web console top bar); embedding a raster would add a decode
    # dependency and threaten byte-for-byte determinism, which this exhibit relies on.
    add(("title", "Q A I F"))
    add(("subheading", "FORENSIC INTELLIGENCE PLATFORM"))
    add(("spacer", ""))
    add(("title", "OFFICIAL CASE REPORT"))
    add(("spacer", ""))
    add(("heading", f"Case {case['case_number']}"))
    add(("subheading", case["title"]))
    add(("body", f"Classification: {case['classification']}"))
    add(("body", f"Status: {case['status']}    Case ID: {case['case_id']}"))
    add(("body", f"Opened: {case['opened_at']} by {case['opened_by']}"))
    add(
        (
            "body",
            f"Report generated (UTC): {gen['generated_at']} ({gen['generated_at_original_tz']})",
        )
    )
    add(
        (
            "body",
            f"QAIF {gen['qaif_version']} @ {gen['qaif_commit']}    "
            f"{gen['module_id']} v{gen['module_version']}",
        )
    )
    add(("body", f"Report content integrity ({integrity['algorithm']}): {integrity['hash']}"))
    add(
        (
            "body",
            "OFFICIAL CASE EXHIBIT. The JSON is the authoritative record of record; this PDF is "
            "derived from it and cannot disagree with it. EXCLUDED from this report: AI "
            "suggestions (pre-review, R6 - never evidence) and the analyst working board (scratch, "
            "outside custody). Neither is a report artefact.",
        )
    )
    add(("pagebreak", ""))

    # -- 1. CASE SUMMARY ----------------------------------------------------
    add(("heading", "1. CASE SUMMARY"))
    add(("body", f"  Evidence items: {stats['evidence_count']}"))
    add(
        (
            "body",
            f"  Confirmed findings: {stats['confirmed_findings']}    "
            f"Probabilistic findings: {stats['probabilistic_findings']}  (R4: separated)",
        )
    )
    add(("body", f"  Entities: {stats['entities']}    Relationships: {stats['relationships']}"))
    add(
        (
            "body",
            f"  Timeline events: {stats['timeline_events']}    "
            f"Timing ambiguities: {stats['timeline_ambiguities']}",
        )
    )
    add(("body", f"  Correlations (machine-inferred, probabilistic): {stats['correlations']}"))
    add(
        (
            "body",
            f"  Report errors: {stats['report_errors']}    "
            f"Unsupported items: {stats['unsupported']}",
        )
    )
    add(("spacer", ""))

    add(("heading", "2. EVIDENCE MANIFEST & CHAIN OF CUSTODY"))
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

    add(("heading", "3. CONFIRMED FINDINGS  (R4: confirmed, evidence-cited)"))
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

    add(("heading", "4. PROBABILISTIC FINDINGS  (R4: NOT confirmed evidence)"))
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
    _correlations(add, body)
    _timeline(add, body)
    _crypto_absent(add)
    _cves_absent(add)
    _accountability(add, body)
    # AI suggestions (section _ai_suggestions) are DELIBERATELY not rendered here: pre-review (R6),
    # never in the official report. They remain in the JSON record with their honest quarantine
    # labels; the cover states the exclusion so it is explicit, not silent.
    _integrity_anchor(add, integrity)
    return lines


def _crypto_absent(add: Any) -> None:  # noqa: ANN401
    add(("heading", "9. CRYPTOCURRENCY TRACE (probabilistic, if present)"))
    add(
        (
            "body",
            "  ABSENT / not captured in this report build. Cryptocurrency tracing is not wired "
            "into the report generator; when present it is rendered here as PROBABILISTIC, never "
            "confirmed. It is neither silently omitted nor fabricated.",
        )
    )
    add(("spacer", ""))


def _cves_absent(add: Any) -> None:  # noqa: ANN401
    add(("heading", "10. CVEs / VULNERABILITY CONTEXT (if present)"))
    add(
        (
            "body",
            "  ABSENT / not captured in this report build. CVE context is not wired into the "
            "report generator; when present it is rendered here. Neither silently omitted nor "
            "fabricated.",
        )
    )
    add(("spacer", ""))


def _integrity_anchor(add: Any, integrity: dict[str, Any]) -> None:  # noqa: ANN401
    add(("spacer", ""))
    add(("heading", "REPORT INTEGRITY (self-verifying exhibit)"))
    add(("body", f"  Report content {integrity['algorithm']}: {integrity['hash']}"))
    add(
        (
            "body",
            "  This content hash is DETERMINISTIC (R2): regenerating the report from the same case "
            "reproduces the identical document and hash. The SHA-256 of THIS delivered PDF file is "
            "recorded in the HTTP response header X-QAIF-Report-SHA256 at download; a file cannot "
            "embed its own hash, so the deterministic content hash above is the self-verifying "
            "anchor carried inside the exhibit.",
        )
    )


def _entities_and_relationships(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    add(("heading", "5. ENTITIES  (tier printed per row; confirmed vs probabilistic)"))
    for entity in body["entities"]:
        flag = "" if entity["supported"] else "  [UNSUPPORTED - orphan, no evidence]"
        add(
            (
                "body",
                f"  #{entity['entity_id']} {entity['entity_type']} '{entity['value']}' "
                f"({entity['tier']})  cites {_fmt_ids(entity['cited_evidence_ids'])}{flag}",
            )
        )
    add(("heading", "6. RELATIONSHIPS  (tier printed per row; confirmed vs probabilistic)"))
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
    add(("heading", "8. TIMELINE (reconciled UTC; co-occurring order NOT asserted; R8)"))
    if timeline["summary"]:
        add(("body", f"  {timeline['summary']}"))
    add(
        (
            "body",
            "  Axis is reconciled UTC; each event also carries its original timezone (R8). "
            "Co-occurring / indeterminate-order events are listed below as ambiguities: their "
            "relative order is NOT asserted.",
        )
    )
    for event in timeline["events"]:
        assumed = "  [ASSUMED TZ]" if event["tz_assumed"] else ""
        add(
            (
                "body",
                f"  {event['utc']} (orig tz {event['original_tz']}; {event['precision']}) "
                f"{event['event_kind']} [{event['source_module']}] cites "
                f"{_fmt_ids(event['cited_evidence_ids'])}{assumed}",
            )
        )
    if timeline["ambiguities"]:
        add(("subheading", "  Timing ambiguities (NOT hidden; order NOT asserted):"))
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


def _accountability(add: Any, body: dict[str, Any]) -> None:  # noqa: ANN401
    audit = body["audit_summary"]
    add(("heading", "11. AUDIT SUMMARY (case handling accountability)"))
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
        if style == "pagebreak":
            placed.append(("PB", 0, ""))  # force a new page (the cover stands alone)
            continue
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
        if font == "PB":
            # Explicit page break: the cover is its own page; start a fresh one for the body.
            if pages[-1]:
                pages.append([])
            y = _TOP
            continue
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
