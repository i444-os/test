import json
import sys
import urllib.request
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, Side

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

# Exact heading order from Swagger UI
SECTION_ORDER = [
    "Referential OPE Admin",
    "Occurrences & Runs",
    "Schedule Rule Admin",
    "Referential Admin",
    "Flow Admin",
    "Step Definition Admin",
    "Scheduler Admin",
    "Referential Serving",
    "Referential Reingestion",
    "Holiday Admin",
    "Distribution Job",
    "OPE Ingestion",
    "Planner Admin",
    "one-private-referential-controller",
    "Monitoring",
]


def load_openapi_spec(source: str) -> dict:
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source) as resp:
            return json.loads(resp.read().decode("utf-8-sig"))
    return json.loads(Path(source).read_text(encoding="utf-8-sig"))


def extract_endpoints_by_section(spec: dict) -> list[tuple[str, list[tuple[str, str]]]]:
    grouped: dict[str, list[tuple[str, str]]] = {}

    for url, path_item in spec.get("paths", {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            tags = operation.get("tags") or ["Untagged"]
            for tag in tags:
                grouped.setdefault(tag, []).append((method.upper(), url))

    # Build final ordered list: known Swagger headings -> top-level tags -> any remaining tags
    ordered_tags: list[str] = list(SECTION_ORDER)
    for tag_obj in spec.get("tags", []):
        name = tag_obj.get("name")
        if name and name not in ordered_tags:
            ordered_tags.append(name)
    for tag in grouped:
        if tag not in ordered_tags:
            ordered_tags.append(tag)

    return [(tag, grouped[tag]) for tag in ordered_tags if tag in grouped]


def write_excel(sections: list[tuple[str, list[tuple[str, str]]]], output_path: str) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Sheet1"

    # Match existing sheet layout: B3 = SECTION, C3 = METHOD, D3 = URL
    start_row = 3
    col_section, col_method, col_url = 2, 3, 4

    thin_side = Side(style="thin", color="000000")
    border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    header_font = Font(bold=True)
    center_align = Alignment(horizontal="center", vertical="center", wrap_text=True)
    left_align = Alignment(horizontal="left", vertical="center")

    headers = {
        col_section: "SECTION",
        col_method: "METHOD",
        col_url: "URL",
    }
    for col, text in headers.items():
        cell = ws.cell(row=start_row, column=col, value=text)
        cell.font = header_font
        cell.alignment = center_align
        cell.border = border

    current_row = start_row + 1
    max_section_len = len("SECTION")
    max_method_len = len("METHOD")
    max_url_len = len("URL")

    for section_name, endpoints in sections:
        section_start = current_row
        max_section_len = max(max_section_len, len(section_name))

        for method, url in endpoints:
            c_sec = ws.cell(row=current_row, column=col_section, value=section_name if current_row == section_start else None)
            c_met = ws.cell(row=current_row, column=col_method, value=method)
            c_url = ws.cell(row=current_row, column=col_url, value=url)

            c_sec.alignment = center_align
            c_met.alignment = center_align
            c_url.alignment = left_align

            for c in (c_sec, c_met, c_url):
                c.border = border

            max_method_len = max(max_method_len, len(method))
            max_url_len = max(max_url_len, len(url))
            current_row += 1

        section_end = current_row - 1
        if section_end > section_start:
            ws.merge_cells(
                start_row=section_start,
                start_column=col_section,
                end_row=section_end,
                end_column=col_section,
            )

    # Auto-fit column widths
    ws.column_dimensions["A"].width = 4
    ws.column_dimensions["B"].width = max_section_len + 4
    ws.column_dimensions["C"].width = max_method_len + 4
    ws.column_dimensions["D"].width = max_url_len + 4

    wb.save(output_path)


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python export_openapi_to_excel.py <openapi.json_or_url> [output.xlsx]")
        sys.exit(1)

    source = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) >= 3 else "api_endpoints.xlsx"

    spec = load_openapi_spec(source)
    sections = extract_endpoints_by_section(spec)
    write_excel(sections, output_path)

    total = sum(len(eps) for _, eps in sections)
    print(f"Exported {total} endpoints across {len(sections)} sections to '{output_path}':")
    for name, eps in sections:
        print(f"  - {name}: {len(eps)}")


if __name__ == "__main__":
    main()
