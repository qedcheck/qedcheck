import json
import os
import time
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from qedcheck.probes.bio_ooxml_jats_pdb.ooxml import parse_xlsx_bytes
from qedcheck.probes.bio_ooxml_jats_pdb.table_ir import ColumnRole, evaluate_comparability
from qedcheck.probes.bio_ooxml_jats_pdb.table_layout import segment_sheet
from qedcheck.probes.bio_ooxml_jats_pdb.tabular import (
    eval_bounded_formula,
    scan_aligned_sparse_diffs,
    scan_formula_linked_duplicates,
)

def _make_xlsx(sheets: dict[str, list[tuple[str, str | float | int, str | None]]]) -> bytes:
    buf = BytesIO()
    with ZipFile(buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(
                f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                for i in range(1, len(sheets) + 1)
            )
            + "</Types>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(
                f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                for i in range(1, len(sheets) + 1)
            )
            + "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
            + "".join(
                f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>'
                for i, name in enumerate(sheets, 1)
            )
            + "</sheets></workbook>",
        )
        for i, (_, cells) in enumerate(sheets.items(), 1):
            rows: dict[int, list[str]] = {}
            for ref, val, formula in cells:
                row = int("".join(ch for ch in ref if ch.isdigit()))
                f_xml = f"<f>{formula}</f>" if formula else ""
                if isinstance(val, str):
                    cell_xml = f'<c r="{ref}" t="inlineStr">{f_xml}<is><t>{val}</t></is></c>'
                else:
                    cell_xml = f'<c r="{ref}" t="n">{f_xml}<v>{val}</v></c>'
                rows.setdefault(row, []).append(cell_xml)
            body = "".join(f'<row r="{r}">{"".join(rows[r])}</row>' for r in sorted(rows))
            zf.writestr(
                f"xl/worksheets/sheet{i}.xml",
                f'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{body}</sheetData></worksheet>',
            )
    return buf.getvalue()


def test_cross_doi_isolation_prevents_cross_paper_matches():
    vals = [0.42, 0.91, 0.35, 0.77, 0.19, 0.63, 0.84, 0.28, 0.55, 0.71, 0.33, 0.68]
    rows_a = [("A1", "Time (mins)", None), ("B1", "Repeat 1", None)]
    rows_b = [("A1", "Time (mins)", None), ("B1", "Repeat 1", None)]
    for idx, v in enumerate(vals, 2):
        rows_a.extend([(f"A{idx}", idx * 5, None), (f"B{idx}", v, None)])
        rows_b.extend([(f"A{idx}", idx * 5, None), (f"B{idx}", 1 if idx == 5 else v, None)])
    wb1 = parse_xlsx_bytes(_make_xlsx({"Data": rows_a}), "paper_a.xlsx")
    wb2 = parse_xlsx_bytes(_make_xlsx({"Data": rows_b}), "paper_b.xlsx")
    cross_sp, _ = scan_aligned_sparse_diffs([wb1, wb2], book_dois={"paper_a.xlsx": "10.1000/a", "paper_b.xlsx": "10.1000/b"})
    assert cross_sp == []
    same_sp, _ = scan_aligned_sparse_diffs([wb1, wb2], book_dois={"paper_a.xlsx": "10.1000/a", "paper_b.xlsx": "10.1000/a"})
    assert len(same_sp) == 1 and same_sp[0].diff_count == 1


def test_paired_ttest_type1_returns_none():
    cells = [
        ("A1", "x", None), ("B1", "y", None),
        ("A2", 1.2, None), ("B2", 1.5, None),
        ("A3", 2.4, None), ("B3", 2.1, None),
        ("A4", 3.1, None), ("B4", 3.6, None),
        ("A5", 4.0, None), ("B5", 4.3, None),
        ("A6", 5.2, None), ("B6", 5.0, None),
        ("C2", 0.0, "TTEST(A2:A6,B2:B6,2,1)"),
        ("D2", 0.0, "T.TEST(A2:A6,B2:B6,2,1)"),
        ("E2", 0.0, "TTEST(A2:A6,B2:B6,2,2)"),
    ]
    sheet = parse_xlsx_bytes(_make_xlsx({"S": cells}), "ttest.xlsx").sheets["S"]
    assert eval_bounded_formula(sheet, sheet.cells["C2"].formula) is None
    assert eval_bounded_formula(sheet, sheet.cells["D2"].formula) is None
    assert eval_bounded_formula(sheet, sheet.cells["E2"].formula) is not None


def test_synthetic_recall_injection_catches_three_value_clone_mutation():
    base = [0.22, 0.58, 0.14, 0.73, 0.41, 0.89, 0.36, 0.64, 0.19, 0.77, 0.48, 0.82]
    src_cells = [("A1", "voltage (mV)", None), ("B1", "Repeat 1", None), ("C1", "Repeat 2", None)]
    dst_cells = [("A1", "voltage (mV)", None), ("B1", "Repeat 1", None), ("C1", "Repeat 2", None)]
    mutate_rows = {3: ("B", 0.99), 7: ("C", 0.98), 10: ("B", 1.0)}
    for idx, v in enumerate(base, 2):
        xv = -80 + (idx - 2) * 10
        vb, vc = v, round(v * 0.95, 4)
        src_cells.extend([(f"A{idx}", xv, None), (f"B{idx}", vb, None), (f"C{idx}", vc, None)])
        dst_cells.extend([
            (f"A{idx}", xv, None),
            (f"B{idx}", mutate_rows[idx][1] if idx in mutate_rows and mutate_rows[idx][0] == "B" else vb, None),
            (f"C{idx}", mutate_rows[idx][1] if idx in mutate_rows and mutate_rows[idx][0] == "C" else vc, None),
        ])
    wb_src = parse_xlsx_bytes(_make_xlsx({"PatchClamp": src_cells}), "src_30nm.xlsx")
    wb_dst = parse_xlsx_bytes(_make_xlsx({"PatchClamp": dst_cells}), "dst_30nm.xlsx")
    sp, _ = scan_aligned_sparse_diffs([wb_src, wb_dst])
    assert len(sp) == 1
    assert sp[0].diff_count == 3
    assert sp[0].closer_count == 3
    assert sp[0].comparability is not None
    assert sp[0].comparability.status == "ESTABLISHED"


def test_missing_sentinels_and_count_columns():
    na_rows = [
        ("A1", "Unique Peptides (#)", None), ("B1", "Intensity", None),
        ("A2", 1, None), ("B2", 10.4, None),
        ("A3", 2, None), ("B3", 21.7, None),
        ("A4", "NA", None), ("B4", "n/a", None),
        ("A5", 1, None), ("B5", 14.2, None),
        ("A6", "--", None), ("B6", "ND", None),
        ("A7", 3, None), ("B7", 33.9, None),
    ]
    syn_wb = parse_xlsx_bytes(_make_xlsx({"Proteomics": na_rows}), "na_sentinel.xlsx")
    blocks = segment_sheet(syn_wb.sheets["Proteomics"], syn_wb)
    assert len(blocks) == 1
    assert blocks[0].r0 == 1 and blocks[0].r1 == 7
    assert blocks[0].columns["A"].role == ColumnRole.SAMPLE_COUNT
    assert blocks[0].columns["B"].role == ColumnRole.MEASURE
    assert blocks[0].columns["B"].numeric_count == 4


def test_small_integer_discrete_counts_cannot_trigger_sparse_diff():
    # Even without count headers, identical {0..5} discrete count collisions must not emit SparseDiffAtom
    counts_a = [1, 1, 1, 2, 1, 0, 1, 3, 1, 1, 2, 1, 1, 4, 1, 1, 2, 1, 0, 1]
    counts_b = [1, 1, 1, 2, 1, 0, 1, 5, 1, 1, 4, 1, 1, 4, 1, 1, 2, 1, 1, 1]
    s1 = [("A1", "Metric A", None), ("B1", "Metric A", None)]
    s2 = [("A1", "Metric A", None), ("B1", "Metric A", None)]
    for idx, (va, vb) in enumerate(zip(counts_a, counts_b), 2):
        s1.append((f"A{idx}", va, None))
        s2.append((f"A{idx}", vb, None))
    wb1 = parse_xlsx_bytes(_make_xlsx({"P1": s1}), "c1.xlsx")
    wb2 = parse_xlsx_bytes(_make_xlsx({"P2": s2}), "c2.xlsx")
    sp, _ = scan_aligned_sparse_diffs([wb1, wb2])
    assert sp == []


def test_s4_f1_swapped_measure_column_headers_are_contested():
    c_vals = [0.21, 0.54, 0.17, 0.83, 0.39, 0.72, 0.45, 0.91, 0.28, 0.66, 0.31, 0.79]
    v_vals = [12.4, 34.1, 18.7, 52.9, 27.3, 41.6, 15.8, 63.2, 22.5, 48.0, 19.3, 37.4]
    s1 = [("A1", "step", None), ("B1", "Current (pA)", None), ("C1", "Voltage (mV)", None)]
    s2 = [("A1", "step", None), ("B1", "Voltage (mV)", None), ("C1", "Current (pA)", None)]
    for i, (cv, vv) in enumerate(zip(c_vals, v_vals), 2):
        s1.extend([(f"A{i}", i - 1, None), (f"B{i}", cv, None), (f"C{i}", vv, None)])
        s2.extend([(f"A{i}", i - 1, None), (f"B{i}", 0.99 if i == 5 else cv, None), (f"C{i}", vv, None)])
    b1 = segment_sheet(parse_xlsx_bytes(_make_xlsx({"S1": s1}), "sw1.xlsx").sheets["S1"])[0]
    b2 = segment_sheet(parse_xlsx_bytes(_make_xlsx({"S2": s2}), "sw2.xlsx").sheets["S2"])[0]
    w = evaluate_comparability(b1, b2, (("B", "B"), ("C", "C")), axis_aligned=True)
    assert w.status == "CONTESTED"


def test_s4_f2_axis_header_unit_and_case_conflicts_are_contested():
    vals = [0.22, 0.58, 0.14, 0.73, 0.41, 0.89, 0.36, 0.64, 0.19, 0.77, 0.48, 0.82]
    for ax1, ax2 in [("Time (s)", "Time (ms)"), ("Conc (nM)", "Conc (nm)"), ("Time", "Voltage")]:
        c1 = [("A1", ax1, None), ("B1", "Response", None)]
        c2 = [("A1", ax2, None), ("B1", "Response", None)]
        for r, v in enumerate(vals, 2):
            c1.extend([(f"A{r}", r, None), (f"B{r}", v, None)])
            c2.extend([(f"A{r}", r, None), (f"B{r}", 1.0 if r == 4 else v, None)])
        wb1 = parse_xlsx_bytes(_make_xlsx({"S": c1}), "ax1.xlsx")
        wb2 = parse_xlsx_bytes(_make_xlsx({"S": c2}), "ax2.xlsx")
        sp, _ = scan_aligned_sparse_diffs([wb1, wb2])
        assert len(sp) == 1 and sp[0].comparability is not None
        assert sp[0].comparability.status == "CONTESTED", (ax1, ax2, sp[0].comparability)


def test_s4_f3_protein_id_and_na_or_blank_data_does_not_fragment():
    vals = [12.4, 23.8, 15.1, 31.7, 19.2, 27.4, "NA", 44.1, 18.6, 35.9, 21.3, 29.8]
    rows1 = [("A1", "Protein", None), ("B1", "Intensity", None)]
    rows2 = [("A1", "Protein", None), ("B1", "Intensity", None)]
    rows_blank = [("A1", "Protein", None), ("B1", "Intensity", None)]
    for idx, v in enumerate(vals, 2):
        pid = f"P{42670 + idx}"
        rows1.extend([(f"A{idx}", pid, None), (f"B{idx}", v, None)])
        v2 = 1.0 if idx == 4 else v
        rows2.extend([(f"A{idx}", pid, None), (f"B{idx}", v2, None)])
        rows_blank.append((f"A{idx}", pid, None))
        if v != "NA":
            rows_blank.append((f"B{idx}", v, None))
    wb1 = parse_xlsx_bytes(_make_xlsx({"Prot": rows1}), "p1.xlsx")
    wb2 = parse_xlsx_bytes(_make_xlsx({"Prot": rows2}), "p2.xlsx")
    wbb = parse_xlsx_bytes(_make_xlsx({"Prot": rows_blank}), "pb.xlsx")
    blks1 = segment_sheet(wb1.sheets["Prot"], wb1)
    blksb = segment_sheet(wbb.sheets["Prot"], wbb)
    assert len(blks1) == 1 and blks1[0].r0 == 1 and blks1[0].r1 == 13
    assert len(blksb) == 1 and blksb[0].r0 == 1 and blksb[0].r1 == 13
    sp, _ = scan_aligned_sparse_diffs([wb1, wb2])
    assert len(sp) == 1 and sp[0].paired_count == 11 and sp[0].diff_count == 1
