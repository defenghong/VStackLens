"""逐页测量 PDF 的死区（成片空洞）。

判定单元是连通空洞本身，不是等大格子：2mm 细格只作采样分辨率，
相邻空格经四邻域洪水填充；只有外接框内至少一半都为空白的紧凑空洞才计为死区，
避免一条细小空白通道绕过卡片后把整页误判成一个巨大空洞。

用法：python tools/measure_whitespace.py <pdf>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import pymupdf as fitz
except ImportError:
    sys.exit("需要 PyMuPDF: python -m pip install pymupdf")

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

MM_PER_INCH = 25.4
INK_THRESHOLD = 8  # Detects pale chart tracks on white pages; near-white page background remains empty.
MIN_VOID_FILL_RATIO = 0.5


def empty_grid(page, dpi, margin_mm, cell_mm):
    """扫描内容区的空/满栅格；True 表示该采样格没有明显内容。"""
    pix = page.get_pixmap(dpi=dpi, colorspace=fitz.csGRAY)
    width, height, samples = pix.width, pix.height, pix.samples
    pixels_per_mm = dpi / MM_PER_INCH
    x_margin = int(margin_mm[0] * pixels_per_mm)
    y_margin = int(margin_mm[1] * pixels_per_mm)
    x1, y1 = width - x_margin, height - y_margin
    cell_px = max(1, int(round(cell_mm * pixels_per_mm)))
    cols = (x1 - x_margin + cell_px - 1) // cell_px
    rows = (y1 - y_margin + cell_px - 1) // cell_px
    grid = []
    for row_index in range(rows):
        y_top = y_margin + row_index * cell_px
        y_bottom = min(y_margin + (row_index + 1) * cell_px, y1)
        line = []
        for col_index in range(cols):
            x_left = x_margin + col_index * cell_px
            x_right = min(x_margin + (col_index + 1) * cell_px, x1)
            found = False
            for y in range(y_top, y_bottom):
                row_offset = y * width
                for x in range(x_left, x_right):
                    if 255 - samples[row_offset + x] > INK_THRESHOLD:
                        found = True
                        break
                if found:
                    break
            line.append(not found)
        grid.append(line)
    return grid, cols, rows, cell_px / pixels_per_mm


def find_voids(grid, cols, rows, mm_per_cell, min_void_mm):
    """洪水填充出连通空洞；只返回长宽都达到阈值的死区。"""
    seen = [[False] * cols for _ in range(rows)]
    voids = []
    for row0 in range(rows):
        for col0 in range(cols):
            if not grid[row0][col0] or seen[row0][col0]:
                continue
            stack = [(row0, col0)]
            cells = []
            seen[row0][col0] = True
            while stack:
                row, col = stack.pop()
                cells.append((row, col))
                for delta_row, delta_col in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                    next_row, next_col = row + delta_row, col + delta_col
                    if (
                        0 <= next_row < rows
                        and 0 <= next_col < cols
                        and grid[next_row][next_col]
                        and not seen[next_row][next_col]
                    ):
                        seen[next_row][next_col] = True
                        stack.append((next_row, next_col))
            row_indices = [cell[0] for cell in cells]
            col_indices = [cell[1] for cell in cells]
            height_mm = (max(row_indices) - min(row_indices) + 1) * mm_per_cell
            width_mm = (max(col_indices) - min(col_indices) + 1) * mm_per_cell
            if min(height_mm, width_mm) >= min_void_mm:
                bounding_cells = (max(row_indices) - min(row_indices) + 1) * (
                    max(col_indices) - min(col_indices) + 1
                )
                voids.append({
                    "cells": len(cells),
                    "width_mm": width_mm,
                    "height_mm": height_mm,
                    "fill_ratio": len(cells) / bounding_cells,
                })
    return voids


def qualifying_voids(voids, min_fill_ratio=MIN_VOID_FILL_RATIO):
    """Keep compact blank regions; irregular wraparound components aren't single holes."""
    return [void for void in voids if void.get("fill_ratio", 1.0) >= min_fill_ratio]


def exceeds_vertical_void_limit(voids, max_height_mm):
    """Flag a long horizontal blank band by its height, not its page-wide width."""
    return any(void["height_mm"] > max_height_mm for void in voids)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("pdf", type=Path)
    parser.add_argument("--dpi", type=int, default=150)
    parser.add_argument("--cell-mm", type=float, default=2.0)
    parser.add_argument("--margin-mm", type=float, nargs=2, default=(10.0, 15.0))
    parser.add_argument("--min-void-mm", type=float, default=20.0)
    parser.add_argument("--budget", type=float, default=15.0)
    parser.add_argument("--max-void-mm", type=float, default=60.0, help="maximum height of any continuous blank band")
    args = parser.parse_args()

    if not args.pdf.is_file():
        parser.error(f"PDF 不存在：{args.pdf}")
    document = fitz.open(args.pdf)
    print(f"{args.pdf.name}  {document.page_count} 页  采样 {args.cell_mm}mm  死区阈值 {args.min_void_mm}mm")
    print(f"{'页':>4}  {'死区%':>7}  {'最大空白块':>14}  判定")
    failures = []
    for page_number, page in enumerate(document, start=1):
        grid, cols, rows, mm_per_cell = empty_grid(
            page, args.dpi, tuple(args.margin_mm), args.cell_mm
        )
        voids = qualifying_voids(find_voids(grid, cols, rows, mm_per_cell, args.min_void_mm))
        total_cells = cols * rows
        dead_cells = sum(void["cells"] for void in voids)
        dead_percent = 100.0 * dead_cells / total_cells if total_cells else 0.0
        if voids:
            largest = max(voids, key=lambda void: void["height_mm"])
            size = f"{largest['width_mm']:.0f}×{largest['height_mm']:.0f}mm"
            over_size = exceeds_vertical_void_limit(voids, args.max_void_mm)
        else:
            size, over_size = "无", False
        failed = dead_percent > args.budget or over_size
        if failed:
            failures.append((page_number, dead_percent, size))
        print(f"{page_number:>4}  {dead_percent:>7.1f}  {size:>14}  {'超标' if failed else 'OK'}")

    if failures:
        print("\n不达标页：")
        for page_number, dead_percent, size in failures:
            print(f"  第 {page_number} 页  死区 {dead_percent:.1f}%  最大空白块 {size}")
        return 1
    print(f"\n全部页面达标（死区 ≤ {args.budget:.0f}%，纵向连续空白 ≤ {args.max_void_mm:.0f}mm）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
