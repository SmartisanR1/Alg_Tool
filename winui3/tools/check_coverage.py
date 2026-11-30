#!/usr/bin/env python3
"""校验 Go 引擎方法是否都有 WinUI3 界面入口，并可生成功能矩阵。

用法：
    python3 winui3/tools/check_coverage.py                 # CI 校验，失败退出码 1
    python3 winui3/tools/check_coverage.py --matrix winui3/FEATURE_MATRIX.md

判定规则：
  * engine/engine.go 中 `func (e *Engine) Xxx` 为可调用方法。
  * ToolCatalog.cs 中 O/P/N(...) 登记的 Method 为界面入口。
  * INTERNAL 中的方法不要求界面（内部辅助 / 被新版方法取代）。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Windows runners 的控制台默认编码是 cp1252，直接 print 中文会抛
# UnicodeEncodeError（与覆盖率本身无关）。统一切到 UTF-8，本地与 CI 行为一致。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass  # 老版本 Python 或不可重配的流：保持原样

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "engine" / "engine.go"
CATALOG = ROOT / "winui3" / "CryptoKit" / "Catalog" / "ToolCatalog.cs"

# 不需要 UI 入口的方法：内部辅助或已被功能更完整的方法取代。
INTERNAL = {
    "ReadFile": "引擎内部文件读取辅助，文件选择由 WinUI3 原生完成",
    "Version": "设置页通过 CallRawAsync 直接调用（非工具面板）",
    "GenerateCSR": "被 GenerateCSRWithKey 取代（同时返回私钥/公钥）",
    "SM2GenerateKey": "被 SM2GenerateRawKey 取代（裸私钥/裸公钥可直接贯穿加解密与签名，PEM 版已不暴露）",
}

METHOD_RE = re.compile(r"^func \(e \*Engine\) (\w+)\(", re.M)
ENTRY_RE = re.compile(r'\b[OPN]\("(\w+)",\s*"([^"]+)",\s*"([^"]+)"')
FIELD_RE = re.compile(r'\bF\.\w+\("(\w+)"')
GROUP_RE = re.compile(r'new\("([^"]+)",\s*"([^"]+)"')


def parse_engine() -> list[str]:
    return sorted(set(METHOD_RE.findall(ENGINE.read_text(encoding="utf-8"))))


def parse_catalog() -> tuple[list[dict], dict[str, str]]:
    text = CATALOG.read_text(encoding="utf-8")

    groups_block = text.split("Groups =", 1)[1].split("};", 1)[0]
    groups = {tag: title for tag, title in GROUP_RE.findall(groups_block)}

    entries = []
    matches = list(ENTRY_RE.finditer(text))
    for i, match in enumerate(matches):
        method, title, group = match.groups()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        fields = FIELD_RE.findall(text[match.start():end])
        entries.append({"method": method, "title": title, "group": group, "fields": fields})
    return entries, groups


def matrix(engine_methods: list[str], entries: list[dict], groups: dict[str, str]) -> str:
    by_method = {e["method"]: e for e in entries}
    lines = [
        "# WinUI3 功能矩阵",
        "",
        "> 由 `python3 winui3/tools/check_coverage.py --matrix winui3/FEATURE_MATRIX.md` 自动生成，请勿手工编辑。",
        "> 覆盖率校验：`python3 winui3/tools/check_coverage.py`。",
        "",
        f"- Go 引擎可调用方法：**{len(engine_methods)}**",
        f"- 已登记工具入口：**{len(entries)}**",
        f"- 无需 UI 的内部方法：**{len(INTERNAL)}**",
        "",
        "| 引擎方法 | 界面分组 | 工具入口 | 主要参数 | 状态 |",
        "|---|---|---|---|---|",
    ]

    for method in engine_methods:
        if method in INTERNAL:
            lines.append(f"| `{method}` | — | — | — | 内部辅助：{INTERNAL[method]} |")
            continue
        entry = by_method.get(method)
        if entry is None:
            lines.append(f"| `{method}` | — | — | — | **缺失入口** |")
            continue
        group = groups.get(entry["group"], entry["group"])
        fields = ", ".join(f"`{f}`" for f in entry["fields"]) or "无参数"
        lines.append(f"| `{method}` | {group} | {entry['title']} | {fields} | 已覆盖 |")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, help="写出功能矩阵到指定 Markdown 文件")
    args = parser.parse_args()

    engine_methods = parse_engine()
    entries, groups = parse_catalog()
    catalog_methods = [e["method"] for e in entries]
    catalog_set = set(catalog_methods)

    missing = [m for m in engine_methods if m not in catalog_set and m not in INTERNAL]
    stale = sorted(catalog_set - set(engine_methods))
    duplicates = sorted({m for m in catalog_methods if catalog_methods.count(m) > 1})
    uncovered = len(engine_methods) - len(INTERNAL)
    covered = uncovered - len(missing)
    percent = 100.0 * covered / uncovered if uncovered else 100.0

    if args.matrix:
        args.matrix.parent.mkdir(parents=True, exist_ok=True)
        args.matrix.write_text(matrix(engine_methods, entries, groups), encoding="utf-8")
        print(f"已生成功能矩阵: {args.matrix}")

    print(f"引擎方法 {len(engine_methods)} / 工具入口 {len(entries)} / 覆盖率 {percent:.1f}%")
    if missing:
        print("缺少界面入口:")
        for m in missing:
            print(f"  - {m}")
    if stale:
        print("目录中存在引擎已移除的方法:")
        for m in stale:
            print(f"  - {m}")
    if duplicates:
        print("目录中重复登记的方法:")
        for m in duplicates:
            print(f"  - {m}")

    return 1 if (missing or stale or duplicates) else 0


if __name__ == "__main__":
    sys.exit(main())
