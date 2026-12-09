"""REPORT.md -> REPORT.html -> REPORT.pdf (Markdown package + Edge/Chrome headless print; no extra installs).

    .venv\\Scripts\\python.exe report_v2\\build_pdf.py
"""
import os, pathlib, subprocess

import markdown

HERE = pathlib.Path(__file__).resolve().parent
md = (HERE / "REPORT.md").read_text(encoding="utf-8")
body = markdown.markdown(md, extensions=["tables", "fenced_code", "sane_lists"])
css = """
@page { size: A4; margin: 14mm 13mm 16mm 13mm; }
body { font-family: "Segoe UI", Arial, sans-serif; font-size: 9.6pt; line-height: 1.38; color: #191919; }
h1 { font-size: 19pt; margin: 0 0 4pt; } h2 { font-size: 13.5pt; margin: 16pt 0 5pt; border-bottom: 1px solid #ccc; padding-bottom: 2pt; }
h3 { font-size: 11pt; margin: 11pt 0 4pt; } p, li { margin: 3pt 0; }
table { border-collapse: collapse; width: 100%; margin: 5pt 0 3pt; font-size: 8.3pt; page-break-inside: avoid; }
th, td { border: 1px solid #d0d0d0; padding: 2.5pt 4pt; vertical-align: top; text-align: left; }
th { background: #f1f4f8; } tr:nth-child(even) td { background: #fafafa; }
code { font-family: Consolas, monospace; font-size: 8.3pt; background: #f3f3f3; padding: 0 2px; }
pre { background: #f6f6f6; padding: 6pt; font-size: 7.8pt; white-space: pre-wrap; page-break-inside: avoid; }
pre code { background: none; }
img { max-width: 100%; display: block; margin: 6pt auto 2pt; page-break-inside: avoid; }
blockquote { margin: 6pt 0; padding: 3pt 10pt; border-left: 3px solid #257de0; color: #444; font-style: italic; }
em { color: #555; } hr { border: 0; border-top: 1px solid #ddd; margin: 10pt 0; }
"""
html = f"<!doctype html><html><head><meta charset='utf-8'><title>Thirteen Witnesses - Phase 2 report</title><style>{css}</style></head><body>{body}</body></html>"
(HERE / "REPORT.html").write_text(html, encoding="utf-8")

for exe in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"):
    if os.path.exists(exe):
        prof = HERE / "_scratch" / "browser_profile"
        prof.mkdir(parents=True, exist_ok=True)
        subprocess.run([exe, "--headless", "--disable-gpu", f"--user-data-dir={prof}", "--no-pdf-header-footer",
                        f"--print-to-pdf={HERE / 'REPORT.pdf'}", (HERE / "REPORT.html").as_uri()],
                       check=True, timeout=120)
        break
print("PDF:", (HERE / "REPORT.pdf").exists(), (HERE / "REPORT.pdf").stat().st_size if (HERE / "REPORT.pdf").exists() else 0)
