"""report/REPORT.md -> report/REPORT.html (self-contained) -> report/REPORT.pdf via headless Chrome/Edge."""
import base64, os, re, shutil, subprocess, sys
import markdown

SRC, HTML, PDF = "report/REPORT.md", "report/REPORT.html", "report/REPORT.pdf"
CSS = """
body{font-family:'Segoe UI',Arial,sans-serif;font-size:10.5pt;line-height:1.45;color:#1a1a1a;max-width:180mm;margin:auto}
h1{font-size:19pt;margin:0 0 4pt}h2{font-size:14pt;border-bottom:1px solid #bbb;padding-bottom:2pt;margin-top:16pt}
h3{font-size:11.5pt;margin-top:12pt}table{border-collapse:collapse;margin:6pt 0;font-size:8.6pt;width:100%}
th,td{border:1px solid #c8c8c8;padding:2.5pt 4pt;vertical-align:top}th{background:#eef1f5}
code{font-family:Consolas,monospace;font-size:8.8pt;background:#f3f3f3;padding:0 2px}
pre{background:#f6f6f6;border:1px solid #ddd;padding:6pt;font-size:7.6pt;line-height:1.25;overflow:hidden;white-space:pre}
pre code{background:none}img{max-width:100%;display:block;margin:6pt auto}em{color:#333}
@page{size:A4;margin:16mm 14mm}
"""


def inline_images(html, base):
    def rep(m):
        p = os.path.normpath(os.path.join(base, m.group(1)))
        if not os.path.exists(p):
            return m.group(0)
        return 'src="data:image/png;base64,' + base64.b64encode(open(p, "rb").read()).decode() + '"'
    return re.sub(r'src="([^"]+\.png)"', rep, html)


body = markdown.markdown(open(SRC, encoding="utf-8").read(), extensions=["tables", "fenced_code"])
html = f"<!doctype html><html><head><meta charset='utf-8'><title>Thirteen Witnesses</title><style>{CSS}</style></head><body>{body}</body></html>"
open(HTML, "w", encoding="utf-8").write(inline_images(html, "report"))
browser = next((b for b in [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                            shutil.which("chromium"), shutil.which("google-chrome")] if b and os.path.exists(b)), None)
if not browser:
    sys.exit("no Chrome/Edge found; open report/REPORT.html and print to PDF")
prof = os.path.abspath(os.environ.get("TW_CHROME_PROFILE", "D:/tw_cache/chrome"))
subprocess.run([browser, "--headless=new", "--disable-gpu", f"--user-data-dir={prof}", "--no-pdf-header-footer",
                f"--print-to-pdf={os.path.abspath(PDF)}", "file:///" + os.path.abspath(HTML).replace("\\", "/")],
               check=True, timeout=120, capture_output=True)
print("wrote", PDF, os.path.getsize(PDF) // 1024, "KB")
