"""يدمج القالب والخطوط والبيانات ودليل الشركات في صفحة واحدة مؤمّنة بـ CSP: _site/index.html"""
import base64
import hashlib
import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).parent
ARABIC = "U+0600-06FF,U+0750-077F,U+0870-08FF,U+200C-200E,U+FB50-FDFF,U+FE70-FEFC"
LATIN = "U+0000-00FF,U+0131,U+0152-0153,U+2000-200B,U+2010-206F,U+20AC,U+2122"
PLACEHOLDER_RE = re.compile(r"\{\{(FONTS|NAME|TAGLINE|SITE_URL|REPO_URL|DATA|CSP_SCRIPT_HASH)\}\}")
SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.S)


def safe_json_for_html(obj) -> str:
    """يرمّز JSON بشكل آمن للتضمين داخل وسم <script type="application/json">."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def load_fonts(root: Path) -> str:
    parts = []
    for name, family, weights in (("plex", "Plex", (400, 600)), ("kufi", "Kufi", (600,))):
        for script, span in (("arabic", ARABIC), ("latin", LATIN)):
            for w in weights:
                b64 = base64.b64encode((root / "fonts" / f"{name}-{script}-{w}.woff2").read_bytes()).decode("ascii")
                parts.append(
                    f"@font-face{{font-family:{family};font-weight:{w};font-display:swap;unicode-range:{span};"
                    f"src:url(data:font/woff2;base64,{b64}) format('woff2')}}"
                )
    return "".join(parts)


def compute_script_hash(template: str) -> str:
    m = SCRIPT_RE.search(template)
    if not m:
        raise ValueError("لم يُعثر على كتلة <script> داخل القالب")
    digest = hashlib.sha256(m.group(1).encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def build(root: Path = ROOT) -> Path:
    config = json.loads((root / "config.json").read_text("utf-8"))
    data = json.loads((root / "data" / "news.json").read_text("utf-8"))
    catalog_path = root / "data" / "catalog.json"
    catalog = json.loads(catalog_path.read_text("utf-8")) if catalog_path.exists() else {"companies": [], "guides": {}}

    data["sources"] = [
        {"name": s["name"], "section": s.get("section") or "ai", "security": s.get("section") == "security"}
        for s in config["sources"]
    ]
    data["companies"] = catalog.get("companies", [])
    data["guides"] = catalog.get("guides", {})
    data["cyber_risks"] = catalog.get("cyber_risks", [])
    data["repo_url"] = config.get("repo_url", "https://github.com/HamodeIraqi/ComsecIT")

    template = (root / "template.html").read_text("utf-8")
    replacements = {
        "FONTS": load_fonts(root),
        "NAME": html.escape(config["site_name"], quote=True),
        "TAGLINE": html.escape(config["tagline"], quote=True),
        "SITE_URL": html.escape(config.get("site_url", "https://hamodeiraqi.github.io/ComsecIT/"), quote=True),
        "REPO_URL": html.escape(data["repo_url"], quote=True),
        "DATA": safe_json_for_html(data),
        "CSP_SCRIPT_HASH": compute_script_hash(template),
    }

    page = PLACEHOLDER_RE.sub(lambda m: replacements[m.group(1)], template)
    if PLACEHOLDER_RE.search(page):
        raise RuntimeError("لا تزال هناك عناصر غير مستبدلة في الصفحة المبنية")

    out_dir = root / "_site"
    out_dir.mkdir(exist_ok=True)
    out_file = out_dir / "index.html"
    out_file.write_text(page, "utf-8")
    (out_dir / ".nojekyll").write_text("", "utf-8")
    return out_file


if __name__ == "__main__":
    out = build()
    print(f"تم بناء {out.relative_to(ROOT)}")
