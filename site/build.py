"""Build the AgentFuse GitHub Pages site into site/dist.

All user-visible copy comes from content.<lang>.json. The same data renders the
HTML page, its markdown twin (for answer engines) and the JSON-LD, so nothing
is written twice. Standard library only. Run: python site/build.py
"""
import html
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DIST = SITE / "dist"
C = json.loads((SITE / "content.en.json").read_text())
URL = C["site_url"]
e = html.escape

ICONS = {
    "shield": '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "coin": '<circle cx="12" cy="12" r="9"/><path d="M15 9.5c-.5-1-1.6-1.5-3-1.5-1.8 0-3 .9-3 2s1 1.7 3 2 3 .9 3 2-1.2 2-3 2c-1.4 0-2.5-.5-3-1.5M12 6v2m0 8v2"/>',
    "loop": '<path d="M17 2l4 4-4 4"/><path d="M3 11V9a3 3 0 0 1 3-3h15"/><path d="M7 22l-4-4 4-4"/><path d="M21 13v2a3 3 0 0 1-3 3H3"/>',
    "hand": '<path d="M8 13V5.5a1.5 1.5 0 0 1 3 0V12m0-1.5v-2a1.5 1.5 0 0 1 3 0V12m0-1a1.5 1.5 0 0 1 3 0v4a6 6 0 0 1-6 6h-1a6 6 0 0 1-4.6-2.2L3 15.5a1.5 1.5 0 0 1 2.3-2L8 16"/>',
    "chain": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "bolt": '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
    "fuse": '<rect x="3" y="8" width="18" height="8" rx="2"/><path d="M7 12h3l2-3 2 6 2-3h1"/>',
    "star": '<path d="M12 3l2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/>',
    "play": '<path d="M7 4l13 8-13 8z"/>',
    "copy": '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
}


def icon(name: str) -> str:
    return f'<svg class="i" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


# Code samples are code, not prose, so they live here rather than in the locale file.
INSTALL = {
    "install_docker": "docker run -d -p 8787:8787 -v agentfuse:/data ghcr.io/vishalm/agentfuse:latest",
    "install_demo": "git clone https://github.com/vishalm/agentfuse && cd agentfuse\ndocker compose -f demo/compose.yaml run --rm agent",
}
FRAMEWORKS = [
    ("OpenAI SDK", 'client = OpenAI(base_url="http://localhost:8787/v1")'),
    ("Anthropic SDK", 'client = Anthropic(base_url="http://localhost:8787")'),
    ("LangChain", 'llm = ChatOpenAI(model="gpt-4o", base_url="http://localhost:8787/v1")'),
    ("CrewAI", 'llm = LLM(model="gpt-4o", base_url="http://localhost:8787/v1")'),
    ("Vercel AI SDK", 'const openai = createOpenAI({ baseURL: "http://localhost:8787/v1" });'),
    ("Any OpenAI client", "export OPENAI_BASE_URL=http://localhost:8787/v1"),
]
DIFF = '- client = OpenAI()\n+ client = OpenAI(base_url="http://localhost:8787/v1")'


def code_block(code: str, label: str = "") -> str:
    lines = "".join(
        f'<span class="{"del" if l.startswith("- ") else "add" if l.startswith("+ ") else ""}">{e(l)}</span>\n'
        for l in code.split("\n"))
    head = f'<div class="code-h"><span>{e(label)}</span>' if label else '<div class="code-h"><span></span>'
    return (f'<div class="code">{head}<button class="copy" type="button" data-code="{e(code)}">'
            f'{icon("copy")}<span>{e(C["copy_label"])}</span></button></div><pre><code>{lines}</code></pre></div>')


def jsonld() -> str:
    graph = [
        {"@type": "Person", "@id": URL + "#author", "name": C["author"], "url": "https://github.com/vishalm"},
        {"@type": "WebSite", "@id": URL + "#website", "url": URL, "name": "AgentFuse", "inLanguage": C["lang"],
         "publisher": {"@id": URL + "#author"}},
        {"@type": "SoftwareApplication", "@id": URL + "#software", "name": "AgentFuse",
         "description": C["hero_answer"], "applicationCategory": "DeveloperApplication",
         "operatingSystem": "Linux, macOS, Windows (Docker or Python 3.11+)", "softwareVersion": C["version"],
         "license": "https://opensource.org/licenses/MIT", "codeRepository": C["repo_url"], "url": URL,
         "author": {"@id": URL + "#author"}, "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
         "dateModified": C["last_reviewed"]},
        {"@type": "VideoObject", "@id": URL + "#video", "name": C["video_name"], "transcript": C["video_transcript"],
         "description": C["video_label"], "thumbnailUrl": URL + "brag-desktop.jpg",
         "contentUrl": URL + "brag-desktop.mp4", "uploadDate": C["last_reviewed"], "duration": "PT1M7S"},
        {"@type": "FAQPage", "@id": URL + "#faq", "mainEntity": [
            {"@type": "Question", "name": f["q"], "acceptedAnswer": {"@type": "Answer", "text": f["a"]}}
            for f in C["faq"]]},
    ]
    return json.dumps({"@context": "https://schema.org", "@graph": graph}, indent=1)


def page() -> str:
    guards = "".join(f'<article class="card">{icon(g["icon"])}<h3>{e(g["title"])}</h3><p>{e(g["body"])}</p></article>'
                     for g in C["guards"])
    steps = "".join(f"<li>{e(s)}</li>" for s in C["how_steps"])
    fw = "".join(code_block(code, name) for name, code in FRAMEWORKS)
    faq = "".join(f'<details><summary>{e(f["q"])}</summary><p>{e(f["a"])}</p></details>' for f in C["faq"])
    install = "".join(code_block(INSTALL[k], C[k]) for k in INSTALL)
    tpl = (SITE / "template.html").read_text()
    values = {
        "LANG": C["lang"], "TITLE": e(C["meta_title"]), "DESC": e(C["meta_description"]), "URL": URL,
        "REPO": C["repo_url"], "REVIEWED": C["last_reviewed"], "AUTHOR": e(C["author"]), "JSONLD": jsonld(),
        "ICON_FUSE": icon("fuse"), "ICON_STAR": icon("star"), "ICON_PLAY": icon("play"),
        "NAV_GITHUB": e(C["nav_github"]), "NAV_DEMO": e(C["nav_demo"]), "KICKER": e(C["hero_kicker"]),
        "HERO_TITLE": e(C["hero_title"]), "HERO_ANSWER": e(C["hero_answer"]), "CTA1": e(C["cta_primary"]),
        "CTA2": e(C["cta_secondary"]), "VIDEO_LABEL": e(C["video_label"]), "GUARDS_TITLE": e(C["guards_title"]),
        "GUARDS": guards, "HOW_TITLE": e(C["how_title"]), "HOW_ANSWER": e(C["how_answer"]), "DIFF": code_block(DIFF),
        "STEPS": steps, "DASH_TITLE": e(C["dashboard_title"]), "DASH_ANSWER": e(C["dashboard_answer"]),
        "DASH_ALT": e(C["dashboard_alt"]), "INSTALL_TITLE": e(C["install_title"]), "INSTALL": install,
        "FW_TITLE": e(C["frameworks_title"]), "FW": fw, "FAQ_TITLE": e(C["faq_title"]), "FAQ": faq,
        "F_REVIEWED": e(C["footer_reviewed"]), "F_BY": e(C["footer_by"]), "F_LICENSE": e(C["footer_license"]),
        "F_MD": e(C["footer_markdown"]), "F_LLMS": e(C["footer_llms"]), "F_SEC": e(C["footer_security"]),
        "COPIED": e(C["copied_label"]), "SOUND": e(C["video_sound"]),
        "TR_TITLE": e(C["video_transcript_title"]), "TRANSCRIPT": e(C["video_transcript"]),
    }
    for k, v in values.items():
        tpl = tpl.replace("{{" + k + "}}", v)
    assert "{{" not in tpl, "unfilled placeholder in template"
    return tpl


def markdown() -> str:
    out = [f"# AgentFuse\n\n> {C['hero_answer']}\n",
           f"Last reviewed: {C['last_reviewed']} · Author: {C['author']} · License: MIT · Source: {C['repo_url']}\n",
           f"## {C['guards_title']}\n"] + [f"- **{g['title']}**: {g['body']}" for g in C["guards"]]
    out += [f"\n## {C['how_title']}\n\n{C['how_answer']}\n", "```diff\n" + DIFF + "\n```\n"]
    out += [f"{i}. {s}" for i, s in enumerate(C["how_steps"], 1)]
    out += [f"\n## {C['video_transcript_title']}\n\n{C['video_transcript']}\n"]
    out += [f"\n## {C['install_title']}\n"] + [f"{C[k]}:\n\n```bash\n{v}\n```\n" for k, v in INSTALL.items()]
    out += [f"## {C['frameworks_title']}\n"] + [f"{n}:\n\n```\n{c}\n```\n" for n, c in FRAMEWORKS]
    out += [f"## {C['faq_title']}\n"] + [f"### {f['q']}\n\n{f['a']}\n" for f in C["faq"]]
    return "\n".join(out) + "\n"


ROBOTS = """# AI answer engines and search crawlers are welcome.
User-agent: GPTBot
Allow: /
User-agent: OAI-SearchBot
Allow: /
User-agent: ChatGPT-User
Allow: /
User-agent: ClaudeBot
Allow: /
User-agent: Claude-User
Allow: /
User-agent: Claude-SearchBot
Allow: /
User-agent: Google-Extended
Allow: /
User-agent: PerplexityBot
Allow: /
User-agent: Applebot-Extended
Allow: /
User-agent: CCBot
Allow: /
User-agent: *
Allow: /

Sitemap: {url}sitemap.xml
"""


def main() -> None:
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir(parents=True)
    (DIST / "index.html").write_text(page())
    (DIST / "index.md").write_text(markdown())
    (DIST / "robots.txt").write_text(ROBOTS.format(url=URL))
    (DIST / "sitemap.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{URL}</loc><lastmod>{C['last_reviewed']}</lastmod></url>"
        f"<url><loc>{URL}index.md</loc><lastmod>{C['last_reviewed']}</lastmod></url></urlset>\n")
    shutil.copy(ROOT / "llms.txt", DIST / "llms.txt")
    for f in ["demo-dashboard.gif", "brag-desktop.mp4", "brag-mobile.mp4", "brag-desktop.jpg", "brag-mobile.jpg"]:
        shutil.copy(ROOT / "docs" / f, DIST / f)
    (DIST / ".nojekyll").write_text("")
    print(f"built {DIST}")


if __name__ == "__main__":
    main()
