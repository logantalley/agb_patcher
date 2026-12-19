#!/usr/bin/env python3
"""Build and maintain the GitHub Pages site on the gh-pages branch.

Layout on gh-pages (all generated, do not edit by hand):

    index.html                     launcher page   (copied from site/ on main)
    .nojekyll
    sessions/index.json            list of all sessions, newest first
    sessions/latest.txt            tag of newest session (kept for compatibility)
    sessions/runs/<run_id>.json    run id -> session tag, what the launcher polls
    sessions/<tag>/index.html      one page per patch run
    sessions/<tag>/session.json    machine-readable session data
    sessions/<tag>/qr/*.png
    sessions/<tag>/icons/*.png

Subcommands:
    session  --site DIR --artifact DIR --tag TAG --run-id ID --repo OWNER/REPO
    prune    --site DIR --tags TAG [TAG ...]       remove sessions (expired releases)
    reindex  --site DIR                             rebuild sessions/index.json
"""
from __future__ import annotations

import argparse
import html
import json
import shutil
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ── SMDH (3DS icon/title block) ─────────────────────────────────────────────
SMDH_MAGIC = b"SMDH"
SMDH_TITLES = 0x8            # 16 x 0x200 title entries
SMDH_TITLE_SIZE = 0x200
SMDH_LANG_ENGLISH = 1
SMDH_LARGE_ICON = 0x24C0     # 48x48 RGB565, Morton-swizzled 8x8 tiles
TILE = 8


def _morton_to_xy(z: int) -> tuple[int, int]:
    x = y = 0
    for i in range(3):
        x |= ((z >> (2 * i)) & 1) << i
        y |= ((z >> (2 * i + 1)) & 1) << i
    return x, y


MORTON = [_morton_to_xy(z) for z in range(TILE * TILE)]


def _rgb565(w: int) -> tuple[int, int, int]:
    return ((w >> 11) & 0x1F) * 255 // 31, ((w >> 5) & 0x3F) * 255 // 63, (w & 0x1F) * 255 // 31


def decode_icon(data: bytes):
    from PIL import Image

    raw = data[SMDH_LARGE_ICON:SMDH_LARGE_ICON + 48 * 48 * 2]
    img = Image.new("RGB", (48, 48))
    px = img.load()
    idx = 0
    for ty in range(6):
        for tx in range(6):
            for z in range(TILE * TILE):
                lx, ly = MORTON[z]
                (word,) = struct.unpack_from("<H", raw, idx)
                idx += 2
                px[tx * TILE + lx, ty * TILE + ly] = _rgb565(word)
    return img.resize((96, 96), Image.NEAREST)


def smdh_title(data: bytes) -> tuple[str, str]:
    """Return (short_title, publisher) in English, or empty strings."""
    off = SMDH_TITLES + SMDH_LANG_ENGLISH * SMDH_TITLE_SIZE

    def utf16(b: bytes) -> str:
        return b.decode("utf-16-le", errors="ignore").split("\0", 1)[0].strip()

    short = utf16(data[off:off + 0x80])
    publisher = utf16(data[off + 0x180:off + 0x200])
    return short, publisher


# ── Helpers ─────────────────────────────────────────────────────────────────
def esc(s: str) -> str:
    return html.escape(s, quote=True)


def read_manifest(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if "\t" in line:
                num, name = line.split("\t", 1)
                out[num.strip()] = name.strip()
    return out


def human_size(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MB"


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


# ── Session page ────────────────────────────────────────────────────────────
PAGE_CSS = """
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0a0a0f;--panel:#0f0f1a;--border:#1e2040;--accent:#00ffcc;--accent2:#4da3ff;
--red:#e94560;--text:#c8d0e0;--dim:#6a7090}
body{background:var(--bg);color:var(--text);font-family:'Share Tech Mono',ui-monospace,monospace;
min-height:100vh;padding:2rem 1.25rem}
body::before{content:'';position:fixed;inset:0;pointer-events:none;z-index:999;
background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.13) 2px,rgba(0,0,0,.13) 4px)}
header,main,footer{max-width:1100px;margin:0 auto}
header{margin-bottom:2rem;display:flex;align-items:center;justify-content:space-between;
flex-wrap:wrap;gap:1rem;border-bottom:1px solid var(--border);padding-bottom:1.5rem}
.logo{font-family:'Orbitron',sans-serif;font-weight:900;font-size:clamp(1.3rem,3vw,2rem);
color:var(--accent);text-shadow:0 0 20px rgba(0,255,204,.35);text-decoration:none}
.logo span{color:var(--red)}
.meta{font-size:.7rem;color:var(--dim);letter-spacing:.1em;margin-top:.35rem}
.meta b{color:var(--text);font-weight:normal}
.btn{font-family:'Orbitron',sans-serif;font-size:.6rem;font-weight:700;letter-spacing:.1em;
text-transform:uppercase;color:var(--dim);border:1px solid var(--border);padding:.55rem 1rem;
border-radius:4px;text-decoration:none;transition:color .15s,border-color .15s}
.btn:hover{color:var(--text);border-color:var(--dim)}
.notice{max-width:1100px;margin:0 auto 1.5rem;font-size:.72rem;line-height:1.6;color:var(--dim);
border:1px dashed var(--border);border-radius:6px;padding:.75rem 1rem}
.notice.warn{color:var(--red);border-color:rgba(233,69,96,.4)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:1.5rem}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:1.25rem 1rem;
display:flex;flex-direction:column;align-items:center;gap:.7rem;transition:border-color .2s}
.card:hover{border-color:rgba(0,255,204,.3)}
.head{display:flex;align-items:center;gap:.7rem;width:100%}
.game-icon{width:48px;height:48px;flex:none;image-rendering:pixelated;border-radius:8px;border:1px solid var(--border)}
.label{font-size:.78rem;line-height:1.35;word-break:break-word}
.sub{font-size:.62rem;color:var(--dim);margin-top:.15rem}
.qr{position:relative;z-index:1000;width:180px;height:180px;background:#fff;padding:6px;border-radius:6px;image-rendering:pixelated;cursor:zoom-in}
/* z-index above the scanline overlay so the 3DS camera sees a clean code */
.qr.big{position:fixed;inset:0;margin:auto;width:min(90vw,90vh);height:min(90vw,90vh);z-index:1001;
cursor:zoom-out;box-shadow:0 0 0 100vmax rgba(0,0,0,.85)}
.links{display:flex;gap:1rem;font-size:.66rem}
.links a,.links button{color:var(--accent2);background:none;border:0;font:inherit;cursor:pointer;
text-decoration:none;opacity:.8}
.links a:hover,.links button:hover{opacity:1;text-decoration:underline}
footer{margin-top:3rem;border-top:1px solid var(--border);padding-top:1.5rem;font-size:.66rem;
color:var(--dim);letter-spacing:.08em;display:flex;gap:1.25rem;flex-wrap:wrap}
footer a{color:var(--dim)}
"""

PAGE_JS = """
document.querySelectorAll('.qr').forEach(q=>q.addEventListener('click',()=>q.classList.toggle('big')));
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.qr.big').forEach(q=>q.classList.remove('big'))});
document.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click',async()=>{
  try{await navigator.clipboard.writeText(b.dataset.copy);const t=b.textContent;b.textContent='Copied';
  setTimeout(()=>b.textContent=t,1200)}catch(e){prompt('Copy this URL',b.dataset.copy)}}));
const exp=document.body.dataset.expires;
if(exp&&new Date(exp)<new Date()){const n=document.getElementById('expired');if(n)n.hidden=false}
"""


def render_session(session: dict) -> str:
    tag = session["tag"]
    repo = session["repo"]
    titles = session["titles"]
    expires = session.get("expires")

    cards = []
    for t in titles:
        icon = f'<img class="game-icon" src="{esc(t["icon"])}" alt="">' if t.get("icon") else ""
        sub = esc(t["subtitle"]) if t.get("subtitle") else ""
        cards.append(f"""
    <div class="card">
      <div class="head">{icon}<div><div class="label">{esc(t["name"])}</div><div class="sub">{sub}</div></div></div>
      <img class="qr" src="{esc(t["qr"])}" alt="QR code for {esc(t["name"])}" title="Click to enlarge">
      <div class="sub">{esc(t["file"])} &bull; {esc(human_size(t["size"]))}</div>
      <div class="links"><a href="{esc(t["url"])}">Download</a><button type="button" data-copy="{esc(t["url"])}">Copy URL</button></div>
    </div>""")

    created = session["created"]
    exp_html = ""
    if expires:
        exp_html = f' &bull; expires <b>{esc(expires[:10])}</b>'
    run_link = ""
    if session.get("run_id"):
        run_link = f'<a href="https://github.com/{esc(repo)}/actions/runs/{esc(str(session["run_id"]))}">Workflow run</a>'
    failed_html = ""
    if session.get("failed"):
        items = ", ".join(esc(f) for f in session["failed"])
        failed_html = f'<div class="notice warn">These inputs failed to patch and are not listed: {items}. Check the workflow log.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GBA.PATCH: {esc(tag)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700;900&family=Share+Tech+Mono&display=swap" rel="stylesheet">
<style>{PAGE_CSS}</style>
</head>
<body data-expires="{esc(expires or '')}">
<header>
  <div>
    <a class="logo" href="../../">GBA<span>.</span>PATCH</a>
    <div class="meta"><b>{esc(tag)}</b> &bull; {len(titles)} title(s) &bull; {esc(created[:16].replace("T", " "))} UTC{exp_html}</div>
  </div>
  <a class="btn" href="../../">&#8592; New session</a>
</header>
<div class="notice">On the 3DS: open <b>FBI</b> &rarr; <b>Remote Install</b> &rarr; <b>Scan QR Code</b>. Click a QR code to enlarge it.</div>
<div class="notice warn" id="expired" hidden>This session has expired. The download links no longer work. Patch the titles again to get new ones.</div>
{failed_html}
<main><div class="grid">{"".join(cards)}
</div></main>
<footer>
  <a href="https://github.com/{esc(repo)}/releases/tag/{esc(tag)}">Release on GitHub</a>
  {run_link}
  <a href="session.json">session.json</a>
</footer>
<script>{PAGE_JS}</script>
</body>
</html>
"""


def cmd_session(args) -> None:
    import qrcode

    site = Path(args.site)
    art = Path(args.artifact)
    tag, repo, run_id = args.tag, args.repo, str(args.run_id)

    sess_dir = site / "sessions" / tag
    if sess_dir.exists():
        shutil.rmtree(sess_dir)
    (sess_dir / "qr").mkdir(parents=True)
    (sess_dir / "icons").mkdir()

    manifest = read_manifest(art / "manifest.tsv")
    failed = [l.strip() for l in read_manifest_lines(art / "failed.txt")]

    now = datetime.now(timezone.utc)
    expires = None
    if args.retention_days and args.retention_days > 0:
        expires = (now + timedelta(days=args.retention_days)).isoformat(timespec="seconds")

    titles = []
    cias = sorted(art.glob("processed-cia-*.cia"), key=lambda p: int(p.stem.rsplit("-", 1)[-1]))
    for cia in cias:
        num = cia.stem.rsplit("-", 1)[-1]
        url = f"https://github.com/{repo}/releases/download/{tag}/{cia.name}"
        name = manifest.get(num) or cia.stem
        entry = {"num": int(num), "name": name, "file": cia.name, "size": cia.stat().st_size,
                 "url": url, "qr": f"qr/{cia.name}.png"}

        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=2)
        qr.add_data(url)
        qr.make(fit=True)
        qr.make_image().save(sess_dir / entry["qr"])

        smdh = art / "icons" / f"processed-cia-{num}.bin"
        if smdh.exists():
            data = smdh.read_bytes()
            if data[:4] == SMDH_MAGIC:
                try:
                    rel = f"icons/processed-cia-{num}.png"
                    decode_icon(data).save(sess_dir / rel)
                    entry["icon"] = rel
                except Exception as e:  # cosmetic only
                    print(f"  [{num}] icon decode failed: {e}")
                short, pub = smdh_title(data)
                if short and short != name:
                    entry["subtitle"] = short + (f" / {pub}" if pub else "")
        titles.append(entry)
        print(f"[{num}] {name} -> {url}")

    session = {"tag": tag, "run_id": run_id, "repo": repo, "created": now.isoformat(timespec="seconds"),
               "expires": expires, "titles": titles, "failed": failed}
    write_json(sess_dir / "session.json", session)
    (sess_dir / "index.html").write_text(render_session(session), encoding="utf-8")

    # The launcher polls this file for its own run, so it never picks up someone else's session.
    write_json(site / "sessions" / "runs" / f"{run_id}.json",
               {"tag": tag, "run_id": run_id, "path": f"sessions/{tag}/", "count": len(titles)})
    (site / "sessions" / "latest.txt").write_text(tag + "\n", encoding="utf-8")
    reindex(site)
    print(f"Session page written: sessions/{tag}/ ({len(titles)} title(s))")


def read_manifest_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [l for l in path.read_text(encoding="utf-8-sig").splitlines() if l.strip()]


# ── Index / prune ───────────────────────────────────────────────────────────
def reindex(site: Path) -> None:
    sessions_dir = site / "sessions"
    entries = []
    for d in sessions_dir.iterdir() if sessions_dir.exists() else []:
        if not d.is_dir() or d.name == "runs" or not (d / "index.html").exists():
            continue
        meta = d / "session.json"
        if meta.exists():
            s = json.loads(meta.read_text(encoding="utf-8"))
            entries.append({"tag": s["tag"], "created": s.get("created"), "expires": s.get("expires"),
                            "count": len(s.get("titles", [])),
                            "titles": [t["name"] for t in s.get("titles", [])]})
        else:  # sessions built before session.json existed
            entries.append({"tag": d.name, "created": None, "expires": None, "count": None, "titles": []})
    entries.sort(key=lambda e: e["tag"], reverse=True)
    write_json(sessions_dir / "index.json", entries)
    if entries:
        (sessions_dir / "latest.txt").write_text(entries[0]["tag"] + "\n", encoding="utf-8")
    print(f"index.json: {len(entries)} session(s)")


def cmd_prune(args) -> None:
    site = Path(args.site)
    tags = set(args.tags)
    for tag in tags:
        d = site / "sessions" / tag
        if d.is_dir():
            shutil.rmtree(d)
            print(f"removed sessions/{tag}/")
    runs = site / "sessions" / "runs"
    for f in runs.glob("*.json") if runs.exists() else []:
        try:
            if json.loads(f.read_text(encoding="utf-8")).get("tag") in tags:
                f.unlink()
        except ValueError:
            pass
    reindex(site)


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("session")
    s.add_argument("--site", required=True)
    s.add_argument("--artifact", required=True)
    s.add_argument("--tag", required=True)
    s.add_argument("--run-id", required=True)
    s.add_argument("--repo", required=True)
    s.add_argument("--retention-days", type=int, default=0)
    s.set_defaults(func=cmd_session)

    pr = sub.add_parser("prune")
    pr.add_argument("--site", required=True)
    pr.add_argument("--tags", nargs="*", default=[])
    pr.set_defaults(func=cmd_prune)

    r = sub.add_parser("reindex")
    r.add_argument("--site", required=True)
    r.set_defaults(func=lambda a: reindex(Path(a.site)))

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
