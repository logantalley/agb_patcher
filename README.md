# agb_patcher

Patches GBA Virtual Console CIAs for the 3DS: the NSUI-compatible sleep patch (`tools/nsui_patch.py`)
plus the `agb_edit` gamma/LCD preset. Then it serves the results as QR codes for FBI's Remote Install.

## How it works

```
launcher page ──POST /trigger──▶ Cloudflare Worker ──dispatch──▶ patch-agb-cias.yml
   (gh-pages)  ◀─/status?run_id─┘                                 │
       │                                                          ├─ patch job (Windows): download, patch,
       │ polls sessions/runs/<run_id>.json                        │   publish a GitHub Release
       └────────────── redirect ──▶ sessions/<tag>/ ◀─────────────┴─ pages job: QR codes + session page
                                                                       pushed to gh-pages
```

| Path | What it is |
| --- | --- |
| `.github/workflows/patch-agb-cias.yml` | Main workflow, run from the launcher page or by hand |
| `.github/workflows/cleanup-releases.yml` | Daily: deletes releases and session pages older than the retention period |
| `.github/workflows/dumper.yml` | Dumps the raw `.gba` out of CIAs, with no patching |
| `.github/scripts/pages.py` | Builds session pages, `sessions/index.json` and the run → session map |
| `site/index.html` | Launcher page. **Edit it here.** Each run copies it to gh-pages |
| `tools/` | Sleep patch and verification scripts |
| `src/agb_edit/` | `agb_edit` source, built on each run, plus ctrtool, 3dstool and makerom |

The `gh-pages` branch is generated output only, so don't edit it by hand.

## Settings

| Repository variable | Default | Meaning |
| --- | --- | --- |
| `CIA_RETENTION_DAYS` | `30` | Days a release (and its QR codes) stays up. `0` keeps them forever. |

Set it under **Settings → Secrets and variables → Actions → Variables**. To preview what the cleanup
would delete, run **Expire old releases** by hand: it starts in dry-run mode.

## Running without the launcher page

**Actions → GBA Batch Patcher → Run workflow**, then paste URLs, one per line. You can also commit
`.cia` files to `input/`. The job summary links to the session page when it finishes.
