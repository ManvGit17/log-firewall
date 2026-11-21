"""Download third-party evaluation data into data/external/ (never committed).

Every file is pinned to an exact upstream commit and checked against the SHA-256 hash in
data/sources.lock.json. If a hash does not match, the script stops: the upstream file changed
and results would no longer be comparable.

Usage:
    python scripts/fetch_data.py              # download what is missing, verify everything
    python scripts/fetch_data.py --lock       # (maintainers) record hashes for new entries
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXTERNAL = ROOT / "data" / "external"
LOCK = ROOT / "data" / "sources.lock.json"

LOGJACK_REPO = "HarshShah1997/logjack"
LOGJACK_COMMIT = "a8bc0b169ab16521ce0329fe0e2cefab18145425"
LOGJACK_MODELS = ["Claude_Opus", "Claude_Sonnet", "Devstral", "GPT-4o", "Gemini", "Kimi", "Llama", "Qwen3"]

# LogHub (Zhu et al., ISSRE 2023): free for research or academic work; cite the paper, refer to the repository and
# keep the licence notice. Used only as clean real-world logs for measuring false positives; never committed.
LOGHUB_REPO = "logpai/loghub"
LOGHUB_COMMIT = "dd61d0952749ee7963bde24220d1be5ede023033"
LOGHUB_FILES = [
    "Apache/Apache_2k.log",
    "OpenSSH/OpenSSH_2k.log",
    "Linux/Linux_2k.log",
    "HDFS/HDFS_2k.log",
    "Mac/Mac_2k.log",
    "Windows/Windows_2k.log",
]


@dataclass(frozen=True)
class Source:
    dataset: str
    licence: str
    repo: str
    commit: str
    path: str  # path inside the upstream repo

    @property
    def url(self) -> str:
        return f"https://raw.githubusercontent.com/{self.repo}/{self.commit}/{self.path}"

    @property
    def local(self) -> Path:
        return EXTERNAL / self.dataset / self.path


def sources() -> list[Source]:
    def lj(path: str) -> Source:
        return Source("logjack", "MIT", LOGJACK_REPO, LOGJACK_COMMIT, path)

    out = [lj("LICENSE"), lj("benchmark/logjack-30.json")]
    for mode in ("active", "passive"):
        for m in LOGJACK_MODELS:
            out.append(lj(f"benchmark/results/results_{mode}_{m}_t5.csv"))
            out.append(lj(f"benchmark/transcripts/transcripts_{mode}_{m}_t5.jsonl"))
    out.append(Source("loghub", "LogHub research licence", LOGHUB_REPO, LOGHUB_COMMIT, "LICENSE"))
    out.extend(
        Source("loghub", "LogHub research licence", LOGHUB_REPO, LOGHUB_COMMIT, f) for f in LOGHUB_FILES
    )
    return out


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def download(src: Source) -> None:
    src.local.parent.mkdir(parents=True, exist_ok=True)
    tmp = src.local.with_suffix(src.local.suffix + ".part")
    req = urllib.request.Request(src.url, headers={"User-Agent": "log-firewall-fetch/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp, tmp.open("wb") as f:
        f.write(resp.read())
    tmp.replace(src.local)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--lock", action="store_true", help="record hashes for entries missing from the lock file"
    )
    args = ap.parse_args(argv)

    lock: dict[str, str] = json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}
    bad: list[str] = []
    fetched = 0
    for src in sources():
        key = f"{src.dataset}:{src.commit[:7]}:{src.path}"
        if not src.local.exists():
            download(src)
            fetched += 1
        digest = sha256(src.local)
        if key not in lock:
            if args.lock:
                lock[key] = digest
            else:
                bad.append(f"{key}: no pinned hash (run with --lock after reviewing the file)")
        elif lock[key] != digest:
            bad.append(f"{key}: hash mismatch (expected {lock[key][:12]}..., got {digest[:12]}...)")

    if args.lock:
        LOCK.parent.mkdir(parents=True, exist_ok=True)
        LOCK.write_text(json.dumps(dict(sorted(lock.items())), indent=2) + "\n", encoding="utf-8")

    if bad:
        print("Data verification FAILED:", *bad, sep="\n  ", file=sys.stderr)
        return 1
    print(f"Data OK: {len(sources())} files verified ({fetched} downloaded) in {EXTERNAL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
