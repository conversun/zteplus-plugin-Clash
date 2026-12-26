"""Refresh pinned MetaCubeX domain sets on the build host, never the router."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1] / "src" / "geosite"
REPO = "MetaCubeX/meta-rules-dat"
API = "https://api.github.com/repos/" + REPO
# The CN snapshot is the same full split set used by OpenClash.
SOURCES = {
    "cn": "geo/geosite/cn.mrs",
    "private": "geo/geosite/private.mrs",
    "proxy": "geo-lite/geosite/proxy.mrs",
    "ai": "geo/geosite/category-ai-!cn.mrs",
    "google": "geo/geosite/google.mrs",
    "media": "geo/geosite/category-entertainment.mrs",
    "games": "geo/geosite/category-games-!cn.mrs",
    "dev": "geo/geosite/category-dev.mrs",
    "social": "geo/geosite/category-social-media-!cn.mrs",
    "chat": "geo/geosite/category-communication.mrs",
    "youtube": "geo/geosite/youtube.mrs",
    "copilot": "geo/geosite/github-copilot.mrs",
    "gemini": "geo/geosite/google-gemini.mrs",
}

def fetch(url, limit):
    for attempt in range(3):
        try:
            with urlopen(url, timeout=18) as response:
                data = response.read(limit + 1)
            if 0 < len(data) <= limit:
                return data
            raise ValueError("invalid download size")
        except OSError:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)

def describe(path, data):
    # Refresh runs on the maintainer's machine. Offline checks do not need zstd.
    from compression import zstd
    raw = zstd.ZstdDecompressor()
    payload = raw.decompress(data, max_length=(1536 << 10) + 1)
    if (not raw.eof or raw.unused_data or len(payload) > 1536 << 10
            or len(payload) < 22 or payload[:5] != b"MRS\x01\x00"):
        raise ValueError("invalid domain set: " + path)
    count = int.from_bytes(payload[5:13], "big")
    if not 0 < count <= 500000:
        raise ValueError("invalid record count: " + path)
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(),
            "count": count, "size": len(data), "decoded": len(payload)}

def refresh(ref):
    if not re.fullmatch(r"meta|[0-9a-f]{40}", ref):
        raise ValueError("expected meta or a commit hash")
    info = json.loads(fetch(API + "/commits/" + ref, 2 << 20))
    rev = info["sha"]
    if not re.fullmatch("[0-9a-f]{40}", rev) or (ref != "meta" and ref != rev):
        raise ValueError("invalid upstream revision")
    def tree(sha):
        t = json.loads(fetch(API + "/git/trees/" + sha, 8 << 20))
        if t["truncated"] or t["sha"] != sha:
            raise ValueError("incomplete upstream tree")
        return {item["path"]: item for item in t["tree"]}
    root = tree(info["commit"]["tree"]["sha"])
    def subtree(group):
        return tree(tree(root[group]["sha"])["geosite"]["sha"])
    def download(key):
        path = SOURCES[key]
        group, _, name = path.split("/")
        blob = trees[group][name]
        data = fetch(f"https://raw.githubusercontent.com/{REPO}/{rev}/{path}", 1 << 20)
        digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        if digest != blob["sha"] or len(data) != blob["size"] or not data.startswith(bytes.fromhex("28b52ffd")):
            raise ValueError("blob mismatch: " + key)
        return data
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        groups = ["geo", "geo-lite"]
        trees = dict(zip(groups, pool.map(subtree, groups)))
        files = dict(zip(SOURCES, pool.map(download, SOURCES)))
    if sum(map(len, files.values())) > 1 << 20:
        raise ValueError("snapshot exceeds flash budget")
    lock = {"repo": REPO, "commit": rev, "date": info["commit"]["committer"]["date"], "sets": {}}
    lock["sets"] = {k: describe(SOURCES[k], data) for k, data in files.items()}
    ROOT.mkdir(exist_ok=True)
    for key, data in files.items():
        (ROOT / (key + ".mrs")).write_bytes(data)
    (ROOT / "lock.json").write_bytes((json.dumps(lock, indent=2) + "\n").encode())
    print(rev, lock["date"], sum(map(len, files.values())), "bytes")

def verify():
    lock = json.loads((ROOT / "lock.json").read_bytes())
    if lock["repo"] != REPO or set(lock["sets"]) != set(SOURCES) or {p.stem for p in ROOT.glob("*.mrs")} != set(SOURCES):
        raise ValueError("unexpected rule set")
    total = 0
    for key, path in SOURCES.items():
        data = (ROOT / (key + ".mrs")).read_bytes()
        meta = lock["sets"][key]
        if (meta["path"] != path or meta["sha256"] != hashlib.sha256(data).hexdigest()
                or meta["size"] != len(data) or not 0 < meta["count"] <= 500000
                or not 22 <= meta["decoded"] <= 1536 << 10):
            raise ValueError("snapshot digest mismatch: " + key)
        total += len(data)
    if total > 1 << 20:
        raise ValueError("snapshot exceeds flash budget")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", nargs="?", const="meta", help="fetch meta or a specified commit")
    args = parser.parse_args()
    if args.refresh:
        refresh(args.refresh)
    verify()
