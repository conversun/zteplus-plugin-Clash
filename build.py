"""Build a local package or a verified, locally signed LanRoute release."""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
HOST = Path(os.environ.get("ZTEPLUS_SOURCE", ROOT.parent / "zteplus")).resolve()
OUT = ROOT / "dist"
PUBLIC = ROOT / "lanroute.pub"
PAYLOAD = (
    "manifest.json", "bin/run.sh", "assets/icon.svg", "assets/index.html",
    "assets/style.css", "assets/app.js",
)


def run(*args, **kw):
    return subprocess.run([str(v) for v in args], check=True, **kw)


def verify(pkg, *extra):
    run(sys.executable, "-I", HOST / "tools/verify_rpkg.py", "--in", pkg, *extra)


def build(tmp, key):
    run(sys.executable, "-I", ROOT / "sync_rules.py")
    pkg = tmp / "package"
    for name in PAYLOAD:
        src = ROOT / "package" / name
        dst = pkg / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
    manifest = json.loads((pkg / "manifest.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    if ("v" + version) not in (pkg / "assets/index.html").read_text(encoding="utf-8"):
        raise ValueError("UI version differs from manifest")
    exe = tmp / ("rpkg.exe" if os.name == "nt" else "rpkg")
    run("go", "build", "-mod=readonly", "-trimpath", "-o", exe, "./cmd/rpkg",
        cwd=HOST / "src/zteplus")
    run("go", "test", "-mod=readonly", "-count=1", "./...")
    env = dict(os.environ, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0")
    run("go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath",
        "-ldflags=-s -w", "-o", tmp / "lanroute", ".", env=env)
    binary = (tmp / "lanroute").read_bytes()
    if binary[:6] != b"\x7fELF\2\1" or binary[18:20] != b"\xb7\0":
        raise ValueError("Expected Linux ARM64 ELF")
    data = lzma.compress(binary, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
                         filters=[dict(id=lzma.FILTER_LZMA2, dict_size=2**21, preset=7)])
    if lzma.decompress(data) != binary:
        raise ValueError("XZ round trip failed")
    # Pin the decompressed executable inside the signed launcher.
    launcher = pkg / "bin/run.sh"
    token = b"@ELF_SHA256@"
    script = launcher.read_bytes()
    if script.count(token) != 1:
        raise ValueError("Missing ELF digest placeholder")
    launcher.write_bytes(script.replace(token, hashlib.sha256(binary).hexdigest().encode("ascii")))
    (pkg / "bin/lanroute.xz").write_bytes(data)
    print("ELF bytes", len(binary), "compressed", len(data))
    run(exe, "lint", "-dir", pkg)
    target = tmp / "lanroute-arm64.rpkg"
    sign = ["-key", key] if key else []
    pub = ["-pub", PUBLIC] if key else []
    run(exe, "pack", "-format", "tar", "-dir", pkg, "-out", target, *sign)
    run(exe, "verify", "-in", target, *pub)
    verify(target, *(["--pub", PUBLIC] if key else []))
    if target.stat().st_size > 15577088:
        raise ValueError("Package exceeds target budget")
    for previous in ("0.1.1", "0.2.0", "0.3.0"):
        old = OUT / f"lanroute-{previous}-arm64.rpkg"
        if old.exists():
            # These pre-public local packages had no signing key.
            verify(target, "--current", old)

    # If the previous official package is available, also verify continuity
    # of the publisher and a strictly increasing revision before replacing it.
    previous = OUT / "lanroute-0.3.1" / target.name
    if key and previous.is_file():
        verify(target, "--pub", PUBLIC, "--current", previous)

    dest = OUT / ("release" if key else "unsigned")
    dest.mkdir(parents=True, exist_ok=True)
    release = dest / target.name
    shutil.copyfile(target, release)
    files = [release]
    if key:
        files.append(dest / PUBLIC.name)
        shutil.copyfile(PUBLIC, files[-1])
    sums = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files)
    (dest / "SHA256SUMS.txt").write_bytes(sums.encode("ascii"))
    print(dest.name, version, target.stat().st_size, sums)
    return version


def archive(version):
    paths = [Path(name) for name in (
        "README.md", "LICENSE", "THIRD_PARTY_NOTICES.txt", "build.py", "go.mod",
        "go.sum", "smoke.cjs", "lanroute.pub", ".gitignore", ".gitattributes",
        ".github/workflows/build.yml", "CHANGELOG.md", "REVIEW.md", "MAINTENANCE.md", "AGENTS.md",
    )]
    paths.extend([Path("sync_rules.py"), Path("geosite/lock.json"), Path("geosite/README.md")])
    paths.extend(Path("geosite").glob("*.mrs"))
    paths.extend(Path(".").glob("*.go"))
    paths.extend(Path("package") / name for name in PAYLOAD)
    paths.extend(Path("docs") / name for name in ("preview.png", "strategy.png", "nodes.png", "mobile.png", "rules.png", "logs.png"))
    with zipfile.ZipFile(OUT / f"lanroute-{version}-source.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(paths):
            z.write(f, "zteplus-plugin-Clash/" + f.as_posix())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--key", type=Path, help="Local RPKG signing key outside this repo")
    parser.add_argument("--source-zip", action="store_true")
    args = parser.parse_args()
    signing = args.key.resolve(strict=True) if args.key else None
    if signing and signing.is_relative_to(ROOT):
        parser.error("Keep the signing key outside the repository")
    os.chdir(ROOT)
    with tempfile.TemporaryDirectory() as work:
        ver = build(Path(work), signing)
    if args.source_zip:
        archive(ver)
