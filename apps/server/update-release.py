#!/usr/bin/env python3
"""Install the newest signed Vault Server release on an opted-in Docker host."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib import error, parse, request

REPOSITORY = "LUKER2DW/Password-manager"
IMAGE = "ghcr.io/luker2dw/vault-server"
PROGRAM = "/usr/local/bin/vault-server"
HEALTH = {"protocol": "vault-sync-v1"}
# The public keys pinned by vault_sync_wire::releases. Keep the rotation in step with the apps.
KEYS = (
    "RWSndgLlUDNC6ypkHYrU6huKvBIjB1NkqPrNZAxeq8lqD5oFT7IiFAAl",
    "RWQYkrqP7jjLhUn84WMsy9J3MR35vNcbUkWTCkss8Lx3G2fnMO9KOKet",
    "RWReLe32tsx24bYUvenBoZVNm003L9xbTNGaaXtyh5kDyZpELASGbiQ2",
    "RWSXK3mZxG4g0UHPMFIxmn8I8dgQY79re11UuU/brRlNNIkGS7O6GyNM",
)
VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


class Redirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.has_header("Authorization") or parse.urlsplit(newurl).scheme != "https":
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run(*args, timeout=120, env=None):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result.stdout.strip()


def fetch(url, limit, headers=None):
    opener = request.build_opener(Redirect())
    req = request.Request(url, headers={"User-Agent": "vault-server-update", **(headers or {})})
    with opener.open(req, timeout=30) as response:
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("a release response exceeded its size limit")
        return data


def latest(scratch):
    api = f"https://api.github.com/repos/{REPOSITORY}"
    release = json.loads(fetch(f"{api}/releases/latest", 2 << 20))
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch("v" + VERSION, tag):
        raise ValueError("the newest release is not a stable version")
    url = f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    manifest = scratch / "manifest.json"
    signature = scratch / "manifest.json.minisig"
    manifest.write_bytes(fetch(f"{url}/{manifest.name}", 1 << 20))
    signature.write_bytes(fetch(f"{url}/{signature.name}", 4096))
    for key in KEYS:
        verified = subprocess.run(
            ("minisign", "-Vm", str(manifest), "-x", str(signature), "-P", key),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
        )
        if verified.returncode == 0:
            break
    else:
        raise ValueError("the release manifest has no trusted signature")
    signed = json.loads(manifest.read_bytes())
    if (
        signed["schema"] != 1 or signed["project"] != "vault" or signed["version"] != tag[1:]
        or not re.fullmatch(r"[0-9a-f]{40}", signed["commit"])
    ):
        raise ValueError("the signed manifest does not identify this release")
    return signed


def verify_image(signed, scratch):
    architecture = {"x86_64": "x64", "aarch64": "arm64"}.get(os.uname().machine)
    if architecture is None:
        raise ValueError("no released Vault Server image for this architecture")
    asset = f"vault-server-linux-{architecture}"
    binaries = [f for f in signed["files"] if f["name"] == asset]
    if len(binaries) != 1 or not re.fullmatch(r"[0-9a-f]{64}", binaries[0]["sha256"]):
        raise ValueError("the signed manifest must name exactly one server binary")
    entry = binaries[0]
    if type(entry["size"]) is not int or not 0 < entry["size"] <= 128 << 20:
        raise ValueError("invalid binary size in the signed manifest")

    scope = parse.urlencode({"service": "ghcr.io", "scope": "repository:luker2dw/vault-server:pull"})
    token = json.loads(fetch("https://ghcr.io/token?" + scope, 16 << 10))["token"]
    media = "application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json"
    index = fetch(
        "https://ghcr.io/v2/luker2dw/vault-server/manifests/" + signed["version"],
        2 << 20, {"Authorization": "Bearer " + token, "Accept": media},
    )
    digest = "sha256:" + hashlib.sha256(index).hexdigest()
    manifest = scratch / "image-index.json"
    manifest.write_bytes(index)
    attestations = json.loads(fetch(
        f"https://api.github.com/repos/{REPOSITORY}/attestations/{digest}", 8 << 20,
    ))["attestations"]
    if not attestations:
        raise ValueError("the published image does not have a build attestation yet")
    bundles = scratch / "attestations.jsonl"
    bundles.write_text("".join(json.dumps(a["bundle"]) + "\n" for a in attestations))
    env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
    env.update(GH_CONFIG_DIR=str(scratch / "gh"), GH_PROMPT_DISABLED="1")
    run(
        "gh", "attestation", "verify", str(manifest), "--bundle", str(bundles),
        "--repo", REPOSITORY, "--signer-workflow", REPOSITORY + "/.github/workflows/release.yml",
        "--source-digest", signed["commit"], env=env,
    )
    ref = f"{IMAGE}@{digest}"
    run("docker", "pull", ref, timeout=240)
    container = run("docker", "create", "--network", "none", ref)
    try:
        binary = scratch / "server"
        run("docker", "cp", f"{container}:{PROGRAM}", str(binary))
        if binary.is_symlink() or not binary.is_file() or binary.stat().st_size != entry["size"]:
            raise ValueError("the server program in the image has the wrong size or file type")
        checksum = hashlib.sha256()
        with binary.open("rb") as file:
            for part in iter(lambda: file.read(1 << 20), b""):
                checksum.update(part)
        if checksum.hexdigest() != entry["sha256"]:
            raise ValueError("the image's program differs from the signed release")
    finally:
        run("docker", "rm", "-v", container)
    return ref


def verify_health(port):
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    url = f"http://127.0.0.1:{port}/v1/health"
    for _ in range(30):
        try:
            with opener.open(url, timeout=3) as response:
                if json.loads(response.read(4096)) == HEALTH:
                    return
        except (ValueError, OSError):
            pass
        time.sleep(2)
    raise RuntimeError("Vault Server did not pass the local health check")


def write_compose(path, text, metadata):
    fd, name = tempfile.mkstemp(prefix=".vault-server-update-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as file:
            os.fchown(file.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(file.fileno(), stat.S_IMODE(metadata.st_mode))
            file.write(text)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def compose_update(path, before, after, service, port):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("the Compose file must be a regular file")
    if path.read_text() != before:
        raise RuntimeError("the Compose file was changed by the operator")
    command = ("docker", "compose", "-f", str(path))
    write_compose(path, after, metadata)
    up = ("up", "-d", "--no-build", "--no-deps", "--pull", "never", service)
    try:
        run(*command, "config", "--quiet")
        run(*command, *up)
        verify_health(port)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as err:
        if path.read_text() != after:
            raise RuntimeError("the operator changed Compose during the update; check it before restoring") from err
        write_compose(path, before, metadata)
        run(*command, *up)
        verify_health(port)
        raise RuntimeError("the candidate failed; the previous image passed its health check") from err


def apply(args, signed, scratch):
    service = args.service
    config = None
    if args.mode == "compose":
        path = Path(args.compose).absolute()
        config = path.read_text()
        containers = run("docker", "compose", "-f", str(path), "ps", "--status", "running", "-q", service)
    else:
        containers = run(
            "docker", "ps", "-q", "--filter", f"label=sentinela.app={args.app}",
            "--filter", f"label=com.docker.compose.service={service}",
        )
    if not re.fullmatch(r"[0-9a-f]{12,64}", containers):
        raise RuntimeError("expected exactly one running Vault Server container")
    label = run("docker", "exec", containers, PROGRAM, "--version")
    match = re.fullmatch("vault-server (" + VERSION + ")", label)
    if not match:
        raise RuntimeError("the current server did not identify its version")
    current = match[1]
    wanted = signed["version"]
    running = run("docker", "inspect", "--format", "{{.Config.Image}}", containers)
    pinned = re.fullmatch(re.escape(IMAGE) + r"@sha256:[0-9a-f]{64}", running)
    version_key = lambda v: tuple(map(int, v.split(".")))
    if version_key(wanted) < version_key(current):
        raise ValueError("the latest published version is older than the running one")
    verify_health(args.port)
    if wanted == current and pinned:
        print(f"Vault Server {current} is current and healthy")
        return
    candidate = verify_image(signed, scratch)
    if args.check:
        print(f"Vault Server {wanted} verified and ready")
        return
    if config is not None:
        allowed = re.escape(IMAGE) + r"(?::latest|@sha256:[0-9a-f]{64})"
        after, count = re.subn(
            r"(?m)^([ \t]+image:[ \t]+)" + allowed + r"[ \t]*$",
            lambda match: match[1] + candidate, config,
        )
        if count != 1:
            raise ValueError("expected exactly one Vault Server image in the Compose file")
        compose_update(path, config, after, service, args.port)
    else:
        run(
            "python3", args.sentinela_helper, args.app, service, candidate,
            f"http://127.0.0.1:{args.port}/v1/health", "--expect-json", json.dumps(HEALTH),
            timeout=900,
        )
    print(f"Vault Server {wanted} installed and healthy")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("compose", "sentinela"), default="compose")
    parser.add_argument("--compose", default="/opt/vault-server/compose.yaml")
    parser.add_argument("--port", type=int, default=8750)
    parser.add_argument("--app", default="vault-server")
    parser.add_argument("--service", default="vault-server")
    parser.add_argument("--sentinela-helper", default="/usr/local/libexec/deploy-service-image.py")
    parser.add_argument("--candidate", action="store_true", help="verify and print the digest without deploying")
    parser.add_argument("--check", action="store_true", help="check the running service without deploying")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="vault-server-update-") as directory:
            scratch = Path(directory)
            signed = latest(scratch)
            if args.candidate:
                print(verify_image(signed, scratch))
            else:
                lock = os.open("/run/lock/vault-server-update.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                with os.fdopen(lock, "w") as handle:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    apply(args, signed, scratch)
    except error.HTTPError as err:
        sys.exit(f"release download returned HTTP {err.code}")
    except (ValueError, OSError, KeyError, RuntimeError, subprocess.TimeoutExpired) as err:
        sys.exit(str(err))


if __name__ == "__main__":
    main()
