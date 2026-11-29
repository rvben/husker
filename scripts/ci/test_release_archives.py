"""Exercise the release workflow's archive producer and upload file selection."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def expand(value, context):
    return re.sub(r"\$\{\{ ([^{}]+) \}\}", lambda match: context[match[1]], value)


def check_target(work, target, package, upload):
    archive = f"husker-v1.2.3-{target}.tar.gz"
    stale = f"husker-v1.2.2-{target}.tar.gz"
    for filename in (stale, stale + ".sha256"):
        (work / filename).touch()
    binary = work / "target" / target / "release" / "husker"
    binary.parent.mkdir(parents=True)
    shutil.copy("/usr/bin/true", binary)

    # The platform binary is a fixture. On macOS, packaging signs its private copy.
    runner_os = "macOS" if sys.platform == "darwin" and target.endswith("-darwin") else "Linux"
    context = {"matrix.target": target, "runner.os": runner_os}
    outputs = work / "outputs"
    outputs.write_text("")
    env = {
        **os.environ,
        "CARGO_TARGET_DIR": str(work / "target"),
        "GITHUB_OUTPUT": str(outputs),
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_RUN_ID": "42",
        "RUNNER_OS": runner_os,
        "RUNNER_TEMP": str(work),
        **{key: expand(value, context) for key, value in package.get("env", {}).items()},
    }
    subprocess.run(
        ["bash", "-eo", "pipefail", "-c", expand(package["run"], context)],
        cwd=work,
        env=env,
        check=True,
    )
    for line in outputs.read_text().splitlines():
        key, value = line.split("=", 1)
        context[f"steps.{package['id']}.outputs.{key}"] = value
    selected = set()
    for pattern in expand(upload["with"]["path"], context).splitlines():
        selected.update(p.relative_to(work).as_posix() for p in work.glob(pattern))
    expected = {archive, archive + ".sha256"}
    if selected != expected:
        raise AssertionError(
            f"{target}: expected {sorted(expected)}, upload selected {sorted(selected)}"
        )
    with tarfile.open(work / archive) as bundle:
        names = {name.removeprefix("./") for name in bundle.getnames()}
        assert "husker" in names
        assert ("husker.entitlements" in names) == target.endswith("-darwin")
    digest = hashlib.sha256((work / archive).read_bytes()).hexdigest()
    assert (work / (archive + ".sha256")).read_text().split() == [digest, archive]
    print(f"{target}: {', '.join(sorted(selected))}")


def main():
    build = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]["build"]
    steps = {step.get("name"): step for step in build["steps"]}
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
        for path in ("Makefile", "scripts", "husker.entitlements"):
            (work / path).symlink_to(ROOT / path)
        for entry in build["strategy"]["matrix"]["include"]:
            if entry["target"].endswith("-darwin") and sys.platform != "darwin":
                continue  # These targets require Apple's codesign.
            check_target(
                work,
                entry["target"],
                steps["Create release archive"],
                steps["Upload release archives"],
            )


if __name__ == "__main__":
    main()
