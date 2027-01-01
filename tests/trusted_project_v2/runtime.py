"""Use the downstream project's version-pinned real-task workload and loopback model."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "downstream" / "tests"))
from run_opencode_v2_permissions import isolated_env, private_server, LEGACY
from opencode_v2_fixture_task import local_model, run_task


def ready(api):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        plugins = api("/api/plugin")["data"]
        profile = next((p for p in plugins if p.get("id") == "agent-toolchain.trusted-project-v2"), None)
        if profile and profile["state"]["status"] == "active" and api("/api/agent/build")["data"]["id"] == "build":
            return
        time.sleep(0.1)
    raise RuntimeError(f"Profile not active; sources: {[(p.get('id'), p['state']) for p in plugins if p['source']['type'] != 'builtin']}")


def check(api, project, scope):
    session = api("/api/session", {"agent": "build", "location": {"directory": str(project)}})["data"]["id"]
    route = f"/api/session/{session}/permission"
    for action, resources, expected in [
        ("read", ["sample.env"], "deny"), ("shell", ["git reset --hard"], "deny"),
        ("external_directory", ["../elsewhere/*"], "ask"),
        ("shell", ["git status --short", "echo fixture"], "ask"),
        ("grep", ["sample"], "ask"),
    ]:
        result = api(route, {"agent": "build", "action": action, "resources": resources})["data"]
        if result["effect"] != expected:
            raise AssertionError((scope, action, result["effect"], expected))
        if expected == "ask":
            api(f"{route}/{result['id']}/reply", {"decision": "reject"})


def main(binary, version):
    plugin = ROOT / "policy" / "trusted-project-v2"
    compatibility = json.loads((plugin.parent / "trusted-project-v2.compatibility.json").read_text())
    assert version in compatibility["versions"]
    assert sys.platform.replace("win32", "windows") + "-x64" in compatibility["platforms"]
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in plugin.iterdir()} == compatibility["files"]
    with tempfile.TemporaryDirectory() as temp, local_model() as provider:
        root = Path(temp).resolve()
        project = root / "project"
        project.mkdir()
        env = isolated_env(root / "home")
        subprocess.run(["git", "init", "-q"], cwd=project, env=env, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "fixture"], cwd=project, env=env, check=True)
        actual = subprocess.check_output([binary, "--version"], env=env, text=True).strip()
        assert actual.removeprefix("opencode ").removeprefix("v") == version
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode" / "opencode.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps({"plugins": [
            {"package": str(plugin), "options": {"root": str(project), "agent": "build"}}]})
        for stage, baseline in [("clean", {}), ("legacy", json.loads(LEGACY.read_bytes()))]:
            (project / "sample.txt").write_text("sample\n", encoding="utf-8")
            config.write_text(json.dumps({**baseline, "provider": provider}), encoding="utf-8")
            with private_server(binary, project, env) as api:
                ready(api)
                check(api, project, stage)
                run_task(api, project, "candidate")

        from revision_trial import baseline as revision_baseline
        revision_baseline(binary, version, plugin, provider, ready)

        if version == "2.4.6":
            from observe_save import exercise, sample
            from branch_trial import exercise_branch
            from structured_status import exercise_status
            from structured_revision import exercise_revisions
            from revision_trial import shipped_preview
            if sys.platform == "win32":
                from reading_trial import exercise_reading
                exercise_reading(binary, provider)
            shipped_preview(binary, provider, ready)
            exercise_revisions(binary, plugin, provider, ready, plain=True)
            exercise_revisions(binary, plugin, provider, ready)
            exercise_revisions(binary, plugin, provider, ready, plain=True, route=True)
            exercise_status(binary, plugin, provider, ready)
            exercise(binary, project, env, config, provider, ready)
            exercise_branch(binary, plugin, provider, ready, sample)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    main(args.binary.resolve(strict=True), args.version)
