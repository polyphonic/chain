"""Merge a single signed Dependabot commit after preflight, subject to production rules."""
import base64
import json
import os
import re
import subprocess


REPO = "polyphonic/chain"
BOT = "dependabot[bot]"
SCOPES = {"": ("devDependencies",), "site/": ("dependencies", "devDependencies"),
          "Tests/host/": ("dependencies", "devDependencies")}


def api(path, *args):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}", *args]))


def read_json(path, sha):
    data = api(f"contents/{path}?ref={sha}")
    return json.loads(base64.b64decode(data["content"]))


def compatible(old, new):
    if not all(isinstance(v, str) and re.fullmatch(r"\d+\.\d+\.\d+", v) for v in (old, new)):
        return False
    a, b = (tuple(map(int, v.split("."))) for v in (old, new))
    return a < b and a[0] == b[0] and (a[0] != 0 or a[1] == b[1])


def routine(prefix, before, after, old_lock, new_lock):
    # Compare the actual pins, including every member of grouped updates.
    expected = before.copy()
    for section in SCOPES[prefix]:
        old, new = before.get(section, {}), after.get(section, {})
        if old.keys() != new.keys():
            return False
        for name in old:
            if old[name] != new[name] and not compatible(old[name], new[name]):
                return False
        if section in before:
            expected[section] = new
    if before == after or expected != after:
        return False
    for path, package in new_lock["packages"].items():
        previous = old_lock["packages"].get(path)
        if not path or previous == package:
            continue
        if not package.get("resolved", "").startswith("https://registry.npmjs.org/"):
            return False
        if previous and previous.get("version") != package.get("version"):
            if not compatible(previous.get("version"), package.get("version")):
                return False
    return True


def eligible(pr, commit, head, base):
    if not (pr["user"]["login"] == BOT and pr["state"] == "open" and not pr["draft"]
            and pr["base"]["ref"] == "production" and pr["base"]["sha"] == base
            and pr["head"]["repo"]["full_name"] == REPO and pr["head"]["sha"] == head
            and pr["head"]["ref"].startswith("dependabot/npm_and_yarn/")
            and pr["commits"] == 1 and pr["changed_files"] == 2
            and commit["sha"] == head and commit["author"]["login"] == BOT
            and commit["committer"]["login"] == "web-flow" and commit["commit"]["verification"]["verified"]
            and [p["sha"] for p in commit["parents"]] == [base]):
        return False
    files = {f["filename"] for f in commit["files"] if f["status"] == "modified"}
    for prefix in SCOPES:
        manifest, lock = prefix + "package.json", prefix + "package-lock.json"
        if files == {manifest, lock}:
            return routine(prefix, read_json(manifest, base), read_json(manifest, head),
                           read_json(lock, base), read_json(lock, head))
    return False


def main():
    head, base = os.environ["TESTED_SHA"], os.environ["GITHUB_SHA"]
    prs = [p for p in api(f"commits/{head}/pulls") if p["state"] == "open" and p["head"]["sha"] == head]
    if len(prs) != 1:
        return
    number = str(int(prs[0]["number"]))
    path = f"pulls/{number}"
    commit = api(f"commits/{head}")
    if not eligible(api(path), commit, head, base):
        print("Outside the automatic update policy. Leave for review.")
        return
    checks = ["gh", "pr", "checks", number, "--repo", REPO]
    subprocess.run([*checks, "--watch", "--interval", "20", "--fail-fast"], check=True)
    results = json.loads(subprocess.check_output([*checks, "--json", "name,state"]))
    passed = {c["name"] for c in results if c["state"] == "SUCCESS"}
    required = {"Chain preflight", "advise"}
    # Only the independent SDK host needs the Swift fixture. Use verified files,
    # not the bot's branch naming convention, to decide which checks must pass.
    if any(f["filename"] == "Tests/host/package.json" for f in commit["files"]):
        required.add("Analyze Swift")
    if not required <= passed or any(
            c["state"] not in ("SUCCESS", "NEUTRAL", "SKIPPED") for c in results):
        return
    pr = api(path)
    if (pr["mergeable_state"] != "clean" or pr["draft"] or pr["base"]["ref"] != "production"
            or pr["base"]["sha"] != base or pr["head"]["sha"] != head):
        return
    # Direct merge pins the head atomically. Never queue approval for a later revision.
    result = api(path + "/merge", "--method", "PUT", "-f", "sha=" + head, "-f", "merge_method=merge")
    if not result["merged"]:
        raise SystemExit("GitHub declined the merge")
    if not re.fullmatch(r"[0-9a-f]{40}", result.get("sha") or ""):
        raise SystemExit("Missing merge SHA for production scanning")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"merged_sha={result['sha']}\n")
    print(f"Merged #{number} at {result['sha']}")


if __name__ == "__main__":
    main()
