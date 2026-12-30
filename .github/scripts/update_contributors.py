#!/usr/bin/env python3
"""Rewrite the Contributors section of README.md from the GitHub API.

The section sits between these two markers in README.md:

    <!-- CONTRIBUTORS:START -->
    <!-- CONTRIBUTORS:END -->

Contributors are everyone with a commit on the default branch (the
contributors API) plus every author of a merged pull request, so a new
contributor shows up as soon as their pull request merges, even while the
contributors API is still catching up. Bots are left out.

Usage: update_contributors.py [--readme README.md] [--extra LOGIN ...]

Environment: GITHUB_REPOSITORY (owner/name), and GITHUB_TOKEN or GH_TOKEN.
Exits 0 whether or not README.md changed; prints "changed" or "unchanged".
"""

import argparse
import json
import os
import re
import sys
import urllib.request

START = "<!-- CONTRIBUTORS:START -->"
END = "<!-- CONTRIBUTORS:END -->"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
PER_ROW = 7
EXCLUDED = {"dependabot", "github-actions", "renovate"}


def get(path):
    """Return every item of a paginated GitHub API list."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "contributors-readme-updater",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    items, page = [], 1
    sep = "&" if "?" in path else "?"
    while True:
        url = f"{API}/{path}{sep}per_page=100&page={page}"
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers)) as resp:
            if resp.status == 204:
                return items
            batch = json.load(resp)
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def is_bot(user):
    login = user.get("login", "")
    return (
        user.get("type") != "User"
        or login.endswith("[bot]")
        or login.lower() in EXCLUDED
    )


def collect(repo, extra):
    people = {}

    def add(user, count):
        if not user or is_bot(user):
            return
        key = user["login"].lower()
        entry = people.setdefault(key, {"login": user["login"], "count": 0})
        entry["count"] = max(entry["count"], count)

    for user in get(f"repos/{repo}/contributors"):
        add(user, user.get("contributions", 0))

    merged = {}
    for pr in get(f"repos/{repo}/pulls?state=closed"):
        user = pr.get("user")
        if pr.get("merged_at") and user and not is_bot(user):
            merged.setdefault(user["login"].lower(), [user, 0])[1] += 1
    for user, count in merged.values():
        add(user, count)

    for login in extra:
        if login and login.lower() not in people:
            add({"login": login, "type": "User"}, 1)

    return sorted(people.values(), key=lambda p: (-p["count"], p["login"].lower()))


def render(people):
    lines = [START, "<table>"]
    for i in range(0, len(people), PER_ROW):
        lines.append("  <tr>")
        for p in people[i : i + PER_ROW]:
            login = p["login"]
            lines.append(
                '    <td align="center">'
                f'<a href="https://github.com/{login}">'
                f'<img src="https://github.com/{login}.png?size=100" width="80" alt="{login}"/>'
                f"<br/><sub><b>{login}</b></sub></a></td>"
            )
        lines.append("  </tr>")
    lines += ["</table>", END]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--readme", default="README.md")
    parser.add_argument("--extra", nargs="*", default=[], help="logins to make sure are listed")
    args = parser.parse_args()

    repo = os.environ.get("GITHUB_REPOSITORY")
    if not repo:
        sys.exit("GITHUB_REPOSITORY is not set")

    with open(args.readme, encoding="utf-8") as f:
        text = f.read()

    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
    if not pattern.search(text):
        sys.exit(f"{args.readme} has no {START} ... {END} section")

    block = render(collect(repo, args.extra))
    new = pattern.sub(lambda _: block, text, count=1)
    if new == text:
        print("unchanged")
        return
    with open(args.readme, "w", encoding="utf-8", newline="\n") as f:
        f.write(new)
    print("changed")


if __name__ == "__main__":
    main()
