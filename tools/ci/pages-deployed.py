#!/usr/bin/env python3
"""Prints the commit Pages last deployed from main, as judged by pages.yml.

Every CI run approves vendor-manifest listings only from this commit's
history (README, D-S01-1, D-S01-7, D-S01-10).  It is the head commit of the
newest successful run of `.github/workflows/pages.yml` on main, and only when
a successful `github-pages` deployment exists for that same commit:

1. `GET /repos/{owner}/{repo}/actions/workflows/pages.yml/runs?branch=main
   &status=success`: runs of pages.yml alone, so a deployment that another
   job (one naming `environment: github-pages`) or a REST call created never
   counts.  A run counts when its event is `push` or `workflow_dispatch`,
   its head_branch is exactly `main` or `refs/heads/main`, its status
   `completed`, its conclusion `success`, and its head_sha 40 hex digits.
   pages.yml runs on a push to main only, and its deploy job only on
   refs/heads/main; a manual run on a tag named `main` also reports
   head_branch `main` but deploys nothing, which step 2 catches.
2. `GET /repos/{owner}/{repo}/deployments?environment=github-pages&sha=<sha>`
   and `GET .../deployments/{id}/statuses`: a deployment of that sha to
   github-pages from ref `main` (or `refs/heads/main`) with a `success`
   status.  The newest deployment's success is its latest status; GitHub
   keeps earlier statuses of a deployment for 90 days only, so an older
   deployment may no longer show one.

The newest MAX_CANDIDATES distinct commits are tried in turn, newest first
(any of them passed the whole Pages build, so any is sound; the newest
approves the most).  At most MAX_CALLS requests are made: MAX_RUN_PAGES pages
of runs, then per candidate one page of deployments and one page of statuses
for each of its newest MAX_DEPLOYMENTS deployments.  None verified prints
nothing, and nothing is approved.

BOOTSTRAP is for recovery only (README, "Pages lockout"): when the lookup
finds nothing, the full name of a commit on main to approve from instead.  It
is set in one reviewed commit on main and cleared in the next.  Both
workflows run this file as checked out from main, so a branch or a pull
request cannot set it for itself.

Reads GITHUB_API_URL, GITHUB_REPOSITORY and GH_TOKEN (a token with
`actions: read` and `deployments: read`) from the environment.  Exits
non-zero, printing nothing, when the API cannot be read, answers with
something other than the documented JSON shapes, or would need more than
MAX_CALLS requests, so the step fails instead of approving silently.

    python3 tools/ci/pages-deployed.py
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
import urllib.request

# Recovery only; see the docstring and README "Pages lockout".  Empty unless a
# reviewed commit on main sets it, and cleared again by the next one.
BOOTSTRAP = ""

WORKFLOW = "pages.yml"
ENVIRONMENT = "github-pages"
MAIN_BRANCHES = ("main", "refs/heads/main")
EVENTS = ("push", "workflow_dispatch")
PER_PAGE = 100
MAX_RUN_PAGES = 3
MAX_CANDIDATES = 5
MAX_DEPLOYMENTS = 3
MAX_CALLS = MAX_RUN_PAGES + MAX_CANDIDATES * (1 + MAX_DEPLOYMENTS)
SHA = re.compile("[0-9a-f]{40}")


class ApiError(Exception):
    pass


class Api:
    def __init__(self) -> None:
        self.base = f"{os.environ['GITHUB_API_URL'].rstrip('/')}/repos/{os.environ['GITHUB_REPOSITORY']}"
        self.token = os.environ["GH_TOKEN"]
        self.calls = 0

    def get(self, path: str, query: dict):
        self.calls += 1
        if self.calls > MAX_CALLS:
            raise ApiError(f"more than {MAX_CALLS} API requests")
        request = urllib.request.Request(
            f"{self.base}/{path}?{urllib.parse.urlencode(query)}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)


def _list(value, what: str) -> list:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ApiError(f"{what}: not a list of objects")
    return value


def candidates(api: Api) -> list:
    """Head commits of successful pages.yml runs on main, newest first."""
    runs = []
    for page in range(1, MAX_RUN_PAGES + 1):
        body = api.get(
            f"actions/workflows/{WORKFLOW}/runs",
            {"branch": "main", "status": "success", "exclude_pull_requests": "true", "per_page": PER_PAGE, "page": page},
        )
        if not isinstance(body, dict):
            raise ApiError("workflow runs: not an object")
        listed = _list(body.get("workflow_runs"), "workflow_runs")
        runs.extend(
            run
            for run in listed
            if run.get("event") in EVENTS
            and run.get("head_branch") in MAIN_BRANCHES
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and isinstance(run.get("head_sha"), str)
            and SHA.fullmatch(run["head_sha"])
            and isinstance(run.get("id"), int)
        )
        if runs or len(listed) < PER_PAGE:
            break
    runs.sort(key=lambda run: (str(run.get("created_at") or ""), run["id"]), reverse=True)
    return list(dict.fromkeys(run["head_sha"] for run in runs))[:MAX_CANDIDATES]


def deployed(api: Api, sha: str) -> bool:
    """A successful github-pages deployment of sha from main."""
    deployments = _list(
        api.get("deployments", {"environment": ENVIRONMENT, "sha": sha, "per_page": PER_PAGE, "page": 1}),
        "deployments",
    )
    matching = [
        deployment
        for deployment in deployments
        if deployment.get("sha") == sha
        and deployment.get("environment") == ENVIRONMENT
        and deployment.get("ref") in MAIN_BRANCHES
        and isinstance(deployment.get("id"), int)
    ]
    matching.sort(key=lambda deployment: deployment["id"], reverse=True)
    for deployment in matching[:MAX_DEPLOYMENTS]:
        statuses = _list(
            api.get(f"deployments/{deployment['id']}/statuses", {"per_page": PER_PAGE, "page": 1}),
            "deployment statuses",
        )
        if any(status.get("state") == "success" for status in statuses):
            return True
    return False


def latest_deployed(api: Api) -> str | None:
    for sha in candidates(api):
        if deployed(api, sha):
            return sha
        print(f"pages-deployed: no successful {ENVIRONMENT} deployment of {sha} from main; trying an older run", file=sys.stderr)
    return None


def main() -> int:
    try:
        sha = latest_deployed(Api())
    except (ApiError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"pages-deployed: {error}; nothing approved", file=sys.stderr)
        return 2
    if sha:
        if BOOTSTRAP:
            print("pages-deployed: BOOTSTRAP is set but Pages has a deployment; clear it", file=sys.stderr)
        print(sha)
    elif BOOTSTRAP:
        if not SHA.fullmatch(BOOTSTRAP):
            print("pages-deployed: BOOTSTRAP is not a full commit name; nothing approved", file=sys.stderr)
            return 2
        print(f"pages-deployed: no deployment found; approving from BOOTSTRAP {BOOTSTRAP} (recovery)", file=sys.stderr)
        print(BOOTSTRAP)
    return 0


if __name__ == "__main__":
    sys.exit(main())
