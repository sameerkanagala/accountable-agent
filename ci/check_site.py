"""End-to-end check of a running site, from the outside: ask, verify, simulate a change, verify again.

    python ci/check_site.py http://127.0.0.1:8000 [--commit <40-character git sha>]

Uses the standalone verifier only. Everything it does happens in its own throwaway session.
"""
import argparse
import base64
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proofagent"))
from verify import report, verify, verify_rulebook  # noqa: E402  (the file on its own, not the package)

QUESTION = "How much is Boston to Lisbon and can I get a refund on a Saver fare?"


class Site:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, path: str, body: dict | None = None):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode() if body is not None else None,
                                     {"content-type": "application/json", "user-agent": "proof-agent-check"})
        with self.http.open(req, timeout=30) as res:
            return json.loads(res.read())

    def wait(self, seconds: int):
        end = time.time() + seconds
        while True:
            try:
                return self.call("/api/state")
            except (urllib.error.URLError, OSError, ValueError) as e:
                if time.time() > end:
                    raise SystemExit(f"FAIL  {self.url} did not answer within {seconds}s: {e}") from None
                time.sleep(2)


def expect(ok: bool, what: str):
    print(("PASS  " if ok else "FAIL  ") + what)
    if not ok:
        raise SystemExit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--commit", help="fail unless the site is running this commit")
    ap.add_argument("--wait", type=int, default=120)
    a = ap.parse_args()
    site = Site(a.url)
    state = site.wait(a.wait)

    # The two services deploy separately, so the new commit can take a while to appear.
    end = time.time() + a.wait
    while True:
        try:
            out = site.call("/api/ask", {"question": QUESTION, "policy": "hold"})
            running = json.loads(base64.b64decode(out["envelope"]["payload"]))["agent"]["build"].get("commit")
            if not a.commit or running == a.commit or time.time() > end:
                break
        except urllib.error.HTTPError as e:
            if e.code not in (410, 502, 503) or time.time() > end:
                raise
        time.sleep(10)
        site.wait(a.wait)
    trust = site.call("/.well-known/proof-agent-trust.json")
    res = verify(out["envelope"], trust, out["question"], out["salt"])
    print(report(res) + "\n")
    expect(res["verified"] and res["receipt"]["outcome"] == "answered", "an answer from rules and live data verifies")
    if a.commit:
        got = res["receipt"]["agent"]["build"].get("commit")
        expect(got == a.commit, f"the site is running commit {a.commit[:7]} (it reports {str(got)[:7]})")

    docs = [{k: d[k] for k in ("doc", "title", "effective_from", "sections")} | {"version": d["published"]} for d in state["docs"]]
    book = verify_rulebook({"envelope": state["rulebook"]["envelope"], "docs": docs}, trust)
    expect(book["scope"] == "corpus", f"rulebook v{book['version']} matches its signature")

    change = state["changes"][0]
    site.call("/api/change", {"change": change["id"], "option": change["options"][0]["id"]})
    held = verify(site.call("/api/ask", {"question": change["question"], "policy": "hold"})["envelope"], trust)
    expect(held["verified"] and held["receipt"]["withheld_because"] == "index_current", "an answer is held while search is behind")
    fresh = verify(site.call("/api/ask", {"question": change["question"], "policy": "reread"})["envelope"], trust)
    expect(fresh["verified"] and change["options"][0]["text"] in fresh["receipt"]["answer"]["text"], "re-reading answers from the new rule")
    expect(fresh["receipt"]["scope"] == "sandbox", "a simulated change is never marked official")
    try:
        site.call("/api/edit", {"doc": "fare-rules", "section": "refunds", "text": "Anything at all, typed by a visitor."})
        expect(False, "visitors cannot send their own rule text")
    except urllib.error.HTTPError as e:
        expect(e.code in (404, 405), "visitors cannot send their own rule text")


if __name__ == "__main__":
    main()
