"""Percy snapshots of the screens that matter. Run through Percy:

    npx percy exec -- python ci/visual.py http://127.0.0.1:8000

Anything that differs on every run (hashes, prices, times, versions) is masked first, so a
visual difference means the design changed.
"""
import contextlib
import io
import os
import sys

from percy import percy_snapshot
from playwright.sync_api import Page, sync_playwright

REFUND = "Can I get a refund on a Classic fare?"
MIXED = "How much is Boston to Lisbon and can I get a refund on a Saver fare?"

MASK = r"""() => {
  const today = new Date().toISOString().slice(0, 10);
  const longToday = new Date(today + 'T00:00:00Z').toLocaleDateString(undefined, { dateStyle: 'long', timeZone: 'UTC' });
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    let t = n.nodeValue;
    t = t.replace(/\b[0-9a-f]{40,64}\b/g, m => '0'.repeat(m.length)).replace(/\b(?=[0-9a-f]*\d)[0-9a-f]{10}\b/g, '0000000000')
      .replace(/Git commit [0-9a-f]{7}/g, 'Git commit 0000000').replace(/\d+(\.\d+)?s old/g, '0.0s old').replace(/\d+(\.\d+)? seconds (old|before)/g, '0.0 seconds $2')
      .replace(/(build|Build) \d+\.\d+\.\d+/g, '$1 0.0.0').replace(/\d{1,2}:\d{2}:\d{2}( [AP]M)?/g, '00:00:00').replaceAll(today, '2026-01-01').replaceAll(longToday, 'January 1, 2026');
    if (/right now: Saver \$/.test(t)) t = t.replace(/\$\d+/g, '$000');
    if (t !== n.nodeValue) n.nodeValue = t;
  }
}"""
# Percy re-renders without scripts, so a dialog needs to be told where to sit.
CSS = ".bar i{width:40%!important} #sheet[open]{position:fixed;inset:24px 0 auto;margin:0 auto;box-shadow:0 0 0 100vmax rgb(20 37 61/.55);z-index:9}"


def snap(page: Page, name: str):
    page.wait_for_timeout(300)
    page.evaluate(MASK)
    size = page.viewport_size
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        percy_snapshot(page, name, widths=[size["width"]], minHeight=size["height"], percyCSS=CSS)
    print("snapshot:", name, said.getvalue().strip())
    # The SDK never raises: it prints a line and carries on. With a token set, a missing snapshot is a failure.
    if os.environ.get("PERCY_TOKEN") and ("not running" in said.getvalue() or "Could not take" in said.getvalue()):
        raise SystemExit(f"Percy did not accept the snapshot {name!r}.")


def ask(page: Page, question: str, policy: str = "hold"):
    page.check(f"[value={policy}]")
    page.fill("#q", question)
    count = page.locator(".ticket").count()
    page.click("#ask .primary")
    page.wait_for_selector(f".ticket:nth-child({count + 1})")


def main(url: str):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        errors = []

        def visit(width: int, height: int) -> Page:
            page = browser.new_context(viewport={"width": width, "height": height}, bypass_csp=True, locale="en-US",
                                       timezone_id="UTC", reduced_motion="reduce").new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(url)
            page.wait_for_selector("#book .good")
            return page

        for label, size in (("desktop", (1280, 1000)), ("phone", (390, 844))):
            page = visit(*size)
            snap(page, f"Home, {label}")
            ask(page, MIXED)
            snap(page, f"Answer and lineage, {label}")
            page.click("text=Expand all")
            snap(page, f"Lineage expanded, {label}")
            for title in ("How it works", "About"):
                page.click(f"nav >> text={title}")
                page.wait_for_selector(f".view h2:text-is('{title}')")
                snap(page, f"{title}, {label}")

        page = visit(1280, 1000)
        page.click("text=Change to $45")
        snap(page, "Rule change preview")
        page.click("text=Publish this change")
        page.wait_for_selector("#lag:not([hidden])")
        ask(page, REFUND)
        snap(page, "Answer held while search is behind")
        ask(page, REFUND, "serve")
        snap(page, "Outdated answer")
        page.locator(".ticket").first.locator("text=Try to alter it").click()
        area = page.locator(".ticket").first.locator("textarea")
        area.fill(area.input_value().replace("$90", "$10"))
        page.wait_for_selector(".broken")
        snap(page, "Altered answer")

        page = visit(1280, 1000)
        ask(page, "Do you fly to Mars?")
        snap(page, "No source found")
        page.click("#piinote button")
        page.wait_for_selector("#sheet[open]")
        snap(page, "PII redactor page")
        page.click(".sheetbar >> text=Close")
        page.click("#book >> text=Open rulebook")
        page.wait_for_selector("#sheet[open]")
        snap(page, "Rulebook page")
        page.click(".toc >> text=Fare rules")
        page.wait_for_selector(".page h2:text-is('Fare rules')")
        snap(page, "Policy document page")
        browser.close()
    if errors:
        raise SystemExit("The page raised errors:\n" + "\n".join(errors))


if __name__ == "__main__":
    main(sys.argv[1])
