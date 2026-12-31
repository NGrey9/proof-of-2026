#!/usr/bin/env python3
"""
ProofOf2026 — Headless Chromium Playwright Live QA & Screenshot Verifier
Verifies HTTP 200, 0 console errors/warnings, 0 page errors, 0 HTTP >= 400,
0 CSP violations, 0px horizontal overflow across 1440x900 and 390x844,
live Solana Devnet getTransaction verification badge, interactive constellation
Merkle inclusion proof, custom milestone recomputation, and poster rendering.
"""

import argparse
import functools
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def start_local_server(docs_dir: Path):
    handler = functools.partial(QuietHandler, directory=str(docs_dir))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, f"http://127.0.0.1:{port}/index.html"


def audit_url(url: str, screenshot_path: Path | None, cover_copy_path: Path | None):
    console_errors = []
    console_warnings = []
    page_errors = []
    failed_http = []
    csp_violations = []

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=True)
        except Exception:
            browser = p.chromium.launch(headless=True, channel="chrome")
        context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page = context.new_page()

        page.add_init_script(
            """
            window.__cspViolations = [];
            document.addEventListener('securitypolicyviolation', (e) => {
              window.__cspViolations.push({
                directive: e.violatedDirective,
                blockedURI: e.blockedURI
              });
            });
            """
        )

        def on_console(msg):
            if msg.type == "error":
                console_errors.append(msg.text)
            elif msg.type == "warning":
                console_warnings.append(msg.text)

        page.on("console", on_console)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on(
            "response",
            lambda res: failed_http.append({"url": res.url, "status": res.status})
            if res.status >= 400
            else None,
        )

        resp = page.goto(url, wait_until="networkidle", timeout=30000)
        http_status = resp.status if resp else 0
        if http_status != 200:
            raise AssertionError(f"Expected HTTP 200, got {http_status} for {url}")

        # Wait for live Solana Devnet verification to reach verified green state
        page.wait_for_function(
            """() => {
              const badge = document.getElementById('verify-badge');
              return badge && badge.classList.contains('is-verified');
            }""",
            timeout=25000,
        )

        # Also wait for unsigned Solana wire Base64 to populate
        page.wait_for_function(
            """() => {
              const el = document.getElementById('wire-base64');
              return el && el.textContent && el.textContent.trim().length > 100;
            }""",
            timeout=15000,
        )

        headline = page.locator("#verify-headline").inner_text()
        nav_pill = page.locator("#nav-verify-text").inner_text()
        local_root = page.locator("#meta-local-root").inner_text().strip()
        chain_memo = page.locator("#meta-chain-memo").inner_text().strip()
        wire_b64_len = len(page.locator("#wire-base64").inner_text().strip())

        if "ON-CHAIN MERKLE MATCH VERIFIED AT SLOT #" not in headline:
            raise AssertionError(f"Unexpected verification headline: {headline}")
        if local_root not in chain_memo:
            raise AssertionError("On-chain SPL Memo does not contain local Merkle root")

        # Check desktop 1440x900 horizontal overflow (both documentElement AND body)
        desktop_overflow = page.evaluate(
            """() => Math.max(
              0,
              document.documentElement.scrollWidth - document.documentElement.clientWidth,
              document.body.scrollWidth - window.innerWidth
            )"""
        )

        # Capture crisp desktop screenshot while in verified NGrey9 Devnet state
        if screenshot_path:
            screenshot_path.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(screenshot_path), full_page=False)
            if cover_copy_path:
                cover_copy_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(screenshot_path, cover_copy_path)

        # Interactive Check 1: Click 3rd constellation star node & verify Merkle inclusion proof
        star_nodes = page.locator("#constellation-svg .star-node")
        star_count = star_nodes.count()
        if star_count < 12:
            raise AssertionError(f"Expected >= 12 constellation star nodes, found {star_count}")
        star_nodes.nth(2).click()
        insp_title = page.locator("#insp-title").inner_text().strip()
        insp_badge = page.locator("#insp-proof-badge").inner_text().strip()
        if insp_badge != "INCLUSION VERIFIED":
            raise AssertionError(f"Expected INCLUSION VERIFIED badge, got {insp_badge}")

        # Interactive Check 2: Add a custom milestone -> Merkle root changes -> Restore NGrey9 returns verified state
        page.fill("#ms-title", "Playwright QA Milestone")
        page.fill("#ms-summary", "Verifies live Web Crypto SHA-256 Merkle recomputation.")
        page.click("#milestone-form button[type='submit']")
        page.wait_for_function(
            f"() => document.getElementById('meta-local-root').textContent.trim() !== '{local_root}'",
            timeout=10000,
        )
        custom_root = page.locator("#meta-local-root").inner_text().strip()
        page.click("#btn-restore-ngrey9")
        page.wait_for_function(
            f"() => document.getElementById('meta-local-root').textContent.trim() === '{local_root}' && document.getElementById('verify-badge').classList.contains('is-verified')",
            timeout=25000,
        )

        # Check poster SVG rendered cleanly
        poster_box = page.locator("#poster-preview svg").bounding_box()
        if not poster_box or poster_box["width"] < 300 or poster_box["height"] < 150:
            raise AssertionError(f"Poster SVG did not render properly: {poster_box}")

        # Check mobile 390x844 horizontal overflow (documentElement, body, AND all visible elements)
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(200)
        mobile_audit = page.evaluate(
            """() => {
              const docOverflow = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
              const bodyOverflow = Math.max(0, document.body.scrollWidth - window.innerWidth);
              const offenders = [];
              for (const el of document.querySelectorAll('body *')) {
                if (el.closest('.table-wrap, .wire-pre, .skip-link, svg')) continue;
                const rect = el.getBoundingClientRect();
                if (rect.width > 0 && rect.height > 0 && rect.right > 390.5) {
                  offenders.push({ tag: el.tagName, id: el.id, cls: String(el.className || ''), right: Math.round(rect.right) });
                }
              }
              return { docOverflow, bodyOverflow, maxOverflow: Math.max(docOverflow, bodyOverflow), offenders: offenders.slice(0, 10) };
            }"""
        )
        mobile_overflow = mobile_audit["maxOverflow"]

        csp_violations = page.evaluate("() => window.__cspViolations || []")
        browser.close()

    report = {
        "url": url,
        "http_status": http_status,
        "verify_headline": headline,
        "nav_pill": nav_pill,
        "local_root": local_root,
        "custom_root_changed": custom_root != local_root,
        "star_count": star_count,
        "selected_node_title": insp_title,
        "inclusion_badge": insp_badge,
        "wire_base64_length": wire_b64_len,
        "desktop_1440_overflow_px": desktop_overflow,
        "mobile_390_overflow_px": mobile_overflow,
        "mobile_390_body_scroll_overflow_px": mobile_audit["bodyOverflow"],
        "mobile_390_offenders": mobile_audit["offenders"],
        "console_errors": console_errors,
        "console_warnings": console_warnings,
        "page_errors": page_errors,
        "failed_http": failed_http,
        "csp_violations": csp_violations,
        "screenshot": str(screenshot_path) if screenshot_path else None,
        "cover_copy": str(cover_copy_path) if cover_copy_path else None,
    }
    print(json.dumps(report, indent=2))

    failures = []
    if desktop_overflow > 0:
        failures.append(f"Desktop 1440x900 horizontal overflow: {desktop_overflow}px")
    if mobile_overflow > 0 or mobile_audit["offenders"]:
        failures.append(f"Mobile 390x844 horizontal overflow: {mobile_overflow}px, offenders={mobile_audit['offenders']}")
    if console_errors:
        failures.append(f"Console errors: {console_errors}")
    if console_warnings:
        failures.append(f"Console warnings: {console_warnings}")
    if page_errors:
        failures.append(f"Page errors: {page_errors}")
    if failed_http:
        failures.append(f"HTTP >= 400 responses: {failed_http}")
    if csp_violations:
        failures.append(f"CSP violations: {csp_violations}")

    if failures:
        print("PLAYWRIGHT QA FAILED:", "; ".join(failures), file=sys.stderr)
        sys.exit(1)

    print("PLAYWRIGHT QA PASSED 100%")


def main():
    parser = argparse.ArgumentParser(description="Playwright live QA for ProofOf2026")
    parser.add_argument("--url", help="Live URL to test (omit to serve local docs/)")
    parser.add_argument("--screenshot", help="Path to save 1440x900 PNG screenshot")
    parser.add_argument("--cover-copy", help="Optional path to copy cover screenshot")
    args = parser.parse_args()

    screenshot_path = Path(args.screenshot) if args.screenshot else None
    cover_copy_path = Path(args.cover_copy) if args.cover_copy else None

    if args.url:
        audit_url(args.url, screenshot_path, cover_copy_path)
    else:
        docs_dir = Path(__file__).resolve().parent.parent / "docs"
        httpd, local_url = start_local_server(docs_dir)
        try:
            audit_url(local_url, screenshot_path, cover_copy_path)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    main()
