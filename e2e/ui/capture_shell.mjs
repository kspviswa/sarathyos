/**
 * Screenshot the SC shell (job spec section F, step 2).
 *
 * Drives the shell UI served by the SC daemon's local control surface with a
 * headless Chromium and writes one PNG per screen to `e2e/screenshots/shell/`.
 *
 * Two things this deliberately does *not* do:
 *
 * - it does not stub any API response. Every screenshot shows the real daemon's
 *   real state, so a blank screen or a missing row is a real defect rather than
 *   an artefact of a fixture;
 * - it does not fail the run on a missing element. It *reports* what it found, so
 *   the agent can look at the images and judge them — a screenshot pass that only
 *   asserts "the selector existed" cannot tell you the layout is legible.
 *
 * Console errors and page errors are collected and printed, because "no console
 * errors" is one of the things the review has to verify and a screenshot cannot
 * show it.
 *
 * Usage: node capture_shell.mjs [--base http://127.0.0.1:17871] [--out <dir>]
 */

import { chromium } from "playwright";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

const args = process.argv.slice(2);
const argOf = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const BASE = argOf("--base", "http://127.0.0.1:17871");
const OUT = argOf("--out", path.resolve("screenshots/shell"));
const VIEWPORT = { width: 1440, height: 900 };

/** Screens to capture. `hash` is the shell's own route. */
const SCREENS = [
  { id: "status", hash: "#/status", label: "Status" },
  { id: "capabilities", hash: "#/capabilities", label: "Capabilities" },
  { id: "policy", hash: "#/policy", label: "Allowlist & Grants" },
  { id: "jobs", hash: "#/jobs", label: "Jobs" },
  { id: "logs", hash: "#/logs", label: "Logs" },
];

async function main() {
  await mkdir(OUT, { recursive: true });

  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 2 });
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(String(err)));

  const report = [];

  // The shell fetches several endpoints on boot; wait for the nav it builds from
  // them so a screen is never captured mid-load.
  await page.goto(`${BASE}/#/status`, { waitUntil: "networkidle" });
  await page.waitForSelector("#nav .nav-item", { timeout: 15000 });

  for (const screen of SCREENS) {
    // Navigate by assigning the hash rather than calling page.goto: a goto that
    // differs only in the fragment is a same-document navigation, so
    // `domcontentloaded` never fires again and the wait would hang on screen 2.
    await page.evaluate((hash) => {
      window.location.hash = hash;
    }, screen.hash);
    // Wait for this screen's title to actually change, then for its content.
    await page
      .waitForFunction(
        (label) => document.getElementById("screen-title")?.textContent?.trim() === label,
        screen.label,
        { timeout: 15000 },
      )
      .catch(async () => {
        console.log(`  ! ${screen.id}: screen title never became "${screen.label}"`);
        console.log("    console errors so far:", consoleErrors.join(" | ") || "(none)");
        console.log("    page errors so far:", pageErrors.join(" | ") || "(none)");
      });
    await page
      .waitForSelector("#content .card, #content .empty", { timeout: 15000 })
      .catch(() => console.log(`  ! ${screen.id}: no card rendered`));
    // Let the data fetch and the 4s poll settle.
    await page.waitForTimeout(700);

    const facts = await page.evaluate(() => {
      const content = document.getElementById("content");
      const cards = [...content.querySelectorAll(".card")].map((c) => ({
        title: c.querySelector(".card-title")?.textContent?.trim() ?? "",
        rows: c.querySelectorAll("tbody tr").length,
        empties: c.querySelectorAll(".empty").length,
        // A card taller than the viewport means the layout is overflowing and the
        // reviewer will not see the bottom of it.
        height: Math.round(c.getBoundingClientRect().height),
      }));
      const overflowX = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
      const clipped = [...content.querySelectorAll("*")].filter((el) => {
        const style = getComputedStyle(el);
        return style.overflow === "hidden" && el.scrollHeight > el.clientHeight + 2;
      }).length;
      return {
        title: document.getElementById("screen-title")?.textContent?.trim(),
        navActive: document.querySelector(".nav-item.is-active .nav-label")?.textContent?.trim(),
        cards,
        overflowX,
        clipped,
        errorbarVisible: !document.getElementById("errorbar")?.hidden,
        errorbarText: document.getElementById("errorbar")?.textContent?.trim() ?? "",
      };
    });

    const file = path.join(OUT, `${screen.id}.png`);
    await page.screenshot({ path: file, fullPage: true });
    report.push({ screen: screen.id, label: screen.label, file, ...facts });
    console.log(
      `captured ${screen.id.padEnd(13)} cards=${facts.cards.length} rows=${facts.cards
        .map((c) => c.rows)
        .join(",")} empties=${facts.cards.map((c) => c.empties).join(",")} ` +
        `overflowX=${facts.overflowX} clipped=${facts.clipped} errorbar=${facts.errorbarVisible}`,
    );
  }

  await browser.close();

  const summary = {
    base: BASE,
    viewport: VIEWPORT,
    screens: report,
    consoleErrors,
    pageErrors,
  };
  await writeFile(path.join(OUT, "report.json"), JSON.stringify(summary, null, 2) + "\n", "utf-8");

  console.log("\n--- console errors ---");
  console.log(consoleErrors.length ? consoleErrors.join("\n") : "(none)");
  console.log("--- page errors ---");
  console.log(pageErrors.length ? pageErrors.join("\n") : "(none)");
  console.log(`\nscreenshots in ${OUT}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
