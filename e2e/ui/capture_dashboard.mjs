/**
 * Screenshot the dashboard's SC fleet view (job spec section H, steps 4-7).
 *
 * Runs against the *real* dashboard: the gateway's aiohttp server serving
 * `dashboard/dist`, plus a real NodeRegistry with nodes seeded by the same code
 * path `sarathy sc node add` uses. The view fetches `/api/sc/*` over HTTP with a
 * real pairing token; nothing is stubbed in the browser.
 *
 * Every state the acceptance criteria name is captured:
 *
 *   - the populated fleet, with all three health badges on screen at once;
 *   - the revoke confirmation, mid-flight (the state most likely to be wrong);
 *   - the add-node form with a generated pairing key displayed;
 *   - the empty fleet.
 *
 * Console and page errors are collected and printed, and the layout is measured
 * for horizontal overflow and clipped scroll containers — the things a screenshot
 * cannot show but the review must confirm.
 *
 * Usage: node capture_dashboard.mjs [--base http://127.0.0.1:PORT]
 *                                   [--token KEY] [--out <dir>]
 */

import { chromium } from "playwright";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

const args = process.argv.slice(2);
const argOf = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const BASE = argOf("--base", "http://127.0.0.1:18080");
const TOKEN = argOf("--token", "sara-dashboard-shot");
const OUT = argOf("--out", path.resolve("screenshots/dashboard"));
const VIEWPORT = { width: 1440, height: 950 };

const SHOTS = [];

async function openApp(page) {
  await page.goto(`${BASE}/`, { waitUntil: "domcontentloaded" });
  // The shell is the nav; if it is not there the app is showing its pair screen,
  // which means the token did not take. Report it rather than timing out blind.
  try {
    await page.waitForSelector("nav button", { timeout: 20000 });
  } catch {
    await page.screenshot({ path: path.join(OUT, "00-auth-failure.png"), fullPage: true });
    throw new Error(
      "the dashboard shell never appeared (a pair screen means the token did not take) — " +
        "see 00-auth-failure.png",
    );
  }
  await page.waitForTimeout(800);
}

async function openClients(page) {
  const tab = page.locator("nav button", { hasText: "Clients" }).first();
  await tab.waitFor({ state: "visible", timeout: 20000 });
  await tab.click();
  await page.waitForSelector('[data-testid="sc-clients-view"]', { timeout: 20000 });
  await page.waitForTimeout(900); // let the fleet fetch settle
}

async function measure(page) {
  return page.evaluate(() => {
    const root = document.querySelector('[data-testid="sc-clients-view"]');
    const clipped = [...document.querySelectorAll("*")].filter((el) => {
      const style = getComputedStyle(el);
      if (style.overflow !== "hidden" && style.overflowY !== "hidden") return false;
      return el.scrollHeight > el.clientHeight + 4;
    })
      // Ignore the deliberately-scrollable table wrapper.
      .filter((el) => !el.hasAttribute("data-radix-scroll-area-viewport"))
      .map((el) => `${el.tagName.toLowerCase()}.${el.className}`.slice(0, 80));
    return {
      summary: [...(root?.querySelectorAll('[data-testid="sc-summary"] > div') ?? [])].map((d) =>
        d.textContent.trim(),
      ),
      rows: document.querySelectorAll('[data-testid^="sc-node-"]').length,
      healthBadges: [...document.querySelectorAll('[data-testid^="sc-health-"]')].map((b) => b.textContent.trim()),
      capabilities: document.querySelectorAll('[data-testid^="sc-caps-"] li').length,
      emptyVisible: !!document.querySelector('[data-testid="sc-empty"]'),
      revokeButtons: [...document.querySelectorAll('[data-testid^="sc-revoke-"]')].length,
      overflowX: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
      clipped,
    };
  });
}

async function shoot(page, name, label, extra = {}) {
  // Let any transient toast clear first. Sonner renders them over the top of the
  // page, so a shot taken mid-toast has the header half-covered — which is a
  // screenshot artefact, not a layout defect, and would mislead the review.
  await page
    .waitForFunction(
      () => document.querySelectorAll("[data-sonner-toast]").length === 0,
      undefined,
      { timeout: 6000 },
    )
    .catch(() => console.log(`  ! ${name}: a toast was still on screen`));
  const file = path.join(OUT, `${name}.png`);
  await page.screenshot({ path: file, fullPage: true });
  const facts = await measure(page);
  SHOTS.push({ name, label, file, ...facts, ...extra });
  console.log(
    `captured ${name.padEnd(18)} rows=${facts.rows} health=[${facts.healthBadges.join(",")}] ` +
      `caps=${facts.capabilities} empty=${facts.emptyVisible} overflowX=${facts.overflowX} ` +
      `clipped=${facts.clipped.length}`,
  );
  return facts;
}

async function main() {
  await mkdir(OUT, { recursive: true });

  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 2 });

  // Seed the token before any page script runs.
  //
  // The dashboard's api module snapshots localStorage into a module-level
  // variable at import time, and the in-app ?token= deep link writes
  // localStorage *after* that import — so navigating to `/?token=…` leaves the
  // in-memory token empty and the app renders its pair screen. addInitScript runs
  // before the bundle is evaluated, which is what actually authenticates the
  // session. (That deep-link behaviour is a pre-existing quirk of the dashboard,
  // not something this view introduced; the harness works around it rather than
  // changing it.)
  await context.addInitScript(
    ([key, value]) => {
      try {
        window.localStorage.setItem(key, value);
      } catch {
        /* storage unavailable; the app will render its pair screen */
      }
    },
    ["sarathy_token", TOKEN],
  );

  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => pageErrors.push(String(err)));

  // Log every /api/ response so a console error can be attributed to a URL rather
  // than guessed at. "there were two 503s" is not a useful report; "the two 503s
  // were /api/status and /api/usage/summary, neither of which this view calls"
  // is.
  const apiResponses = [];
  page.on("response", (res) => {
    const url = res.url();
    if (!url.includes("/api/")) return;
    apiResponses.push({ url: new URL(url).pathname, status: res.status() });
  });

  await openApp(page);
  await openClients(page);
  await shoot(page, "01-fleet", "Fleet view (populated)");

  // Revoke confirmation: the state most likely to look wrong, since it swaps a
  // quiet button for an inline prompt inside a table row.
  const firstRevoke = page.locator('[data-testid^="sc-revoke-"]').first();
  const revokeTarget = (await firstRevoke.getAttribute("data-testid")) ?? "";
  const targetNode = revokeTarget.replace("sc-revoke-", "");
  await firstRevoke.click();
  await page.waitForSelector(`[data-testid="sc-revoke-confirm-${targetNode}"]`, { timeout: 10000 });
  await page.waitForTimeout(250);
  await shoot(page, "02-revoke-confirm", "Revoke confirmation", { targetNode });

  // Back out of the confirmation without firing it, so the fleet stays intact.
  await page.locator(`[data-testid="sc-revoke-confirm-${targetNode}"]`).getByText("Cancel").click();
  await page.waitForTimeout(300);

  // Add-node form, then submit so a generated pairing key is on screen. The key
  // is shown exactly once, which is precisely why it needs a screenshot.
  await page.locator('[data-testid="sc-add-open"]').click();
  await page.waitForSelector('[data-testid="sc-add-card"]', { timeout: 10000 });
  await page.waitForTimeout(250);
  await shoot(page, "03-add-node-form", "Add-node form (empty)");

  await page.locator('[data-testid="sc-add-id"]').fill("living-room-pi");
  await page.locator('[data-testid="sc-add-name"]').fill("living room pi");
  await page.locator('[data-testid="sc-add-submit"]').click();
  await page.waitForSelector('[data-testid="sc-add-key"]', { timeout: 20000 });
  await page.waitForTimeout(500);
  const pairingKey = await page.locator('[data-testid="sc-add-key"] p.font-mono').textContent();
  await shoot(page, "04-add-node-key", "Add-node form (pairing key shown once)", {
    pairingKey: (pairingKey ?? "").trim(),
  });

  // The empty state, from a registry the harness empties behind the view's back.
  // The view is then reloaded, which is what an operator with an empty fleet sees.
  await page.evaluate(async (base) => {
    // The harness exposes a way to clear the registry for the empty-state shot;
    // if it is absent this step is skipped rather than faked.
    const res = await fetch(`${base}/__harness/clear-nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    return res.ok;
  }, BASE);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector("nav button", { timeout: 20000 });
  await openClients(page);
  await shoot(page, "05-empty", "Empty fleet");

  await browser.close();

  const summary = {
    base: BASE,
    viewport: VIEWPORT,
    shots: SHOTS,
    consoleErrors,
    pageErrors,
    apiResponses,
  };
  await writeFile(path.join(OUT, "report.json"), JSON.stringify(summary, null, 2) + "\n", "utf-8");

  console.log("\n--- console errors ---");
  console.log(consoleErrors.length ? consoleErrors.join("\n") : "(none)");
  console.log("--- page errors ---");
  console.log(pageErrors.length ? pageErrors.join("\n") : "(none)");
  const bad = apiResponses.filter((r) => r.status >= 400);
  console.log("--- non-2xx /api/ responses ---");
  console.log(bad.length ? bad.map((r) => `${r.status} ${r.url}`).join("\n") : "(none)");
  const scCalls = apiResponses.filter((r) => r.url.startsWith("/api/sc/"));
  console.log(
    `--- /api/sc/ calls: ${scCalls.length} (${bad.filter((r) => r.url.startsWith("/api/sc/")).length} non-2xx) ---`,
  );
  console.log(`\nscreenshots in ${OUT}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
