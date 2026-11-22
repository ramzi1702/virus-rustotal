// Takes the screenshots in docs/screenshots (VR-67): `make demo-screenshots`.
// The API must hold the demo data (`make demo-seed`): the script logs in as alice@demo.example.
// The URL-check screenshot inspects https://example.com, so the API needs internet access.
// Usage: bun run shots.ts <web_url> <api_url> <out_dir>
import { chromium, type Page } from "playwright";
import { mkdirSync } from "fs";

const [WEB, API, OUT] = process.argv.slice(2);
mkdirSync(OUT, { recursive: true });

async function scanId(q: string): Promise<string> {
  const res = await fetch(`${API}/scans?q=${encodeURIComponent(q)}&limit=1`);
  const list = await res.json();
  if (!list[0]) throw new Error(`no scan named ${q}`);
  return list[0].id;
}

async function shot(page: Page, name: string, fullPage = false) {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage });
  console.log(`  ${name}.png`);
}

const browser = await chromium.launch();
for (const scheme of ["light", "dark"] as const) {
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 920 },
    deviceScaleFactor: 1,
    colorScheme: scheme,
  });
  const page = await ctx.newPage();
  const sfx = scheme === "dark" ? "-dark" : "";

  if (scheme === "light") {
    await page.goto(`${WEB}/login`);
    await shot(page, "login", false);
    await page.goto(`${WEB}/scans`);
    await shot(page, "scans-signed-out");
  }

  await page.goto(`${WEB}/login`);
  await page.fill('input[type="email"]', "alice@demo.example");
  await page.fill('input[type="password"]', process.env.DEMO_PASSWORD ?? "demo-passphrase-2026");
  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.pathname.endsWith("/login"));

  await page.goto(`${WEB}/scans`);
  await shot(page, `scans${sfx}`);
  await page.goto(`${WEB}/scans/${await scanId("eicar.com")}`);
  await shot(page, `scan-detail-eicar${sfx}`);

  if (scheme === "light") {
    await page.goto(`${WEB}/scans/${await scanId("setup-tool.exe")}`);
    await page.getByRole("button", { name: "Advanced" }).click();
    await shot(page, "scan-detail-pe");
    await page.goto(`${WEB}/scans/${await scanId("meeting-notes.txt")}`);
    await page.getByRole("button", { name: "Advanced" }).click();
    await shot(page, "scan-detail-strings");
    await page.goto(`${WEB}/scans/upload`);
    await shot(page, "upload", false);

    await page.goto(`${WEB}/urls`);
    await page.fill('input[placeholder="https://example.com"]', "https://example.com");
    await page.click('button[type="submit"]');
    await page.waitForTimeout(4000);
    await shot(page, "url-check");
    await page.fill('input[placeholder="https://example.com"]', "http://169.254.169.254/latest/meta-data/");
    await page.click('button[type="submit"]');
    await page.waitForTimeout(1500);
    await shot(page, "url-check-refused");
  }

  await page.goto(`${WEB}/leaderboard`);
  await shot(page, `leaderboard${sfx}`);
  await ctx.close();
}
await browser.close();
