// Run from the repository root with Playwright and Edge installed. Only demo data is captured.
const { chromium } = require(process.env.SILLGUARD_PLAYWRIGHT || "playwright");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const assert = require("node:assert/strict");
const { once } = require("node:events");
const exe =
  process.env.SILLGUARD_EXE ||
  "src/bin/Release/net10.0-windows/win-x64/sillguard.exe";
const app = spawn(exe, ["studio", "--demo"], { windowsHide: true });
app.stderr.pipe(process.stderr);
let browser;
(async () => {
  const url = await new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(Error("Studio failed to start")),
      12000,
    );
    let output = "";
    app.stdout.on("data", (d) => {
      output += d;
      const match = output.match(/http:\/\/127\.0\.0\.1:\d+\/#[A-F0-9]{64}/);
      if (match) {
        clearTimeout(timeout);
        resolve(match[0]);
      }
    });
  });
  const origin = new URL(url).origin;
  assert.equal(
    (await fetch(origin + "/api/info", { method: "POST" })).status,
    403,
  );
  const headers = { "X-Sillguard": url.split("#")[1] };
  assert.equal(
    (await fetch(origin + "/api/scan", { method: "POST", headers })).status,
    404,
  );
  assert.equal(
    (await fetch(origin + "/api/blocks/60", { method: "POST", headers }))
      .status,
    404,
  );
  assert.equal(
    (
      await fetch(origin + "/api/info", {
        method: "POST",
        headers: { ...headers, Origin: "https://example.org" },
      })
    ).status,
    403,
  );
  browser = await chromium.launch({ channel: "msedge", headless: true });
  const page = await browser.newPage({
    viewport: { width: 1392, height: 1040 },
    colorScheme: "light",
  });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (err) => errors.push(err.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text().split("#")[0]);
  });
  const click = (selector) => page.locator(selector).first().click();
  const shot = async (name) => {
    await page.mouse.move(1, 1);
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth > innerWidth,
      ),
      false,
      "overflow " + name,
    );
    if (!process.env.SILLGUARD_EXE)
      await page.screenshot({
        path: "docs/screens/" + name + ".png",
        fullPage: true,
      });
  };
  fs.mkdirSync("docs/screens", { recursive: true });
  await page.goto(url);
  await page.waitForFunction(
    () =>
      document.querySelector("h1") || !document.querySelector("#notice").hidden,
  );
  if (!(await page.locator("h1").count()))
    throw Error(await page.locator("#notice").innerText());
  await shot("permissions");
  await click('[data-action="scope"]');
  await shot("scope");
  await click("#cancel");
  await click('[data-action="launch"]');
  await page.fill("textarea[name=blocked]", "S-1-5-21-100-200-300-1010");
  await page.fill("input[name=runner]", "S-1-5-21-100-200-300-1010");
  await click("#submit");
  await page.waitForSelector("#formError:not(:empty)");
  await page.fill("input[name=runner]", "S-1-5-21-100-200-300-1011");
  await click("#submit");
  await page.waitForSelector("dialog", { state: "hidden" });
  await click('[data-action="launch"]');
  assert.equal(
    await page.inputValue("input[name=runner]"),
    "S-1-5-21-100-200-300-1011",
  );
  await shot("launches");
  await page.fill("textarea[name=blocked]", "");
  await page.fill("input[name=runner]", "");
  await click("#submit");
  await page.waitForSelector("dialog", { state: "hidden" });
  await click('[data-component="1"]');
  await click('[data-action="scope"]');
  assert.equal(await page.inputValue("select[name=runAs]"), "original");
  await click("#cancel");
  await click('[data-component="0"]');
  await click('[data-tab="4"]');
  await shot("blocks");
  await click('[data-action="inspect-0"]');
  await click("#cancel");
  await click('[data-tab="2"]');
  await click("#theme");
  await shot("learning");
  await click('[data-action="suggest-0"]');
  await page.fill("input[name=target]", "*.invalid");
  await click("#submit");
  await page.waitForSelector("#formError:not(:empty)");
  await page.fill("input[name=target]", "203.0.113.8");
  await click("#submit");
  await page.waitForSelector("dialog", { state: "hidden" });
  assert.match(await page.locator(".summary").innerText(), /3 requests/);
  await click('[data-tab="1"]');
  await click('[data-action="edit-5"]');
  await click("#remove");
  await page.waitForSelector("dialog", { state: "hidden" });
  await click("#theme");
  await click('[data-tab="0"]');
  await shot("inventory");
  await page.fill("#query", "updater");
  assert.equal(await page.locator("tbody tr").count(), 1);
  await click('[data-tab="3"]');
  const identities = await page.locator("#identities code").allTextContents();
  assert.match(identities[0], /^S-1-15-2-/);
  assert.ok(identities.includes("NT SERVICE\\AtlasUpdater"));
  await shot("review");
  await page.setViewportSize({ width: 390, height: 844 });
  await click('[data-tab="1"]');
  await shot("mobile");
  assert.deepEqual(
    await page
      .locator("tbody tr:first-child td")
      .evaluateAll((cells) => cells.map((td) => td.dataset.label)),
    ["Type", "Target", "Access", "Expires", ""],
  );
  await click('[data-component="1"]');
  assert.equal(await page.locator("tbody tr").count(), 2);
  await click('[data-action="add"]');
  await page.fill("input[name=target]", "C:\\Lab\\Trial.txt");
  await click("#submit");
  await page.waitForSelector("dialog", { state: "hidden" });
  assert.equal(await page.locator("tbody tr").count(), 3);
  await click("#theme");
  for (let i = 0; i < 5; i++) {
    await click('[data-tab="' + i + '"]');
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth > innerWidth,
      ),
      false,
      "narrow overflow " + i,
    );
  }
  const downloading = page.waitForEvent("download");
  await click("#download");
  const download = await downloading;
  assert.equal(download.suggestedFilename(), "atlas.json");
  assert.equal(
    JSON.parse(fs.readFileSync(await download.path(), "utf8")).components[1]
      .rules.length,
    3,
  );
  // The invalid runner and the wildcard rule each return HTTP 400.
  assert.equal(errors.filter((e) => e.includes("400 (Bad Request)")).length, 2);
  assert.deepEqual(
    errors.filter((e) => !e.includes("400 (Bad Request)")),
    [],
  );
  if (process.env.SILLGUARD_EXE) {
    console.log(
      "PASS packaged Studio session, editing, evidence, export and responsive checks.",
    );
    return;
  }
  // Render the original SVG at native icon sizes. ICO directories can embed PNG payloads.
  const logo = await browser.newPage();
  await logo.goto(origin + "/mark.svg");
  const sizes = [16, 24, 32, 48, 64, 128, 256],
    frames = [];
  for (const size of sizes) {
    await logo.setViewportSize({ width: size, height: size });
    frames.push(await logo.screenshot({ omitBackground: true }));
  }
  const ico = Buffer.alloc(6 + 16 * sizes.length);
  ico.writeUInt16LE(1, 2);
  ico.writeUInt16LE(sizes.length, 4);
  let offset = ico.length;
  sizes.forEach((n, i) => {
    const p = 6 + 16 * i;
    ico[p] = ico[p + 1] = n % 256;
    ico.writeUInt16LE(1, p + 4);
    ico.writeUInt16LE(32, p + 6);
    ico.writeUInt32LE(frames[i].length, p + 8);
    ico.writeUInt32LE(offset, p + 12);
    offset += frames[i].length;
  });
  fs.writeFileSync("src/wwwroot/mark.ico", Buffer.concat([ico, ...frames]));
  fs.writeFileSync("docs/mark.png", frames.at(-1));
  console.log(
    "PASS Studio session checks, policy editing, evidence review, responsive themes and export. Eight screenshots saved.",
  );
})()
  .catch((e) => {
    console.error(e.message.replace(/#[A-F0-9]{64}/g, "#hidden"));
    process.exitCode = 1;
  })
  .finally(async () => {
    if (browser) await browser.close();
    if (app.exitCode === null) {
      app.kill();
      await once(app, "close");
    }
  });
