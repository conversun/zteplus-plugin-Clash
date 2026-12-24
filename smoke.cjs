// Optional local end-to-end test. Only synthetic data and loopback connections.
const fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path"),
  assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const { chromium } = require("../zteplus/site/node_modules/playwright");
fs.mkdirSync("dist", { recursive: true });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lanroute-ui-"));
const exe = path.join(
  dir,
  process.platform === "win32" ? "route.exe" : "route",
);
execFileSync("go", ["build", "-o", exe, "."]);
const child = spawn(exe, [], {
  windowsHide: true,
  env: {
    ...process.env,
    RPKG_DATA_DIR: dir,
    RPKG_PKG_DIR: path.resolve("package"),
    RPKG_LAN_IP: "127.0.0.1",
    RPKG_UPSTREAM_DNS: "127.0.0.1:49511",
  },
  stdio: "inherit",
});
(async () => {
  let browser;
  try {
    browser = await chromium.launch();
    const page = await browser.newPage({
      viewport: { width: 1010, height: 940 },
      locale: "zh-CN",
    });
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const origin = "http://127.0.0.1:9187";
    await page.route("**/*", (r) => {
      const url = new URL(r.request().url());
      if (url.origin !== origin) {
        errors.push("external request blocked");
        return r.abort();
      }
      if (url.pathname.startsWith("/api/v1/rpkg-sdk/"))
        return r.fulfill({
          path:
            "../zteplus/src/zteplus/internal/server/assets/rpkg-" +
            path.basename(url.pathname),
        });
      return r.continue();
    });
    assert.equal(child.exitCode, null);
    await page.route(
      origin + "/metrics",
      (r) => r.fulfill({ status: 503, body: "offline" }),
      { times: 1 },
    );
    await page.goto(origin + "/");
    await page.waitForSelector("#offline");

    const ready = () =>
      page.waitForSelector("body:not(.working) main:not([hidden])", {
        state: "attached",
      });
    const tab = async (t) => {
      await ready();
      await page.click('#nav [data-tab="' + t + '"]');
    };
    const fit = async (t) =>
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
        t + " overflows",
      );
    const click = async (s) => {
      await page.click(s);
      await ready();
    };
    const add = async (title) => {
      await click("header [data-add]");
      await click("[data-kind=yaml]");
      await page.fill("#title", title);
      await page.fill(
        "#yaml",
        "proxies:\n  - {name: Demo 01, type: socks5, server: node.example.org, port: 1080}",
      );
      await click("#preview");
      await page.waitForSelector("#commit");
      assert.equal(await page.inputValue("#choice"), "Demo 01");
      await click("#commit");
    };
    await page.waitForSelector("#welcome");
    assert.equal(await page.isVisible("#offline"), false);
    await add("主力");
    await page.getByText("直连中", { exact: true }).waitFor();
    await click("#toggle");
    await page.waitForSelector("#mode.green");
    await tab("rules");
    await page.fill("#domain", "www.github.com");
    await click("#check");
    await page.locator("#match").getByText("走代理").waitFor();
    await page.fill("#except", "www.github.com");
    await click("#check");
    await page.locator("#match").getByText("直连").waitFor();
    await click("#saveRules");
    await add("备用 <b>测试</b>");
    assert.equal(await page.locator("#library article").count(), 2);
    assert.equal(await page.locator("#library h2 b").count(), 0);
    await click("#library article:nth-child(2) [data-action=edit]");
    await page.fill("#rename", "备用");
    await click("[data-action=apply]");
    await tab("nodes");
    await page.fill("#search", "备用");
    await click("#list [data-select]");
    await page.reload();
    await page.waitForSelector("#mode.green");
    assert.equal(await page.textContent("#usage b"), "备用");
    await tab("nodes");
    await click("#list article:first-child [data-star]");
    await page.check("#starsOnly");
    assert.equal(await page.locator("#list article").count(), 1);
    await tab("strategy");
    await page.selectOption("#group-ai", { index: 2 });
    await click("#addDevice");
    await page.fill("#devices input", "192.168.50.23");
    await click("#savePlan");
    await page.reload();
    await page.waitForSelector("#mode.green");
    await tab("rules");
    await page.fill("#domain", "chatgpt.com");
    await click("#check");
    await page
      .locator("#match")
      .getByText(/AI 服务.*主力/)
      .waitFor();
    await page.fill("#testIP", "192.168.50.23");
    await click("#check");
    await page.locator("#match").getByText("直连").waitFor();
    await tab("strategy");
    assert.equal(await page.inputValue("#devices input"), "192.168.50.23");
    await page.selectOption("#group-ai", { index: 0 });
    await click("#devices .btn");
    await click("#savePlan");
    console.log(
      "Real API node favorites, per-device policy and named groups OK",
    );
    await tab("rules");
    assert.equal(await page.inputValue("#except"), "www.github.com");
    await page.setViewportSize({ width: 375, height: 812 });
    for (const t of [
      "home",
      "sources",
      "nodes",
      "flows",
      "rules",
      "strategy",
    ]) {
      await tab(t);
      await fit(t);
    }
    await click("#toggle");
    await page.getByText("直连中", { exact: true }).waitFor();
    await tab("sources");
    await click("#library article:first-child [data-action=remove]");
    await click("[data-action=confirm]");
    assert.equal(await page.locator("#library article").count(), 1);
    await click("#library [data-action=renew]");
    await page.fill(
      "#yaml",
      "proxies:\n  - {name: Demo 02, type: socks5, server: node.example.org, port: 1080}",
    );
    await click("#preview");
    await click("#commit");
    await page.locator("#exit h3").getByText("Demo 02").waitFor();
    console.log(
      "Real loopback API import, rule preview/save, switching duplicate names, reload, pause, deletion, replace OK",
    );
    // Synthetic demonstration, only mounted in the test browser.
    const locations = [
      "香港 · 中环 01",
      "香港 · 九龙 02",
      "日本 · 东京 01",
      "新加坡 · 东部 01",
      "美国 · 西雅图 02",
      "日本 · 大阪 02",
      "美国 · 洛杉矶 01",
      "德国 · 法兰克福 01",
      "英国 · 伦敦 02",
    ];
    const categories = await page.evaluate(
      async () => (await window.ZTEPlusSDK.api("status")).Categories,
    );
    const demoPick = (i) => ({ Source: "demo", Name: locations[i] });
    const demo = {
      Categories: categories,
      Favorites: [demoPick(0), demoPick(2), demoPick(3)],
      Plan: {
        Groups: {
          google: demoPick(0),
          ai: demoPick(4),
          media: demoPick(2),
          games: demoPick(3),
        },
        Devices: { "192.168.50.26": demoPick(2), "192.168.50.36": {} },
        Auto: "fallback",
        Backup: demoPick(2),
      },
      Sources: [
        {
          Title: "主力订阅",
          ID: "demo",
          Remote: true,
          Usage: {
            Total: 200 * 2 ** 30,
            Upload: 8 * 2 ** 30,
            Download: 71 * 2 ** 30,
            Expire: Math.floor(Date.now() / 1000) + 90 * 86400,
          },
          Updated: 1797922029,
          Interval: 24,
          Nodes: locations.map((Name, i) => ({
            Name,
            Kind: ["vless", "trojan", "ss"][i % 3],
          })),
        },
      ],
      Current: "demo",
      Policy: {
        Choice: locations[0],
        Builtin: true,
        Enabled: true,
        More: "",
        Except: "",
      },
      Serial: 7,
      Domains: 147,
    };
    const metrics = {
      Health: {
        Selected: demoPick(0),
        Checked: 1797922029,
        PrimaryMS: 36,
        BackupMS: 72,
        Reason: "使用主节点",
      },
      Uptime: 19261,
      Up: 641474560,
      Down: 4390863872,
      Active: 12,
      Opened: 1242,
      Failed: 2,
      Hits: 5417,
      Bypass: 12319,
      Serial: 7,
      History: Array.from({ length: 150 }, (_, i) => ({
        Down: Math.round(
          (0.6 +
            Math.sin(i * 0.19) ** 4 * (2.5 + Math.cos(i * 0.12)) +
            Math.sin(i * 0.51) ** 2 * 0.55 +
            Math.cos(i * 0.09) ** 6 * 3 +
            Math.sin(i * 78) ** 2 * 0.42) *
            2 ** 20,
        ),
        Up: Math.round(
          (0.15 +
            Math.sin(i * 0.255) ** 4 * 0.48 +
            Math.sin(i * 17) ** 2 * 0.19) *
            2 ** 20,
        ),
      })),
    };
    let probes = 0;
    await page.route(origin + "/status", (r) => r.fulfill({ json: demo }));
    await page.route(origin + "/metrics*", (r) =>
      r.fulfill({
        json: r.request().url().includes("details=1")
          ? {
              ...metrics,
              Connections: [
                {
                  ID: 77,
                  Host: "test.example.org",
                  Port: 443,
                  Via: "AI 服务",
                  Node: locations[4],
                  Client: "192.168.50.42",
                  Age: 300,
                  Up: 2321,
                  Down: 612345,
                },
              ],
            }
          : metrics,
      }),
    );
    let dropped = 0;
    await page.route(origin + "/disconnect", (r) => {
      dropped = r.request().postDataJSON().Connection;
      return r.fulfill({ json: { OK: true } });
    });
    await page.route(origin + "/diagnose", (r) =>
      r.fulfill({
        json: {
          Checks: [{ Title: "默认出口", State: "ok", Detail: "模拟检测成功" }],
          Millis: 29,
        },
      }),
    );
    await page.route(origin + "/probe", (r) =>
      r.fulfill({
        json: { Millis: [36, 42, 72, 93, 167, 78, 174, 205, 223][probes++] },
      }),
    );
    await page.setViewportSize({ width: 1100, height: 760 });
    await page.reload();
    await page.waitForSelector("#mode.green");
    await page.evaluate(() =>
      document
        .querySelector("header h1")
        .parentNode.insertAdjacentHTML(
          "beforeend",
          '<span class="badge amber">演示数据</span>',
        ),
    );
    await tab("nodes");
    await click("#batch");
    assert.equal(probes, 9);
    await page.screenshot({ path: "dist/nodes.png", fullPage: true });
    await tab("home");
    assert.equal(await page.isVisible("#offline"), false);
    await page.screenshot({ path: "dist/preview.png", fullPage: true });
    await click("#diagnose");
    assert.match(await page.textContent("#report"), /模拟检测成功/);
    await tab("strategy");
    await page.screenshot({ path: "dist/strategy.png", fullPage: true });
    await tab("flows");
    await page.waitForSelector(".disconnect");
    await click(".disconnect");
    await click("#cancelClose");
    assert.equal(dropped, 0);
    await click(".disconnect");
    await click("#confirmClose");
    assert.equal(dropped, 77);
    await page.evaluate(
      () => (document.getElementById("report").hidden = true),
    );
    await page.emulateMedia({ colorScheme: "dark" });
    for (const width of [375, 320, 720, 855, 390]) {
      await page.setViewportSize({ width, height: 812 });
      for (const t of [
        "sources",
        "nodes",
        "strategy",
        "rules",
        "flows",
        "home",
      ]) {
        await tab(t);
        await fit(t + width);
      }
    }
    assert.equal(await page.isVisible("#offline"), false);
    await page.waitForSelector("#notice", { state: "hidden", timeout: 6500 });
    await page.screenshot({ path: "dist/mobile.png", fullPage: true });
    demo.Sources[0].Nodes = Array.from({ length: 512 }, (_, i) => ({
      Name: "Test " + (i + 1),
      Kind: "ss",
    }));
    demo.Policy.Choice = "Test 1";
    await page.reload();
    await page.waitForSelector("#mode.green");
    await tab("nodes");
    assert.equal(await page.locator("#list article").count(), 12);
    await click("#next");
    assert.equal(
      await page.locator("#list b").first().textContent(),
      "Test 13",
    );
    await page.fill("#search", "Test 512");
    assert.equal(
      await page.locator("#list b").first().textContent(),
      "Test 512",
    );
    const mount = "/api/v1/rpkg-ui/lanroute/";
    await page.route(origin + "/host", (r) =>
      r.fulfill({
        contentType: "text/html",
        body:
          '<html data-theme="light"><iframe width="350" height="960" src="' +
          mount +
          '"></iframe></html>',
      }),
    );
    await page.route(origin + mount + "**", async (r) => {
      const url = r.request().url().replace(mount, "/");
      const response = await r.fetch({ url });
      return r.fulfill({ response });
    });
    await page.goto(origin + "/host");
    const frame = page.frameLocator("iframe");
    await frame
      .locator('html[data-embedded="1"][data-theme="light"] #exit h3')
      .waitFor();
    assert.equal(await frame.locator("#exit h3").textContent(), "Demo 02");
    await page.evaluate(
      () => (document.documentElement.dataset.theme = "dark"),
    );
    await frame.locator('html[data-theme="dark"] #toggle').waitFor();
    await frame.locator("#nav [data-tab=rules]").click();
    await frame.locator("#domain").fill("www.github.com");
    await frame.locator("#check").click();
    await frame.locator("#match").getByText("直连").waitFor();
    console.log("512 nodes, embedded SDK mount, live theme and form POST OK");
    assert.deepEqual(errors, []);
    console.log(
      "Synthetic preview, batch probes, mobile dark mode and layout OK",
    );
  } finally {
    if (browser) await browser.close();
    child.kill();
    await new Promise((r) => setTimeout(r, 400));
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
