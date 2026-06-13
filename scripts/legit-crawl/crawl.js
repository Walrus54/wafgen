// Headless-browser crawl of a real application (default: OWASP Juice Shop)
// driven through the wafrec recording proxy. The browser loads the real SPA
// and we drive user-level actions (search, browse products, register, log in,
// add to basket, leave feedback); the application itself decides which HTTP
// endpoints those actions hit. That keeps the captured surface authentic — we
// never hand-list API URLs.
//
// Two independent sessions with different seeds give a train corpus and a
// held-out corpus drawn from the same distribution (same action repertoire and
// term pool, different sampling and user identity).
//
//   node crawl.js --base http://localhost:8081 --session train --rounds 12
//
const { chromium } = require("playwright");

function arg(name, def) {
  const i = process.argv.indexOf("--" + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
}

const BASE = arg("base", "http://localhost:8081");
const SESSION = arg("session", "train");
const ROUNDS = parseInt(arg("rounds", "12"), 10);

// Deterministic per-session PRNG so train and held-out runs differ but each
// is reproducible.
let seed = [...SESSION].reduce((a, c) => a + c.charCodeAt(0), 0) + 1;
function rnd() {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return seed / 0x7fffffff;
}
function pick(a) {
  return a[Math.floor(rnd() * a.length)];
}

// One shared term pool for every session. train and held-out draw from the
// SAME distribution and differ only by the per-session RNG seed (sampling
// order, user identity) — a held-out set must come from the training
// distribution, not a deliberately disjoint vocabulary, or the value-learning
// model is measured against inputs it was never meant to see.
const SEARCH_TERMS = [
  "apple",
  "juice",
  "banana",
  "cherry",
  "lemon",
  "orange",
  "sticker",
  "shirt",
  "cookie",
  "eggfruit",
  "melon",
  "green",
  "sea",
  "fruit",
  "press",
  "salt",
  "mug",
  "card",
  "holographic",
  "carrot",
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function dismissBanners(page) {
  for (const sel of [
    '[aria-label="Close Welcome Banner"]',
    ".cc-btn.cc-dismiss",
    'button:has-text("Me want it!")',
    'button:has-text("Dismiss")',
  ]) {
    try {
      const el = await page.$(sel);
      if (el) {
        await el.click({ timeout: 1500 });
        await sleep(150);
      }
    } catch (_) {}
  }
}

async function goto(page, hash) {
  try {
    await page.goto(BASE + "/#/" + hash, {
      waitUntil: "domcontentloaded",
      timeout: 15000,
    });
  } catch (_) {
    /* a slow asset shouldn't abort the round; the XHRs we want already fired */
  }
  await sleep(600);
}

// search drives the application's own search route. Pressing Enter in the
// Juice Shop search box navigates to #/search?q=<term>, which the SPA turns
// into a GET /rest/products/search?q=<term> XHR. Navigating that route is the
// same user intent, but robust against the collapsible mat-search-bar input
// not accepting fill() reliably in headless mode. We still try the real input
// first so the captured traffic includes the keystroke-driven path too.
async function search(page, term) {
  try {
    await page.click("#searchQuery", { timeout: 2000 }).catch(() => {});
    const input = await page.$(
      '#searchQuery input, input[aria-label="Search"], #mat-input-0',
    );
    if (input) {
      await input.fill(term);
      await input.press("Enter");
      await sleep(700);
    }
  } catch (_) {}
  // Authoritative path: let the app route the search itself.
  await goto(page, "search?q=" + encodeURIComponent(term));
}

async function openSomeProducts(page, n) {
  try {
    const cards = await page.$$("mat-card, .mat-mdc-card, mat-grid-tile");
    for (let i = 0; i < Math.min(n, cards.length); i++) {
      try {
        await cards[i].click({ timeout: 2000 });
        await sleep(700);
        // close the product detail dialog
        await page.keyboard.press("Escape").catch(() => {});
        await sleep(200);
      } catch (_) {}
    }
  } catch (_) {}
}

async function register(page, email, pass) {
  await goto(page, "register");
  try {
    await page.fill("#emailControl", email, { timeout: 4000 });
    await page.fill("#passwordControl", pass);
    await page.fill("#repeatPasswordControl", pass);
    // security question
    await page
      .click('#mat-select-0, mat-select[name="securityQuestion"]', {
        timeout: 3000,
      })
      .catch(() => {});
    await sleep(300);
    const opt = await page.$("mat-option");
    if (opt) await opt.click().catch(() => {});
    await page
      .fill("#securityAnswerControl", "blue", { timeout: 3000 })
      .catch(() => {});
    await page.click("#registerButton", { timeout: 3000 }).catch(() => {});
    await sleep(800);
  } catch (_) {}
}

async function login(page, email, pass) {
  await goto(page, "login");
  try {
    await page.fill("#email", email, { timeout: 4000 });
    await page.fill("#password", pass);
    await page.click("#loginButton", { timeout: 3000 });
    await sleep(900);
  } catch (_) {}
}

async function addToBasket(page, n) {
  await goto(page, "search");
  try {
    const btns = await page.$$(
      'button[aria-label="Add to Basket"], button:has-text("Add to Basket")',
    );
    for (let i = 0; i < Math.min(n, btns.length); i++) {
      try {
        await btns[i].click({ timeout: 2000 });
        await sleep(500);
      } catch (_) {}
    }
  } catch (_) {}
}

async function feedback(page, text) {
  await goto(page, "contact");
  try {
    await page.fill("#comment", text, { timeout: 4000 });
    // rating stars
    const stars = await page.$$('mat-icon:has-text("star_border"), .br-unit');
    if (stars.length)
      await stars[Math.min(3, stars.length - 1)].click().catch(() => {});
    await page.click("#submitButton", { timeout: 3000 }).catch(() => {});
    await sleep(600);
  } catch (_) {}
}

(async () => {
  const browser = await chromium.launch({ headless: true });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();

  await goto(page, "");
  await dismissBanners(page);

  const email = `crawl-${SESSION}-${Math.floor(rnd() * 100000)}@juice.test`;
  const pass = "Passw0rd!";
  await register(page, email, pass);
  await login(page, email, pass);

  for (let r = 0; r < ROUNDS; r++) {
    await goto(page, "search");
    await dismissBanners(page);
    await search(page, pick(SEARCH_TERMS));
    await openSomeProducts(page, 2 + Math.floor(rnd() * 3));
    if (r % 3 === 0) await addToBasket(page, 1 + Math.floor(rnd() * 2));
    if (r % 4 === 0) await goto(page, "about");
    if (r % 5 === 0) await feedback(page, `nice shop ${SESSION} ${r}`);
    if (r % 2 === 0) await goto(page, "photo-wall");
    process.stdout.write(".");
  }
  // basket view
  await goto(page, "basket");
  process.stdout.write("\n");

  await browser.close();
})().catch((e) => {
  console.error("crawl error:", e.message);
  process.exit(1);
});
