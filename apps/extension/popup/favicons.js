// Site icons from the browser's own cache of the pages it has shown (Chrome and Edge's
// `favicon` permission). Nothing is fetched from the sites themselves, so no site learns that
// its login was looked at, and no other service learns the list of sites.
//
// For a page it has no icon of, the browser answers with its grey globe rather than an error;
// that globe is recognised (compared with the one it gives for a page that can't exist) and
// the next likely page is tried, then the login's coloured initial stays. Where the browser
// has no such cache (Firefox), every lookup fails at once and the initials stay.

import { ask } from "../app.js";
import { iconPages } from "./icon-pages.js";

// First, the desktop app's own icons, when its Website icons setting is on: from its sealed
// cache (the icons it fetched itself, from each site directly), handed over as `data:` PNGs.
// The extension fetches nothing for them. The sites asked for in one moment go in one request.
const fromApp = new Map();
let batch = null;

/** The app's icon for `site` (a saved website), as a `data:` address, or `undefined`. */
export function appIcon(site) {
  if (typeof site !== "string" || !site) return Promise.resolve(undefined);
  if (fromApp.has(site)) return fromApp.get(site);
  if (!batch) {
    const sites = [];
    const answer = Promise.resolve().then(async () => {
      batch = null;
      const reply = await ask({ type: "icons", sites: sites.slice(0, 40) });
      return reply?.type === "icons" && reply.icons && typeof reply.icons === "object" ? reply.icons : {};
    });
    batch = { sites, answer };
  }
  const { sites, answer } = batch;
  if (sites.length >= 40) return Promise.resolve(undefined);
  sites.push(site);
  const found = answer.then((icons) => {
    const url = icons[site];
    return typeof url === "string" && url.startsWith("data:image/png;base64,") && url.length < 64 * 1024 ? url : undefined;
  });
  fromApp.set(site, found);
  return found;
}


const NO_PAGE = "https://no-icon.invalid/";

/** Lookups already made in this window, by pages and size. */
const found = new Map();
/** The browser's globe at each size, as pixels (or `undefined` where there is no cache). */
const globes = new Map();

const source = (page, px) => `${chrome.runtime.getURL("/_favicon/")}?pageUrl=${encodeURIComponent(page)}&size=${px}`;

function load(src) {
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => resolve(img.naturalWidth > 0 ? img : undefined);
    img.onerror = () => resolve(undefined);
    img.src = src;
  });
}

function pixels(img, px) {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = px;
    canvas.height = px;
    const context = canvas.getContext("2d", { willReadFrequently: true });
    context.drawImage(img, 0, 0, px, px);
    return context.getImageData(0, 0, px, px).data;
  } catch {
    return undefined;
  }
}

function same(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function globe(px) {
  if (!globes.has(px)) globes.set(px, load(source(NO_PAGE, px)).then((img) => (img ? pixels(img, px) : undefined)));
  return globes.get(px);
}

/** Stores only the browser's already cached favicon, as a small PNG. */
export async function cachedPng(site, page) {
  const src = await lookIcon(site, page, 32);
  const img = src ? await load(src) : undefined;
  if (!img) return undefined;
  try {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 32;
    canvas.getContext("2d").drawImage(img, 0, 0, 32, 32);
    return canvas.toDataURL("image/png");
  } catch {
    return undefined;
  }
}

/**
 * The address of the icon the browser has for `site` (trying the pages `iconPages` gives,
 * `page` being the tab in front), or `undefined` when it has none but its globe.
 */
export function lookIcon(site, page, px) {
  const pages = iconPages(site, page);
  const key = `${px}|${pages.join("|")}`;
  if (!found.has(key)) {
    found.set(
      key,
      (async () => {
        if (typeof site === "string" && site.startsWith("http://")) {
          const origin = parseHttpOrigin(site);
          const key = `vault-http:${origin}`;
          const icon = (await chrome.storage.local.get(key).catch(() => ({})))[key]?.icon;
          if (typeof icon === "string" && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(icon) && icon.length < 16 * 1024) return icon;
        }
        const own = await appIcon(site);
        if (own) return own;
        if (pages.length === 0) return undefined;
        const blank = await globe(px);
        // No globe either: this browser keeps no icons for extensions.
        if (!blank) return undefined;
        for (const candidate of pages) {
          const src = source(candidate, px);
          const img = await load(src);
          if (img && !same(pixels(img, px), blank)) return src;
        }
        return undefined;
      })(),
    );
  }
  return found.get(key);
}

function parseHttpOrigin(site) {
  try { return new URL(site).origin; } catch { return ""; }
}
