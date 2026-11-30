// A line at the top of every page: how this page was reached (plain HTTP or HTTPS with the
// site's self-signed certificate) and the same page the other way, on the same port.
(() => {
  const secure = location.protocol === "https:";
  const bar = document.createElement("div");
  bar.className = "banner";
  const tag = document.createElement("span");
  tag.className = "tag " + (secure ? "https" : "http");
  tag.textContent = secure ? "HTTPS, self-signed certificate" : "No HTTPS";
  const origin = document.createElement("span");
  origin.className = "mono";
  origin.textContent = location.origin;
  const other = document.createElement("a");
  other.href = `${secure ? "http" : "https"}://${location.host}${location.pathname}`;
  other.textContent = secure ? "Same page without HTTPS" : "Same page with HTTPS";
  bar.append(tag, origin, other);
  document.body.prepend(bar);
})();
