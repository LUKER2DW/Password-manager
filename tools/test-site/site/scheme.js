// A line at the top of every page: which origin this is and the same page on the others.
// The ports follow README.md: 8090 plain HTTP, 8091 HTTPS with a self-signed certificate,
// 8092 HTTPS with a real certificate, 8093 the same with another origin (frames).
(() => {
  const host = location.hostname;
  const kinds = {
    "8090": ["http", "No HTTPS"],
    "8091": ["https", "HTTPS, self-signed certificate"],
    "8092": ["https", "HTTPS, real certificate"],
    "8093": ["https", "HTTPS, real certificate (another origin)"],
  };
  const [cls, text] = kinds[location.port] ||
    (location.protocol === "https:" ? ["https", "HTTPS"] : ["http", "No HTTPS"]);
  const bar = document.createElement("div");
  bar.className = "banner";
  const tag = document.createElement("span");
  tag.className = "tag " + cls;
  tag.textContent = text;
  const origin = document.createElement("span");
  origin.className = "mono";
  origin.textContent = location.origin;
  bar.append(tag, origin);
  const others = document.createElement("span");
  others.className = "note";
  others.append("Same page on: ");
  for (const [port, scheme] of [["8090", "http"], ["8091", "https"], ["8092", "https"]]) {
    if (port === location.port) continue;
    const a = document.createElement("a");
    a.href = `${scheme}://${host}:${port}${location.pathname}`;
    a.textContent = `:${port}`;
    a.style.marginRight = "8px";
    others.append(a);
  }
  bar.append(others);
  document.body.prepend(bar);
})();
