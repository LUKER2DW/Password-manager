// A line at the top of every page: how it was reached (plain HTTP; HTTPS on an address, with
// a certificate nobody trusts; HTTPS on a host name, with the certificate the person can
// trust) and the same page the other ways.
(() => {
  const secure = location.protocol === "https:";
  const address = /^[0-9.]+$/.test(location.hostname) || location.hostname.includes(":");
  const bar = document.createElement("div");
  bar.className = "banner";
  const tag = document.createElement("span");
  tag.className = "tag " + (secure ? "https" : "http");
  tag.textContent = !secure
    ? "No HTTPS"
    : address
      ? "HTTPS, untrusted certificate"
      : "HTTPS, the site's certificate (trusted once installed)";
  const origin = document.createElement("span");
  origin.className = "mono";
  origin.textContent = location.origin;
  bar.append(tag, origin);
  const links = document.createElement("span");
  links.className = "note";
  const add = (href, text) => {
    const a = document.createElement("a");
    a.href = href;
    a.textContent = text;
    a.style.marginRight = "10px";
    links.append(a);
  };
  const path = location.pathname + location.search;
  if (secure) add(`http://${location.host}${path}`, "Without HTTPS");
  else add(`https://${location.host}${path}`, "With HTTPS");
  fetch("/api/info").then((r) => r.json()).then((info) => {
    const port = location.port ? `:${location.port}` : "";
    const host = (info.trusted_names || [])[0];
    const ip = (info.aliases || []).find((a) => /^[0-9.]+$/.test(a));
    if (host && location.hostname !== host) add(`https://${host}${port}${path}`, `On ${host}`);
    if (ip && location.hostname !== ip) add(`https://${ip}${port}${path}`, "Untrusted HTTPS");
    if (info.trusted_certificate) add("/trust.html", "Trust this site");
  }).catch(() => {});
  bar.append(links);
  document.body.prepend(bar);
})();
