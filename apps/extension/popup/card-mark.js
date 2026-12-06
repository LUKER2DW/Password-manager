const SVG = "http://www.w3.org/2000/svg";

/**
 * A card network's mark, drawn as the app draws it (a small card): Mastercard's two circles,
 * the others' names in their colours. A card of no known network gets a plain card.
 */
export function cardMark(brand) {
  const mark = document.createElement("span");
  const key = String(brand || "").toLowerCase().replace(/[^a-z]/g, "");
  mark.className = `card-mark ${key || "plain"}`;
  mark.setAttribute("aria-hidden", "true");
  if (key === "mastercard" || key === "maestro") {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 16");
    for (const [cx, fill] of [
      ["9", key === "maestro" ? "#0099DF" : "#EB001B"],
      ["15", key === "maestro" ? "#EB001B" : "#F79E1B"],
    ]) {
      const circle = document.createElementNS(SVG, "circle");
      circle.setAttribute("cx", cx);
      circle.setAttribute("cy", "8");
      circle.setAttribute("r", "5.2");
      circle.setAttribute("fill", fill);
      circle.setAttribute("fill-opacity", "0.92");
      svg.append(circle);
    }
    mark.append(svg);
    return mark;
  }
  const words = {
    visa: "VISA",
    americanexpress: "AMEX",
    elo: "elo",
    hipercard: "Hiper",
    discover: "DISC",
    dinersclub: "Diners",
    jcb: "JCB",
  };
  mark.textContent = words[key] ?? "";
  return mark;
}
