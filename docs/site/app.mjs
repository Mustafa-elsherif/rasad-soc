// Draws the triage comparison and replays the alert queue of any recording.
const $ = (id) => document.getElementById(id);
const pct = (x) => Math.round(x * 100) + "%";
const make = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const LEVELS = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };

const [results, recs] = await Promise.all([fetch("results.json").then((r) => r.json()), fetch("recordings.json").then((r) => r.json())]);

// fired rows: [title, level, other recordings it fired in, alerts, names the technique, techniques]
const ORDERS = {
  "Level, then rarity": (r) => [-LEVELS[r[1]] || 0, r[2]],
  "Rarity, then level": (r) => [r[2], -LEVELS[r[1]] || 0],
  "Rarity": (r) => [r[2]],
  "Sigma level": (r) => [-LEVELS[r[1]] || 0],
  "Most alerts first": (r) => [-r[3]],
};
const cmp = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };

$("h-caught").textContent = `${results.detected} of ${results.recordings}`;
$("h-level").textContent = pct(results.triage["Sigma level"].first);
$("h-best").textContent = pct(results.triage["Level, then rarity"].first);

const bestName = Object.entries(results.triage).sort((a, b) => b[1].first - a[1].first)[0][0];
$("orders").replaceChildren(...Object.keys(ORDERS).map((name) => {
  const t = results.triage[name], row = make("div", "order" + (name === bestName ? " best" : ""));
  const bar = make("div", "bar"), three = make("i"), first = make("i", "first");
  three.style.width = pct(t.top_3); first.style.width = pct(t.first);
  bar.append(three, first);
  bar.setAttribute("role", "img");
  bar.setAttribute("aria-label", `${name}: right alert first in ${pct(t.first)} of caught attacks, in the top three in ${pct(t.top_3)}`);
  const num = make("span"); num.append(make("strong", "", pct(t.first)), `top 3: ${pct(t.top_3)}`);
  row.append(make("b", "", name), bar, num);
  return row;
}));
const legend = make("p", "note", `Bright: the right alert is first. Grey: it is in the top three. Across the ${results.triage["Sigma level"].recordings} caught attacks.`);
$("orders").after(legend);

const select = $("rec"), order = $("order");
const caught = recs.filter((r) => r.fired.some((f) => f[4]));
select.replaceChildren(...recs.map((r, i) => { const o = make("option", "", r.title + (r.fired.some((f) => f[4]) ? "" : " (missed)")); o.value = i; return o; }));
order.replaceChildren(...Object.keys(ORDERS).map((n) => { const o = make("option", "", n); o.value = n; return o; }));
function queue() {
  const rec = recs[Number(select.value)], key = ORDERS[order.value];
  const rows = [...rec.fired].sort((a, b) => cmp(key(a), key(b)) || a[0].localeCompare(b[0]));
  $("rec-note").textContent = `${rec.id} · technique ${rec.techniques.filter((t) => !t.includes(".")).join(", ")} · ${rows.length} rules fired, ${rows.reduce((s, r) => s + r[3], 0).toLocaleString("en")} alerts`;
  $("queue").replaceChildren(...(rows.length ? rows : [null]).map((r) => {
    if (!r) return make("li", "", "No rule fired on this recording.");
    const li = make("li", r[4] ? "hit" : ""), body = make("div");
    body.append(make("h3", "", r[0]), make("small", "", `${r[3]} alert${r[3] === 1 ? "" : "s"} · fired in ${r[2]} of the other ${recs.length - 1} · ${r[5].filter((t) => !t.includes(".")).join(", ") || "no technique"}${r[4] ? " · names the attack" : ""}`));
    li.append(body, make("span", "level " + r[1], r[1]));
    return li;
  }));
}
select.addEventListener("change", queue); order.addEventListener("change", queue);
select.value = String(recs.indexOf(caught.find((r) => /mimikatz/i.test(r.title)) || caught[0]));
queue();

$("tactics").replaceChildren(...Object.entries(results.by_tactic).sort((a, b) => b[1].detected / b[1].recordings - a[1].detected / a[1].recordings).map(([name, t]) => {
  const row = make("div", "tactic"), bar = make("div", "bar"), fill = make("i");
  fill.style.width = pct(t.detected / t.recordings); bar.append(fill);
  bar.setAttribute("role", "img"); bar.setAttribute("aria-label", `${name}: ${t.detected} of ${t.recordings} caught`);
  row.append(make("span", "", name), bar, make("span", "", `${t.detected} of ${t.recordings}`));
  row.firstChild.style.textAlign = "start"; row.firstChild.style.font = "inherit"; row.firstChild.style.color = "inherit";
  return row;
}));
const missed = results.per_recording.filter((r) => !r.detected);
$("missed-note").textContent = `${missed.length} recordings set off no rule that names their technique. In ${missed.filter((r) => r.rules_fired === 0).length} of them no rule fired at all; in the rest, only unrelated ones did.`;
$("missed").replaceChildren(...missed.map((r) => { const li = make("li", "", r.title); li.append(make("small", "", r.techniques.filter((t) => !t.includes(".")).join(", "))); return li; }));

$("levels").replaceChildren(...Object.entries(results.by_level).map(([level, v]) => {
  const row = make("div", "tactic"), bar = make("div", "bar"), fill = make("i");
  fill.style.width = pct(v.share); fill.style.background = "var(--hit)"; bar.append(fill);
  bar.setAttribute("role", "img"); bar.setAttribute("aria-label", `${level}: ${pct(v.share)} of ${v.firings} firings name the attack`);
  row.append(make("span", "", level), bar, make("span", "", `${pct(v.share)} of ${v.firings}`));
  row.firstChild.style.textAlign = "start"; row.firstChild.style.font = "inherit"; row.firstChild.style.color = "inherit";
  return row;
}));
const dep = results.deployed;
$("deployed").textContent = `With medium and above only: ${dep["medium and above"].caught} of ${results.recordings} caught, a median of ${dep["medium and above"].median_alerts} alerts per recording instead of ${results.median_alerts}. High and critical only: ${dep["high and critical only"].caught}. Only rules SigmaHQ marks stable: ${dep["stable only"].caught}.`;
