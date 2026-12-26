/* Cyberwatch — Panorama : une diapositive par année, à copier, télécharger ou exporter.
   Un seul plan de diapositive (en pouces, format 16:9) alimente l'aperçu SVG,
   le PNG et le PowerPoint : les trois sorties ne peuvent pas diverger. */
(() => {
  "use strict";
  const W = 13.333;
  const H = 7.5;
  const MARGIN = 0.5;
  const MAX_CARDS = 18;
  const MAX_STACK = 6;
  const LEGEND_SIZE = 5;
  const UNIT = 100;
  const PT = 1 / 72;
  const FONT = 'Arial, "Liberation Sans", Helvetica, sans-serif';
  const ORANGE = "#FF7900";
  const THEMES = {
    blanc: { ground: "#FFFFFF", ink: "#1F1F1F", muted: "#595959", rule: "#D9D9D9", card: "#F2F2F2", tile: "#FFFFFF" },
    noir: { ground: "#000000", ink: "#FFFFFF", muted: "#BDBDBD", rule: "#404040", card: "#1F1F1F", tile: "#FFFFFF" },
  };
  const TERRITORIES = {
    focus: { label: "La Réunion / Mayotte", title: "à La Réunion et à Mayotte", locations: ["La Réunion", "Mayotte"] },
    reunion: { label: "La Réunion", title: "à La Réunion", locations: ["La Réunion"] },
    mayotte: { label: "Mayotte", title: "à Mayotte", locations: ["Mayotte"] },
  };
  const FORMATS = { mur: "Mur de logos", frise: "Frise de l’année" };
  const MONTHS = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."];
  const THREATS = {
    "Ransomware": { label: "Rançongiciel", mark: "orange" },
    "Fuite de données": { label: "Fuite de données", mark: "ink" },
    "Intrusion": { label: "Intrusion", mark: "orange-ring" },
    "Compromission de compte / messagerie": { label: "Compte compromis", mark: "ink-ring" },
    "Phishing / fraude": { label: "Hameçonnage / fraude", mark: "ink-ring" },
    "Malware": { label: "Logiciel malveillant", mark: "ink-ring" },
    "DDoS": { label: "DDoS", mark: "ink-ring" },
    "Incident tiers": { label: "Incident tiers", mark: "ink-ring" },
  };
  const UNKNOWN_THREAT = { label: "Nature non précisée", mark: "muted" };

  const normalize = (value) => String(value ?? "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
  const threatOf = (incident) => THREATS[incident.threat] || UNKNOWN_THREAT;
  const defaults = () => ({ year: "", territory: "focus", format: "mur", theme: "blanc", candidates: false });

  /* ---------------------------------------------------------------- données */

  function catalogue(entries) {
    const index = new Map();
    (Array.isArray(entries) ? entries : []).forEach((entry) => (entry.organisations || []).forEach((name) => index.set(normalize(name), entry)));
    return (organisation) => index.get(normalize(organisation)) || { nom: String(organisation || "Organisation inconnue"), logo: "" };
  }

  /* Une revendication rattachée à un incident déjà présent ne compte pas deux fois. */
  function selectIncidents(incidents, facts, settings, lookup) {
    const locations = TERRITORIES[settings.territory].locations;
    const rows = incidents
      .filter((row) => locations.includes(row.location) && /^\d{4}-\d{2}-\d{2}/.test(String(row.date || "")))
      .filter((row) => row.admission !== "CANDIDATE" || settings.candidates)
      .sort((a, b) => a.date.localeCompare(b.date) || String(a.id).localeCompare(String(b.id)));
    const kept = new Map();
    return rows.filter((row) => {
      const name = lookup(row.org).nom;
      const related = facts?.[row.id]?.related_cases || [];
      if (related.some((link) => kept.get(link.id) === name)) return false;
      kept.set(row.id, name);
      return true;
    }).map((row) => ({ ...row, ...lookup(row.org) }));
  }

  const yearsOf = (rows) => Array.from(new Set(rows.map((row) => row.date.slice(0, 4)))).sort().reverse();

  function paginate(rows, size) {
    const pages = Math.max(1, Math.ceil(rows.length / size));
    const base = Math.floor(rows.length / pages);
    const extra = rows.length % pages;
    return Array.from({ length: pages }, (_, page) => rows.slice(page * base + Math.min(page, extra), (page + 1) * base + Math.min(page + 1, extra)));
  }

  function buildSlides(rows, settings, asOf) {
    const years = settings.year === "all" ? yearsOf(rows).reverse() : [settings.year];
    return years.flatMap((year) => {
      const yearRows = rows.filter((row) => row.date.startsWith(year));
      const pages = settings.format === "frise" ? [yearRows] : paginate(yearRows, MAX_CARDS);
      return pages.map((page, index) => ({ year, rows: page, yearRows, part: pages.length > 1 ? `${index + 1}/${pages.length}` : "", settings, asOf }));
    });
  }

  /* ------------------------------------------------------------------ texte */

  let context = null;
  function measure(text, size, bold) {
    if (!context && typeof document !== "undefined") context = document.createElement?.("canvas")?.getContext?.("2d") || null;
    if (!context) return text.length * size * PT * (bold ? 0.58 : 0.52);
    context.font = `${bold ? "700" : "400"} 100px ${FONT}`;
    return (context.measureText(text).width / 100) * size * PT;
  }

  function wrap(text, width, size, bold, maxLines) {
    const lines = [];
    let current = "";
    String(text).split(/\s+/).forEach((word) => {
      const candidate = current ? `${current} ${word}` : word;
      if (!current || measure(candidate, size, bold) <= width) current = candidate;
      else { lines.push(current); current = word; }
    });
    if (current) lines.push(current);
    const kept = lines.slice(0, maxLines);
    const last = kept.length - 1;
    const overflow = lines.length > maxLines;
    if (overflow || measure(kept[last] || "", size, bold) > width) {
      let tail = overflow ? lines.slice(last).join(" ") : kept[last];
      while (tail.length > 1 && measure(`${tail}…`, size, bold) > width) tail = tail.slice(0, -1).trimEnd();
      kept[last] = `${tail}…`;
    }
    return kept;
  }

  const initials = (name) => {
    const words = name.split(/[\s.'’-]+/).filter((word) => word && !["de", "du", "des", "la", "le", "les", "l", "d", "à"].includes(word.toLowerCase()));
    return /^[A-Z0-9]{2,4}$/.test(words[0] || "") ? words[0] : words.slice(0, 2).map((word) => word[0].toUpperCase()).join("");
  };

  /* ------------------------------------------------------- plan de la diapo */

  function planner(theme) {
    const items = [];
    const text = (value, x, y, width, size, options = {}) => {
      const lines = wrap(value, width, size, options.bold, options.lines || 1);
      const lineHeight = size * PT * 1.2;
      items.push({ type: "text", lines, x, y, w: width, h: lineHeight * lines.length, size, lineHeight, bold: Boolean(options.bold), color: options.color || theme.ink, align: options.align || "left" });
      return lineHeight * lines.length;
    };
    const rect = (x, y, w, h, options = {}) => items.push({ type: "rect", x, y, w, h, fill: options.fill || "", stroke: options.stroke || "", width: options.width || 0.75, radius: options.radius || 0, dash: Boolean(options.dash) });
    const mark = (kind, x, y, d) => {
      const color = kind.startsWith("orange") ? ORANGE : kind.startsWith("ink") ? theme.ink : theme.muted;
      const hollow = kind.endsWith("ring") || kind === "muted";
      const inset = hollow ? 0.01 : 0;
      items.push({ type: "dot", x: x + inset, y: y + inset, w: d - 2 * inset, h: d - 2 * inset, fill: hollow ? "" : color, stroke: hollow ? color : "", width: 1.5 });
    };
    const logo = (row, x, y, w, h, padding) => {
      if (row.logo) items.push({ type: "logo", file: row.logo, name: row.nom, x: x + padding, y: y + padding, w: w - 2 * padding, h: h - 2 * padding });
      else {
        const letters = initials(row.nom);
        const size = Math.min(28, h * 0.42 / PT, 28 * (w - 0.16) / measure(letters, 28, true));
        items.push({ type: "text", lines: [letters], x, y: y + (h - size * PT * 1.2) / 2, w, h: size * PT * 1.2, size, lineHeight: size * PT * 1.2, bold: true, color: "#1F1F1F", align: "center" });
      }
    };
    return { items, text, rect, mark, logo };
  }

  function drawFrame(plan, slide, theme) {
    const { year, yearRows, settings, asOf, part } = slide;
    const names = new Set(yearRows.map((row) => row.nom));
    const candidates = yearRows.filter((row) => row.admission === "CANDIDATE").length;
    const places = TERRITORIES[settings.territory].locations;
    const counts = places.length > 1 ? places.map((place) => `${place} ${yearRows.filter((row) => row.location === place).length}`) : [];
    const subtitle = [`${names.size} organisation${names.size > 1 ? "s" : ""}`, ...counts, candidates ? `dont ${candidates} à confirmer` : "", part].filter(Boolean).join("  ·  ");
    plan.rect(MARGIN, 0.47, 0.09, 0.78, { fill: ORANGE });
    plan.text(`Cyberattaques ${TERRITORIES[settings.territory].title}`, MARGIN + 0.25, 0.42, 9.8, 26, { bold: true });
    plan.text(subtitle, MARGIN + 0.25, 0.95, 9.8, 13, { color: theme.muted });
    plan.rect(W - MARGIN - 1.65, 0.47, 1.65, 0.78, { fill: ORANGE });
    plan.items.push({ type: "text", lines: [year], x: W - MARGIN - 1.65, y: 0.58, w: 1.65, h: 0.56, size: 32, lineHeight: 0.56, bold: true, color: "#000000", align: "center" });

    const top = H - 0.62;
    plan.rect(MARGIN, top, W - 2 * MARGIN, 0.01, { fill: theme.rule });
    const totals = new Map();
    yearRows.forEach((row) => { const threat = threatOf(row); totals.set(threat, (totals.get(threat) || 0) + 1); });
    const ranked = Array.from(totals).sort((a, b) => b[1] - a[1]);
    const others = ranked.splice(ranked.length > LEGEND_SIZE ? LEGEND_SIZE - 1 : LEGEND_SIZE);
    if (others.length) ranked.push([{ label: "Autres", mark: "ink-ring" }, others.reduce((sum, entry) => sum + entry[1], 0)]);
    let x = MARGIN;
    ranked.forEach(([threat, count]) => {
      const label = `${threat.label} (${count})`;
      plan.mark(threat.mark, x, top + 0.215, 0.12);
      const width = measure(label, 10, false) + 0.06;
      plan.text(label, x + 0.18, top + 0.19, width, 10);
      x += width + 0.36;
    });
    if (candidates) {
      plan.rect(x, top + 0.2, 0.2, 0.14, { stroke: ORANGE, width: 1, dash: true, radius: 0.02 });
      plan.text("À confirmer", x + 0.28, top + 0.19, 1.1, 10);
    }
    plan.text(`Source : Cyberwatch${asOf ? `, ${asOf}` : ""}`, W - MARGIN - 2.4, top + 0.19, 2.4, 10, { color: theme.muted, align: "right" });
  }

  const cardColumns = (count) => count <= 4 ? Math.max(count, 3) : count <= 8 ? 4 : count <= 15 ? 5 : 6;

  function drawWall(plan, slide, theme) {
    const { rows } = slide;
    const columns = cardColumns(rows.length);
    const lines = Math.max(1, Math.ceil(rows.length / columns));
    const gap = 0.16;
    const top = 1.55;
    const height = Math.min(2.55, (H - 0.62 - 0.2 - top - gap * (lines - 1)) / lines);
    const width = (W - 2 * MARGIN - gap * (columns - 1)) / columns;
    const inner = width - 0.24;
    rows.forEach((row, index) => {
      const x = MARGIN + (index % columns) * (width + gap);
      const y = top + Math.floor(index / columns) * (height + gap);
      const candidate = row.admission === "CANDIDATE";
      const threat = threatOf(row);
      const [, month, day] = row.date.slice(0, 10).split("-").map(Number);
      const date = `${day} ${MONTHS[month - 1]}`;
      const tile = height - 0.78;
      plan.rect(x, y, width, height, { fill: theme.card, stroke: candidate ? ORANGE : theme.rule, width: candidate ? 1.5 : 0.75, dash: candidate, radius: 0.07 });
      plan.rect(x + 0.06, y + 0.06, width - 0.12, tile, { fill: theme.tile, radius: 0.05 });
      plan.logo(row, x + 0.06, y + 0.06, width - 0.12, tile, 0.1);
      const base = y + tile + 0.13;
      plan.text(row.nom, x + 0.12, base, inner, 12, { bold: true });
      const dateWidth = measure(date, 9, false) + 0.04;
      plan.mark(threat.mark, x + 0.13, base + 0.245, 0.1);
      plan.text(threat.label + (row.threat_status?.status === "claimed" ? " (revendiqué)" : ""), x + 0.29, base + 0.215, inner - 0.17 - dateWidth - 0.05, 9.5);
      plan.text(date, x + width - 0.12 - dateWidth, base + 0.22, dateWidth, 9, { color: theme.muted, align: "right" });
      const sector = String(row.sector || "") && row.sector !== "Inconnu" ? row.sector : "Secteur non déterminé";
      plan.text(candidate ? `À confirmer · ${sector}` : sector, x + 0.12, base + 0.395, inner, 9, { color: theme.muted });
    });
  }

  function drawTimeline(plan, slide, theme) {
    const stacks = MONTHS.map((_, month) => slide.rows.filter((row) => Number(row.date.slice(5, 7)) === month + 1));
    const deepest = Math.min(MAX_STACK, Math.max(1, ...stacks.map((stack) => stack.length)));
    const column = (W - 2 * MARGIN) / 12;
    const axis = H - 1.2;
    const label = 0.32;
    const tile = Math.min(0.92, (axis - 1.6) / deepest - label - 0.12);
    plan.rect(MARGIN, axis, W - 2 * MARGIN, 0.035, { fill: ORANGE });
    stacks.forEach((stack, month) => {
      const x = MARGIN + month * column;
      plan.text(MONTHS[month], x, axis + 0.12, column, 12, { bold: true, color: stack.length ? theme.ink : theme.muted, align: "center" });
      const shown = stack.length > MAX_STACK ? stack.slice(0, MAX_STACK - 1) : stack;
      let bottom = axis - 0.1;
      shown.forEach((row) => {
        const y = bottom - label - tile;
        const left = x + (column - tile) / 2;
        const candidate = row.admission === "CANDIDATE";
        plan.rect(left, y, tile, tile, { fill: theme.tile, stroke: candidate ? ORANGE : theme.rule, width: candidate ? 1.75 : 1, dash: candidate, radius: 0.09 });
        plan.logo(row, left, y, tile, tile, 0.09);
        const size = Math.min(0.17, tile * 0.24);
        plan.items.push({ type: "dot", x: left + tile - size * 0.72, y: y - size * 0.28, w: size, h: size, fill: theme.ground, stroke: "" });
        plan.mark(threatOf(row).mark, left + tile - size * 0.72 + 0.025, y - size * 0.28 + 0.025, size - 0.05);
        plan.text(row.nom, x + 0.02, y + tile + 0.03, column - 0.04, 8.5, { bold: true, align: "center", lines: 2 });
        bottom = y - 0.12;
      });
      if (stack.length > shown.length) plan.text(`+ ${stack.length - shown.length} autres`, x, bottom - 0.25, column, 10, { bold: true, align: "center" });
    });
  }

  function composeSlide(slide) {
    const theme = THEMES[slide.settings.theme];
    const plan = planner(theme);
    drawFrame(plan, slide, theme);
    if (slide.settings.format === "frise") drawTimeline(plan, slide, theme);
    else drawWall(plan, slide, theme);
    return { ground: theme.ground, items: plan.items };
  }

  const fit = (item, size) => {
    const ratio = Math.min(item.w / size.width, item.h / size.height);
    const w = size.width * ratio;
    const h = size.height * ratio;
    return { x: item.x + (item.w - w) / 2, y: item.y + (item.h - h) / 2, w, h };
  };

  /* ---------------------------------------------------------- sortie : SVG */

  function toSvg(scene, logos, label) {
    const n = (value) => Number((value * UNIT).toFixed(2));
    const paint = (item) => `fill="${item.fill || "none"}"${item.stroke ? ` stroke="${item.stroke}" stroke-width="${n(item.width * PT)}"${item.dash ? ` stroke-dasharray="${n(0.06)} ${n(0.04)}"` : ""}` : ""}`;
    const body = scene.items.map((item) => {
      if (item.type === "rect") return `<rect x="${n(item.x)}" y="${n(item.y)}" width="${n(item.w)}" height="${n(item.h)}" rx="${n(item.radius)}" ${paint(item)}/>`;
      if (item.type === "dot") return `<circle cx="${n(item.x + item.w / 2)}" cy="${n(item.y + item.h / 2)}" r="${n(item.w / 2)}" ${paint(item)}/>`;
      if (item.type === "logo") {
        const image = logos.get(item.file);
        if (!image) return "";
        const box = fit(item, image);
        return `<image href="${image.data}" x="${n(box.x)}" y="${n(box.y)}" width="${n(box.w)}" height="${n(box.h)}"/>`;
      }
      const anchor = { left: "start", center: "middle", right: "end" }[item.align];
      const x = item.x + (item.align === "center" ? item.w / 2 : item.align === "right" ? item.w : 0);
      return `<text x="${n(x)}" font-size="${n(item.size * PT)}" font-weight="${item.bold ? 700 : 400}" text-anchor="${anchor}" fill="${item.color}">${item.lines.map((line, index) => `<tspan x="${n(x)}" y="${n(item.y + item.lineHeight * (index + 0.8))}">${esc(line)}</tspan>`).join("")}</text>`;
    }).join("");
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n(W)} ${n(H)}" role="img" aria-label="${esc(label)}" font-family='${FONT}'><rect width="${n(W)}" height="${n(H)}" fill="${scene.ground}"/>${body}</svg>`;
  }

  /* ---------------------------------------------------------- sortie : PNG */

  async function toPng(svg) {
    const image = new Image();
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg.replace("<svg ", '<svg width="2667" height="1500" '))}`;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = 2667;
    canvas.height = 1500;
    canvas.getContext("2d").drawImage(image, 0, 0, canvas.width, canvas.height);
    return new Promise((resolve, reject) => canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error("PNG indisponible")), "image/png"));
  }

  /* --------------------------------------------------- sortie : PowerPoint */

  function fillPowerpoint(deck, slides, logos) {
    deck.layout = "LAYOUT_WIDE";
    deck.title = "Cyberwatch — Panorama";
    deck.theme = { headFontFace: "Arial", bodyFontFace: "Arial" };
    const hex = (color) => color.replace("#", "");
    slides.forEach((slide) => {
      const scene = composeSlide(slide);
      const page = deck.addSlide();
      page.background = { color: hex(scene.ground) };
      scene.items.forEach((item) => {
        const box = { x: item.x, y: item.y, w: item.w, h: item.h };
        if (item.type === "text") {
          page.addText(item.lines.join(" "), { ...box, fontFace: "Arial", fontSize: item.size, bold: item.bold, color: hex(item.color), align: item.align, valign: "top", margin: 0, wrap: item.lines.length > 1 });
        } else if (item.type === "logo") {
          const image = logos.get(item.file);
          if (image) page.addImage({ data: image.data, altText: `Logo ${item.name}`, ...fit(item, image) });
        } else {
          const shape = item.type === "dot" ? "ellipse" : item.radius ? "roundRect" : "rect";
          page.addShape(shape, {
            ...box,
            ...(item.radius ? { rectRadius: item.radius } : {}),
            fill: item.fill ? { color: hex(item.fill) } : { type: "none" },
            ...(item.stroke ? { line: { color: hex(item.stroke), width: item.width, dashType: item.dash ? "dash" : "solid" } } : {}),
          });
        }
      });
      page.addNotes(["Sources", ...slide.rows.map((row) => {
        const link = (row.source_links || []).map((source) => source.url).find((url) => /^https?:\/\//.test(url || "") && !/\.onion(\/|$)/.test(url));
        return `${row.nom} (${row.date.slice(0, 10)}) : ${link || "publication directe indisponible"}`;
      })].join("\n"));
    });
    return deck;
  }

  /* --------------------------------------------------------------- page */

  const cache = { lookup: null, logos: new Map(), library: null };

  async function loadCatalogue() {
    if (cache.lookup) return cache.lookup;
    const response = await fetch("assets/logos/index.json", { cache: "no-cache" });
    if (!response.ok) throw new Error(`Catalogue des logos : ${response.status}`);
    cache.lookup = catalogue(await response.json());
    return cache.lookup;
  }

  async function loadLogo(file) {
    if (!file || cache.logos.has(file)) return;
    try {
      const response = await fetch(`assets/logos/${encodeURIComponent(file)}`);
      if (!response.ok) throw new Error(String(response.status));
      const blob = await response.blob();
      const data = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(blob);
      });
      const image = new Image();
      image.src = data;
      await image.decode();
      cache.logos.set(file, { data, width: image.naturalWidth, height: image.naturalHeight });
    } catch (error) { console.error(`Cyberwatch : logo illisible (${file})`, error); }
  }

  function loadLibrary() {
    if (!cache.library) cache.library = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "assets/vendor/pptxgen.bundle.js?v=4.0.1";
      script.onload = () => resolve(window.PptxGenJS);
      script.onerror = () => { cache.library = null; script.remove(); reject(new Error("Export PowerPoint indisponible")); };
      document.head.appendChild(script);
    });
    return cache.library;
  }

  function save(blob, name) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  }

  const view = { slides: [], page: 0, svg: "", token: 0, available: true };
  const $ = (selector) => document.querySelector(selector);
  const say = (message) => { $("#p-status").textContent = message; };
  const options = (entries, current) => entries.map(([value, label]) => `<option value="${esc(value)}"${value === current ? " selected" : ""}>${esc(label)}</option>`).join("");
  const fileName = (extension) => {
    const slide = view.slides[view.page];
    const { territory, format, theme, year } = slide.settings;
    return `cyberattaques-${territory === "focus" ? "reunion-mayotte" : territory}-${extension === "pptx" && year === "all" ? "toutes-annees" : slide.year}-${format}-${theme}${extension === "png" && slide.part ? `-${slide.part[0]}` : ""}.${extension}`;
  };

  function showSlide() {
    const slide = view.slides[view.page];
    $("#p-actions").hidden = !slide;
    $("#p-pager").hidden = view.slides.length < 2;
    if (!slide) { $("#p-board").innerHTML = `<p class="empty-state">${view.available ? "Aucun incident publié dans ce périmètre." : "Données indisponibles. Actualisez la page."}</p>`; return; }
    view.svg = toSvg(composeSlide(slide), cache.logos, `Cyberattaques ${TERRITORIES[slide.settings.territory].title} en ${slide.year} : ${slide.rows.map((row) => row.nom).join(", ")}`);
    $("#p-board").innerHTML = view.svg;
    $("#p-page").textContent = `Diapositive ${view.page + 1} sur ${view.slides.length}`;
    $('[data-panorama-page="-1"]').disabled = view.page === 0;
    $('[data-panorama-page="1"]').disabled = view.page === view.slides.length - 1;
  }

  async function render({ incidents, facts, settings, asOf, available }) {
    const token = ++view.token;
    const lookup = await loadCatalogue().catch((error) => { console.error("Cyberwatch :", error); return catalogue([]); });
    const rows = selectIncidents(incidents, facts, settings, lookup);
    const years = yearsOf(rows);
    if (!(settings.year === "all" && years.length > 1) && !years.includes(settings.year)) settings.year = years[0] || "";
    await Promise.all(Array.from(new Set(rows.map((row) => row.logo))).map(loadLogo));
    if (token !== view.token) return;
    $("#p-year").innerHTML = options([...years.map((year) => [year, year]), ...(years.length > 1 ? [["all", "Toutes les années"]] : [])], settings.year);
    $("#p-territory").innerHTML = options(Object.entries(TERRITORIES).map(([key, value]) => [key, value.label]), settings.territory);
    $("#p-format").innerHTML = options(Object.entries(FORMATS), settings.format);
    $("#p-theme").value = settings.theme;
    $("#p-candidates").checked = settings.candidates;
    view.slides = settings.year ? buildSlides(rows, { ...settings }, asOf) : [];
    view.page = 0;
    view.available = available;
    showSlide();
    say(cache.lookup && rows.every((row) => !row.logo || cache.logos.has(row.logo)) ? "" : "Des logos n’ont pas pu être chargés. Actualisez la page avant d’exporter.");
  }

  async function run(button, pending, action) {
    button.disabled = true;
    say(pending);
    try { say(await action()); }
    catch (error) { console.error("Cyberwatch :", error); say("L’export a échoué. Réessayez ou utilisez une autre sortie."); }
    finally { button.disabled = false; }
  }

  function bind(settings, changed) {
    [["year", "value"], ["territory", "value"], ["format", "value"], ["theme", "value"], ["candidates", "checked"]].forEach(([key, property]) => $(`#p-${key}`).addEventListener("change", (event) => { settings()[key] = event.target[property]; changed(); }));
    $("#p-pager").addEventListener("click", (event) => {
      const button = event.target.closest("[data-panorama-page]");
      if (button && !button.disabled) { view.page += Number(button.dataset.panoramaPage); showSlide(); }
    });
    $("#p-copy").addEventListener("click", (event) => run(event.currentTarget, "Copie…", async () => {
      if (!navigator.clipboard?.write || !window.ClipboardItem) return "Ce navigateur ne permet pas la copie. Téléchargez le PNG.";
      await navigator.clipboard.write([new ClipboardItem({ "image/png": toPng(view.svg) })]);
      return "Image copiée.";
    }));
    $("#p-png").addEventListener("click", (event) => run(event.currentTarget, "Préparation du PNG…", async () => { save(await toPng(view.svg), fileName("png")); return "PNG téléchargé."; }));
    $("#p-pptx").addEventListener("click", (event) => run(event.currentTarget, "Préparation du PowerPoint…", async () => {
      const Library = await loadLibrary();
      const deck = fillPowerpoint(new Library(), view.slides, cache.logos);
      save(await deck.write({ outputType: "blob" }), fileName("pptx"));
      return "PowerPoint téléchargé.";
    }));
  }

  globalThis.CyberwatchPanorama = { TERRITORIES, FORMATS, THEMES, defaults, catalogue, selectIncidents, yearsOf, buildSlides, composeSlide, toSvg, fillPowerpoint, render, bind };
})();
