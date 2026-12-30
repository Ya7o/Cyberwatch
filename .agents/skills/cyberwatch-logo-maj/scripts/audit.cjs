"use strict";

const fs = require("node:fs");
const path = require("node:path");
const assets = path.resolve(__dirname, "../../../../assets");
require(path.join(assets, "dashboard-panorama.js"));
const api = globalThis.CyberwatchPanorama;
const entries = require(path.join(assets, "logos/index.json"));
const rows = api.selectIncidents(
  require(path.join(assets, "data/incidents.json")),
  require(path.join(assets, "data/facts.json")),
  { ...api.defaults(), territory: "focus", candidates: true },
  api.catalogue(entries)
);

const png = Buffer.from("89504e470d0a1a0a", "hex");
const missing = [];
for (const row of rows) {
  let reason = "Logo non renseigné";
  if (row.logo) {
    const file = path.join(assets, "logos", row.logo);
    if (!fs.existsSync(file)) reason = "Fichier absent";
    else if (!fs.readFileSync(file).subarray(0, png.length).equals(png)) reason = "Signature PNG invalide";
    else continue;
  }
  missing.push([row.admission, row.date, row.location, row.org, row.id, reason]);
}
console.log("Statut\tDate\tTerritoire\tOrganisation\tIncident\tMotif");
for (const item of missing.reverse()) console.log(item.join("\t"));
console.log(missing.length, "incident(s) sans logo exploitable sur", rows.length);
