// GET /api/meta -- static labels for the UI (taxonomy, weakness classes, sources, tiers, categories).
import { json } from "../../src/shared/api";
import { WEAKNESS_CLASSES } from "../../src/shared/classify";
import { SOURCES } from "../../src/shared/sources";
import { ECOSYSTEM_LABELS, FAMILIES, TECHS } from "../../src/shared/taxonomy";
import { CATEGORIES, TIERS } from "../../src/shared/types";

export const onRequestGet = () =>
  json(
    {
      tiers: TIERS,
      categories: CATEGORIES,
      families: FAMILIES,
      techs: TECHS.map((t) => ({ id: t.id, label: t.label, family: t.family })),
      weaknesses: WEAKNESS_CLASSES,
      ecosystems: ECOSYSTEM_LABELS,
      sources: SOURCES.map((s) => ({ id: s.id, name: s.name, group: s.group, url: s.url })),
    },
    { maxAge: 3600 },
  );
