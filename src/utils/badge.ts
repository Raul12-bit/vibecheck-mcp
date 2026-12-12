import { gradeFor } from "../scanners/runner.js";

export interface BadgeInput {
  score: number;
  criticalCount: number;
  projectName?: string;
}

export interface BadgeOutput {
  svg: string;
  social: string;
  score: number;
  grade: string;
  color: string;
}

/** Approximate Verdana 11px advance widths — enough for shields-style badge sizing. */
function textWidth(text: string): number {
  let w = 0;
  for (const ch of text) {
    if (/[il.,:;|!'`]/.test(ch)) w += 3.3;
    else if (/[fjrt\-/()[\]]/.test(ch)) w += 4.6;
    else if (/[mwMW@%]/.test(ch)) w += 10.2;
    else if (/[A-Z0-9]/.test(ch)) w += 7.4;
    else if (ch === " ") w += 3.9;
    else w += 6.6;
  }
  return Math.ceil(w);
}

function escapeXml(s: string): string {
  return s.replace(/[<>&"']/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&apos;" })[c] ?? c);
}

export function badgeColor(score: number, criticalCount: number): string {
  if (criticalCount > 0) return "#e05d44";
  if (score >= 90) return "#2ea44f";
  if (score >= 75) return "#97ca00";
  if (score >= 60) return "#dfb317";
  if (score >= 40) return "#fe7d37";
  return "#e05d44";
}

function normalize(input: BadgeInput): { score: number; critical: number; name: string } {
  const score = Number.isFinite(input.score) ? Math.round(Math.max(0, Math.min(100, input.score))) : 0;
  const critical = Number.isFinite(input.criticalCount) ? Math.max(0, Math.floor(input.criticalCount)) : 0;
  const rawName = (input.projectName ?? "").replace(/[\r\n\t]+/g, " ").trim();
  const name = rawName.length > 40 ? `${rawName.slice(0, 39)}…` : rawName;
  return { score, critical, name };
}

/** A crisp, shields.io-style SVG: `Vibe-Checked | 92/100`. */
export function generateBadgeSvg(input: BadgeInput): string {
  const { score, critical } = normalize(input);
  const label = "Vibe-Checked";
  const value = `${score}/100`;
  const color = badgeColor(score, critical);
  const lw = textWidth(label) + 12;
  const vw = textWidth(value) + 12;
  const total = lw + vw;
  const title = `${label}: ${value}${critical > 0 ? ` (${critical} critical)` : ""}`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img" aria-label="${escapeXml(title)}">`,
    `<title>${escapeXml(title)}</title>`,
    `<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`,
    `<clipPath id="r"><rect width="${total}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `<g clip-path="url(#r)">`,
    `<rect width="${lw}" height="20" fill="#555"/>`,
    `<rect x="${lw}" width="${vw}" height="20" fill="${color}"/>`,
    `<rect width="${total}" height="20" fill="url(#s)"/>`,
    `</g>`,
    `<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">`,
    `<text x="${lw / 2}" y="15" fill="#010101" fill-opacity=".3">${label}</text>`,
    `<text x="${lw / 2}" y="14">${label}</text>`,
    `<text x="${lw + vw / 2}" y="15" fill="#010101" fill-opacity=".3">${value}</text>`,
    `<text x="${lw + vw / 2}" y="14">${value}</text>`,
    `</g>`,
    `</svg>`,
  ].join("");
}

/** Two-line share text that fits in a single X/Twitter post. */
export function generateSocialSummary(input: BadgeInput): string {
  const { score, critical, name } = normalize(input);
  const grade = gradeFor(score);
  const subject = name || "My app";
  const line1 =
    critical > 0
      ? `🚨 ${subject} scored ${score}/100 (${grade}) on its Vibe-Check — ${critical} critical issue${critical === 1 ? "" : "s"} caught before deploy.`
      : score >= 90
        ? `✅ ${subject} passed its Vibe-Check: ${score}/100 (${grade}), zero critical issues. Ready to ship.`
        : `🛠️ ${subject} scored ${score}/100 (${grade}) on its Vibe-Check — zero critical issues, a few fixes before launch.`;
  const line2 = "Audited 100% locally with vibecheck-mcp. Ship fast, but check the vibes. #vibecoding #buildinpublic";
  return `${line1}\n${line2}`;
}

export function generateBadge(input: BadgeInput): BadgeOutput {
  const { score, critical } = normalize(input);
  return {
    svg: generateBadgeSvg(input),
    social: generateSocialSummary(input),
    score,
    grade: gradeFor(score),
    color: badgeColor(score, critical),
  };
}
