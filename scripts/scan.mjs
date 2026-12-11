// Escaneo de seguridad en un solo script, sin dependencias externas (Node 18+).
//   1) npm audit               -> vulnerabilidades en dependencias
//   2) OSV.dev                 -> segunda fuente + alias CVE
//   3) CISA KEV + FIRST EPSS   -> priorizacion
//   4) Busqueda de secretos    -> claves y tokens subidos por error
// Mide el tiempo de cada etapa y falla (exit 1) si la "puerta" se activa.
//
// Solo se envian a servicios externos nombres de paquetes publicos, versiones y CVE ids.

import { execSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, relative } from 'node:path';

const ROOT = process.cwd();
const RESULTS = join(ROOT, 'results');
mkdirSync(RESULTS, { recursive: true });

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
const GATE_MIN_SEVERITY = 3; // High o superior
const timings = {};

async function timed(name, fn) {
  const t0 = performance.now();
  try {
    return await fn();
  } finally {
    timings[name] = Math.round(performance.now() - t0);
  }
}

// ---------- 1) npm audit ----------
function runNpmAudit() {
  let out;
  try {
    out = execSync('npm audit --json', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  } catch (e) {
    out = e.stdout; // npm audit sale con codigo != 0 cuando hay hallazgos
  }
  const json = JSON.parse(out);
  writeFileSync(join(RESULTS, 'npm-audit.json'), JSON.stringify(json, null, 2));
  return Object.values(json.vulnerabilities ?? {}).map((v) => ({
    package: v.name,
    severity: String(v.severity).toUpperCase(),
    direct: v.isDirect,
    fixAvailable: v.fixAvailable ? (typeof v.fixAvailable === 'object' ? v.fixAvailable.version : true) : false,
    advisories: (v.via ?? []).filter((x) => typeof x === 'object').map((x) => x.url),
  }));
}

// ---------- 2) OSV.dev ----------
function lockPackages() {
  const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'));
  return Object.entries(lock.packages)
    .filter(([path]) => path.startsWith('node_modules/'))
    .map(([path, p]) => ({ name: path.replace(/^.*node_modules\//, ''), version: p.version }));
}

async function runOsv() {
  const pkgs = lockPackages();
  const res = await fetch('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      queries: pkgs.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })),
    }),
  });
  if (!res.ok) throw new Error(`OSV querybatch ${res.status}`);
  const { results } = await res.json();
  const ids = new Map(); // id -> paquete
  results.forEach((r, i) => (r.vulns ?? []).forEach((v) => ids.set(v.id, pkgs[i])));

  const findings = await Promise.all(
    [...ids].map(async ([id, pkg]) => {
      const r = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
      const v = await r.json();
      return {
        id,
        package: pkg.name,
        version: pkg.version,
        cves: (v.aliases ?? []).filter((a) => a.startsWith('CVE-')),
        severity: String(v.database_specific?.severity ?? 'UNKNOWN').toUpperCase(),
        summary: v.summary ?? '',
      };
    }),
  );
  writeFileSync(join(RESULTS, 'osv.json'), JSON.stringify(findings, null, 2));
  return findings;
}

// ---------- 3) KEV + EPSS ----------
async function enrich(findings) {
  const cves = [...new Set(findings.flatMap((f) => f.cves))];
  let kev = new Set();
  const epss = new Map();
  try {
    const r = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
    const j = await r.json();
    kev = new Set(j.vulnerabilities.map((v) => v.cveID));
  } catch (e) {
    console.warn('! No se pudo leer CISA KEV:', e.message);
  }
  try {
    for (let i = 0; i < cves.length; i += 50) {
      const r = await fetch(`https://api.first.org/data/v1/epss?cve=${cves.slice(i, i + 50).join(',')}`);
      const j = await r.json();
      (j.data ?? []).forEach((d) => epss.set(d.cve, Number(d.epss)));
    }
  } catch (e) {
    console.warn('! No se pudo leer EPSS:', e.message);
  }
  return findings
    .map((f) => ({
      ...f,
      kev: f.cves.some((c) => kev.has(c)),
      epss: Math.max(0, ...f.cves.map((c) => epss.get(c) ?? 0)),
    }))
    .sort(
      (a, b) =>
        Number(b.kev) - Number(a.kev) ||
        b.epss - a.epss ||
        (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0),
    );
}

// ---------- 4) Secretos ----------
const SECRET_RULES = [
  { name: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'AWS Secret Access Key', re: /aws_secret_access_key\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}/i },
  { name: 'GitHub token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/ },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: 'Clave privada', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: 'Password en texto plano', re: /\b(?:password|passwd|pwd)\s*[=:]\s*['"][^'"\s]{6,}['"]/i },
];
const SKIP_DIRS = new Set(['node_modules', '.git', 'results']);

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) yield* walk(full);
    else yield full;
  }
}

function runSecrets() {
  const hits = [];
  for (const file of walk(ROOT)) {
    if (file.endsWith('package-lock.json') || file.endsWith('scan.mjs')) continue;
    if (statSync(file).size > 1_000_000) continue;
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
      for (const rule of SECRET_RULES) {
        if (rule.re.test(line)) hits.push({ rule: rule.name, file: relative(ROOT, file), line: i + 1 });
      }
    });
  }
  writeFileSync(join(RESULTS, 'secrets.json'), JSON.stringify(hits, null, 2));
  return hits;
}

// ---------- Ejecucion ----------
const audit = await timed('npm_audit_ms', async () => runNpmAudit());
const osv = await timed('osv_ms', runOsv).catch((e) => {
  console.warn('! OSV no disponible:', e.message);
  return [];
});
const prioritized = await timed('kev_epss_ms', () => enrich(osv));
const secrets = await timed('secretos_ms', async () => runSecrets());

console.log('\n== npm audit ==');
console.table(audit.map((a) => ({ paquete: a.package, severidad: a.severity, directa: a.direct, arreglo: a.fixAvailable })));

console.log('== Hallazgos priorizados (KEV > EPSS > severidad) ==');
console.table(
  prioritized.map((f) => ({
    id: f.id,
    paquete: `${f.package}@${f.version}`,
    cve: f.cves.join(','),
    severidad: f.severity,
    KEV: f.kev ? 'SI' : 'no',
    EPSS: f.epss ? f.epss.toFixed(4) : '-',
  })),
);

console.log('== Secretos ==');
secrets.length ? console.table(secrets) : console.log('Ninguno');

const gate =
  audit.some((a) => (SEV_RANK[a.severity] ?? 0) >= GATE_MIN_SEVERITY) ||
  prioritized.some((f) => f.kev || (SEV_RANK[f.severity] ?? 0) >= GATE_MIN_SEVERITY) ||
  secrets.length > 0;

const report = {
  fecha: new Date().toISOString(),
  tiempos_ms: timings,
  total_ms: Object.values(timings).reduce((a, b) => a + b, 0),
  conteo: {
    npm_audit: audit.length,
    osv: osv.length,
    kev: prioritized.filter((f) => f.kev).length,
    secretos: secrets.length,
  },
  puerta_falla: gate,
};
writeFileSync(join(RESULTS, 'report.json'), JSON.stringify(report, null, 2));
console.log('== Resumen ==');
console.log(JSON.stringify(report, null, 2));

if (gate) {
  console.error('\nPUERTA: hay hallazgos High/Critical, KEV o secretos -> build FALLA');
  process.exit(1);
}
