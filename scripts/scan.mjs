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

// ---------- 5) Docker: resultados de Trivy (los genera el workflow antes de este script) ----------
// results/trivy-image.json  -> vulnerabilidades y secretos dentro de la imagen
// results/trivy-config.json -> malas practicas en el Dockerfile
// Si esos archivos no existen (por ejemplo, al correr el script en local), esta etapa se omite.
function readTrivy() {
  const load = (f) => {
    try {
      return JSON.parse(readFileSync(join(RESULTS, f), 'utf8'));
    } catch {
      return null;
    }
  };
  const img = load('trivy-image.json');
  const cfg = load('trivy-config.json');
  const sev = (x) => String(x ?? 'UNKNOWN').toUpperCase();
  const vulns = [];
  const secretsImg = [];
  const misconf = [];
  for (const r of img?.Results ?? []) {
    (r.Vulnerabilities ?? []).forEach((v) =>
      vulns.push({ target: r.Target, package: v.PkgName, version: v.InstalledVersion, fixed: v.FixedVersion ?? '', id: v.VulnerabilityID, severity: sev(v.Severity) }),
    );
    (r.Secrets ?? []).forEach((x) => secretsImg.push({ target: r.Target, rule: x.Title ?? x.RuleID, severity: sev(x.Severity) }));
  }
  for (const r of cfg?.Results ?? []) {
    (r.Misconfigurations ?? [])
      .filter((m) => !m.Status || m.Status === 'FAIL')
      .forEach((m) => misconf.push({ target: r.Target, id: m.ID ?? m.AVDID, title: m.Title, severity: sev(m.Severity) }));
  }
  vulns.sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0));
  return { present: Boolean(img || cfg), vulns, secretsImg, misconf };
}

// ---------- Ejecucion ----------
const audit = await timed('npm_audit_ms', async () => runNpmAudit());
const osv = await timed('osv_ms', runOsv).catch((e) => {
  console.warn('! OSV no disponible:', e.message);
  return [];
});
const prioritized = await timed('kev_epss_ms', () => enrich(osv));
const secrets = await timed('secretos_ms', async () => runSecrets());
const docker = readTrivy();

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
  secrets.length > 0 ||
  docker.vulns.length > 0 ||
  docker.secretsImg.length > 0 ||
  docker.misconf.length > 0; // Trivy ya viene filtrado a HIGH y CRITICAL desde el workflow

const report = {
  fecha: new Date().toISOString(),
  tiempos_ms: timings,
  total_ms: Object.values(timings).reduce((a, b) => a + b, 0),
  conteo: {
    npm_audit: audit.length,
    osv: osv.length,
    kev: prioritized.filter((f) => f.kev).length,
    secretos: secrets.length,
    ...(docker.present && {
      docker_vulns: docker.vulns.length,
      docker_config: docker.misconf.length,
      docker_secretos: docker.secretsImg.length,
    }),
  },
  puerta_falla: gate,
};
writeFileSync(join(RESULTS, 'report.json'), JSON.stringify(report, null, 2));

// ---------- Informe legible (reporte.md): explica POR QUE fallo la puerta ----------
const isGate = (s) => (SEV_RANK[s] ?? 0) >= GATE_MIN_SEVERITY;
const auditGate = audit.filter((a) => isGate(a.severity));
const osvGate = prioritized.filter((f) => isGate(f.severity));
const kevHits = prioritized.filter((f) => f.kev);
const s = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const md = [];
md.push(`# Informe de seguridad: ${gate ? 'LA PUERTA FALLO' : 'puerta superada'}`);
md.push(`Fecha: ${report.fecha}. Duracion total del escaneo: ${(report.total_ms / 1000).toFixed(1)} s.\n`);
md.push('## Por que fallo');
if (!gate) {
  md.push('No hay severidad High/Critical, ni CVE en KEV, ni secretos. El build puede continuar.');
} else {
  md.push('La puerta falla si se cumple **cualquiera** de estas reglas. Las que se activaron:\n');
  md.push('| Regla | Resultado | Activada |');
  md.push('| --- | --- | --- |');
  md.push(`| Dependencias con severidad High o Critical (npm audit) | ${s(auditGate.length, 'paquete', 'paquetes')} | ${auditGate.length ? 'SI' : 'no'} |`);
  md.push(`| Hallazgos High o Critical en OSV.dev | ${s(osvGate.length, 'hallazgo', 'hallazgos')} | ${osvGate.length ? 'SI' : 'no'} |`);
  md.push(`| CVE explotado activamente (CISA KEV) | ${s(kevHits.length, 'hallazgo', 'hallazgos')} | ${kevHits.length ? 'SI' : 'no'} |`);
  md.push(`| Secretos en el codigo | ${s(secrets.length, 'secreto', 'secretos')} | ${secrets.length ? 'SI' : 'no'} |`);
  if (docker.present) {
    md.push(`| Imagen Docker: vulnerabilidades High o Critical (Trivy) | ${s(docker.vulns.length, 'hallazgo', 'hallazgos')} | ${docker.vulns.length ? 'SI' : 'no'} |`);
    md.push(`| Imagen Docker: secretos dentro de la imagen | ${s(docker.secretsImg.length, 'secreto', 'secretos')} | ${docker.secretsImg.length ? 'SI' : 'no'} |`);
    md.push(`| Dockerfile: malas practicas High o Critical | ${s(docker.misconf.length, 'hallazgo', 'hallazgos')} | ${docker.misconf.length ? 'SI' : 'no'} |`);
  }
  md.push('');
}
if (docker.present) {
  md.push('## Docker');
  if (docker.misconf.length) {
    md.push('### Dockerfile: que corregir');
    md.push('| Regla | Severidad | Problema |');
    md.push('| --- | --- | --- |');
    docker.misconf.forEach((m) => md.push(`| ${m.id} | ${m.severity} | ${m.title} |`));
    md.push('');
  }
  if (docker.vulns.length) {
    md.push('### Imagen: los 10 hallazgos mas graves');
    md.push('| Paquete | CVE | Severidad | Version que lo corrige |');
    md.push('| --- | --- | --- | --- |');
    docker.vulns.slice(0, 10).forEach((v) => md.push(`| ${v.package}@${v.version} | ${v.id} | ${v.severity} | ${v.fixed || 'sin arreglo'} |`));
    md.push(`\nTotal High/Critical en la imagen: ${docker.vulns.length}. Suelen venir de la imagen base: actualizar la etiqueta de \`FROM\` es lo primero que se prueba.\n`);
  }
  if (docker.secretsImg.length) {
    md.push('### Secretos dentro de la imagen');
    md.push('| Tipo | Archivo |');
    md.push('| --- | --- |');
    docker.secretsImg.forEach((x) => md.push(`| ${x.rule} | ${x.target} |`));
    md.push('');
  }
  if (!docker.vulns.length && !docker.misconf.length && !docker.secretsImg.length) md.push('Sin hallazgos High o Critical en la imagen ni en el Dockerfile.\n');
}
if (auditGate.length) {
  md.push('## Paquetes a actualizar');
  md.push('| Paquete | Severidad | Directa | Version que lo corrige |');
  md.push('| --- | --- | --- | --- |');
  auditGate.forEach((a) => md.push(`| ${a.package} | ${a.severity} | ${a.direct ? 'si' : 'no'} | ${a.fixAvailable === true ? 'disponible' : a.fixAvailable || 'sin arreglo'} |`));
  md.push('');
}
if (prioritized.length) {
  md.push('## Los 10 hallazgos mas urgentes');
  md.push('Orden: primero CISA KEV, luego EPSS (probabilidad de explotacion), luego severidad.\n');
  md.push('| Paquete | CVE | Severidad | KEV | EPSS |');
  md.push('| --- | --- | --- | --- | --- |');
  prioritized.slice(0, 10).forEach((f) =>
    md.push(`| ${f.package}@${f.version} | ${f.cves.join(', ') || f.id} | ${f.severity} | ${f.kev ? 'SI' : 'no'} | ${f.epss ? f.epss.toFixed(4) : '-'} |`),
  );
  md.push(`\nTotal de hallazgos: ${prioritized.length}. Detalle completo en \`osv.json\`.\n`);
}
if (secrets.length) {
  md.push('## Secretos detectados');
  md.push('| Tipo | Archivo | Linea |');
  md.push('| --- | --- | --- |');
  secrets.forEach((h) => md.push(`| ${h.rule} | ${h.file} | ${h.line} |`));
  md.push('\nSi el secreto es real: revocarlo y rotarlo primero, y despues quitarlo del repo.\n');
}
md.push('## Que hacer');
if (auditGate.length) md.push('1. Actualizar los paquetes de la tabla (`npm install <paquete>@<version>`) y volver a correr el escaneo.');
if (secrets.length) md.push('2. Revocar y quitar los secretos detectados.');
if (docker.misconf.length) md.push('3. Corregir el Dockerfile segun la tabla (por ejemplo, agregar `USER` para no correr como root).');
if (docker.vulns.length) md.push('4. Actualizar la imagen base (`FROM`) a una version vigente y reconstruir la imagen.');
if (!gate) md.push('Nada pendiente.');
md.push('\n## Tiempos por etapa');
Object.entries(timings).forEach(([k, v]) => md.push(`- ${k.replace('_ms', '')}: ${v} ms`));
writeFileSync(join(RESULTS, 'reporte.md'), md.join('\n') + '\n');

console.log('== Resumen ==');
console.log(JSON.stringify(report, null, 2));

if (gate) {
  console.error('\nPUERTA: hay hallazgos High/Critical, KEV o secretos -> build FALLA');
  process.exit(1);
}
