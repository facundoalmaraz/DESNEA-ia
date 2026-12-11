# exp-sca: proyecto de prueba

Proyecto minimo para comparar la revision **manual** de dependencias con el escaneo **automatico**.

## Contenido

| Archivo | Para que sirve |
| --- | --- |
| `package.json` / `package-lock.json` | Tres dependencias viejas y vulnerables, con versiones fijadas: `axios@0.21.0`, `lodash@4.17.15`, `minimist@1.2.0` |
| `.env.test` | Secreto **falso** (clave de ejemplo de la documentacion de AWS) para probar la deteccion de secretos |
| `scripts/scan.mjs` | Escaneo automatico en un solo script, sin dependencias externas |
| `.github/workflows/security-scan.yml` | El mismo escaneo en CI: en cada push/PR y todos los dias; abre un issue y falla el build si la puerta se activa |
| `medicion-manual.csv` | Planilla para anotar los tiempos de la revision manual |

## Requisitos

Node 18 o superior y conexion a internet (se consultan npm, OSV.dev, CISA KEV y FIRST EPSS).
Solo se envian nombres de paquetes publicos, versiones y CVE ids.

## Como reproducir

```powershell
npm ci --ignore-scripts
```

**1. Medicion manual (linea base).** Para cada dependencia, buscala en la
[GitHub Advisory Database](https://github.com/advisories) o en la NVD, anota las vulnerabilidades
y redacta el aviso. Cronometra y registra cada corrida en `medicion-manual.csv` (3 corridas).

**2. Medicion automatica.**

```powershell
npm run scan
```

Genera en `results/`: `npm-audit.json`, `osv.json`, `secrets.json` y `report.json`
(tiempos por etapa, conteos y si la puerta fallo). Repetir 3 veces y promediar `total_ms`.

**3. Comparar** con la tabla de evidencia de la propuesta: tiempo de deteccion, esfuerzo,
cobertura, precision (falsos positivos) y vulnerabilidades High/Critical abiertas.

## Como funciona la priorizacion y la puerta

- Orden de urgencia: **CISA KEV** (explotada activamente) > **EPSS** (probabilidad de explotacion) > severidad.
- La puerta **falla** (exit 1) si hay severidad High/Critical, algun CVE en KEV o algun secreto.

## Probar la correccion

```powershell
npm install axios@latest lodash@latest minimist@latest --ignore-scripts
npm run scan
```

Deberia bajar a cero hallazgos en dependencias; el secreto de `.env.test` sigue bloqueando
hasta que se elimine el archivo.

## Limitaciones conocidas

- El detector de secretos es una version simple basada en expresiones regulares; en un caso real
  se reemplaza por Gitleaks o TruffleHog.
- Los resultados cambian con el tiempo porque se publican CVE nuevos y cambia el EPSS; por eso
  cada corrida guarda la fecha en `report.json`.

## Informes y donde se guardan

Cada corrida genera `results/reporte.md`: explica **por que fallo la puerta** (que regla se activo y con que resultado), que paquetes actualizar y a que version, los hallazgos mas urgentes y los secretos detectados.

En GitHub Actions el informe queda en cuatro lugares:

| Lugar | Contenido | Duracion |
| --- | --- | --- |
| Resumen del run (pestana Actions) | `reporte.md` a la vista | Mientras exista el run |
| Artifact `resultados-seguridad-<run>` | Todos los archivos de `results/` | 90 dias |
| Rama `security-reports` | Una carpeta `reportes/<fecha>_<commit>/` por corrida, con `INDEX.md` como historial | Permanente |
| Issue automatico | Copia de `reporte.md` cuando la puerta falla | Permanente |

La rama `security-reports` no dispara el escaneo (el workflow la ignora), para evitar un bucle.

## Panel web (GitHub Pages)

`dashboard/index.html` es un panel estatico sin dependencias: estado de la puerta, contadores, grafico de tendencia, historial de corridas y cada informe renderizado. El workflow lo copia a la rama `security-reports` junto con `data.json` (una entrada por corrida), y GitHub Pages lo publica.

Activarlo una sola vez: **Settings -> Pages -> Source: Deploy from a branch -> Branch: `security-reports` / `(root)`**.
La direccion queda en `https://<usuario>.github.io/DESNEA-ia/` (no hace falta ningun servidor).

## Docker (Trivy)

El repo incluye un `Dockerfile` de prueba con problemas a proposito: base vieja (`node:16-alpine`), corre como root y copia `.env.test` dentro de la imagen.

En el workflow, antes del script de escaneo:
1. Se construye la imagen (`docker build`).
2. **Trivy** la analiza: vulnerabilidades y secretos dentro de la imagen (`results/trivy-image.json`).
3. **Trivy** revisa el `Dockerfile`: malas practicas (`results/trivy-config.json`).

`scripts/scan.mjs` lee esos dos archivos si existen y los suma al informe, al panel, al aviso de Teams y a la puerta (falla con hallazgos High o Critical). Si no existen (por ejemplo, al correr `npm run scan` en local), esa etapa se omite.

Nota: la accion `aquasecurity/trivy-action` esta fijada por commit (SHA, correspondiente a v0.36.0). Al actualizarla, revisar la nueva version antes de cambiar el SHA.
