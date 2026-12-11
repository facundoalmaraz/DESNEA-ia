# Informe de seguridad: LA PUERTA FALLO
Fecha: 2026-12-11T18:15:01.070Z. Duracion total del escaneo: 1.9 s.

## Por que fallo
La puerta falla si se cumple **cualquiera** de estas reglas. Las que se activaron:

| Regla | Resultado | Activada |
| --- | --- | --- |
| Dependencias con severidad High o Critical (npm audit) | 3 paquetes | SI |
| Hallazgos High o Critical en OSV.dev | 15 hallazgos | SI |
| CVE explotado activamente (CISA KEV) | 0 hallazgos | no |
| Secretos en el codigo | 1 secreto | SI |

## Paquetes a actualizar
| Paquete | Severidad | Directa | Version que lo corrige |
| --- | --- | --- | --- |
| axios | HIGH | si | 0.21.4 |
| lodash | HIGH | si | 4.18.1 |
| minimist | CRITICAL | si | 1.2.8 |

## Los 10 hallazgos mas urgentes
Orden: primero CISA KEV, luego EPSS (probabilidad de explotacion), luego severidad.

| Paquete | CVE | Severidad | KEV | EPSS |
| --- | --- | --- | --- | --- |
| lodash@4.17.15 | CVE-2021-23337 | HIGH | no | 0.1364 |
| axios@0.21.0 | CVE-2026-44492 | HIGH | no | 0.1228 |
| axios@0.21.0 | CVE-2021-3749 | HIGH | no | 0.0545 |
| axios@0.21.0 | CVE-2026-44496 | HIGH | no | 0.0534 |
| lodash@4.17.15 | CVE-2020-28500 | MODERATE | no | 0.0472 |
| lodash@4.17.15 | CVE-2020-8203 | HIGH | no | 0.0404 |
| minimist@1.2.0 | CVE-2021-44906 | CRITICAL | no | 0.0355 |
| axios@0.21.0 | CVE-2020-28168 | MODERATE | no | 0.0197 |
| minimist@1.2.0 | CVE-2020-7598 | MODERATE | no | 0.0177 |
| axios@0.21.0 | CVE-2026-25639 | HIGH | no | 0.0167 |

Total de hallazgos: 32. Detalle completo en `osv.json`.

## Secretos detectados
| Tipo | Archivo | Linea |
| --- | --- | --- |
| AWS Access Key ID | .env.test | 2 |

Si el secreto es real: revocarlo y rotarlo primero, y despues quitarlo del repo.

## Que hacer
1. Actualizar los paquetes de la tabla (`npm install <paquete>@<version>`) y volver a correr el escaneo.
2. Revocar y quitar los secretos detectados.

## Tiempos por etapa
- npm_audit: 422 ms
- osv: 1181 ms
- kev_epss: 322 ms
- secretos: 2 ms
