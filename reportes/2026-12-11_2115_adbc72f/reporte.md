# Informe de seguridad: LA PUERTA FALLO
Fecha: 2026-12-11T21:15:09.931Z. Duracion total del escaneo: 5.8 s.

## Por que fallo
La puerta falla si se cumple **cualquiera** de estas reglas. Las que se activaron:

| Regla | Resultado | Activada |
| --- | --- | --- |
| Dependencias con severidad High o Critical (npm audit) | 3 paquetes | SI |
| Hallazgos High o Critical en OSV.dev | 15 hallazgos | SI |
| CVE explotado activamente (CISA KEV) | 0 hallazgos | no |
| Secretos en el codigo | 1 secreto | SI |
| Imagen Docker: vulnerabilidades High o Critical (Trivy) | 71 hallazgos | SI |
| Imagen Docker: secretos dentro de la imagen | 0 secretos | no |
| Dockerfile: malas practicas High o Critical | 1 hallazgo | SI |

## Docker
### Dockerfile: que corregir
| Regla | Severidad | Problema |
| --- | --- | --- |
| DS-0002 | HIGH | Image user should not be 'root' |

### Imagen: los 10 hallazgos mas graves
| Paquete | CVE | Severidad | Version que lo corrige |
| --- | --- | --- | --- |
| minimist@1.2.0 | CVE-2021-44906 | CRITICAL | 1.2.6, 0.2.4 |
| tar@6.1.11 | CVE-2026-59873 | CRITICAL | 7.5.19 |
| libcrypto3@3.1.2-r0 | CVE-2023-5363 | HIGH | 3.1.4-r0 |
| libcrypto3@3.1.2-r0 | CVE-2024-6119 | HIGH | 3.1.7-r0 |
| libssl3@3.1.2-r0 | CVE-2023-5363 | HIGH | 3.1.4-r0 |
| libssl3@3.1.2-r0 | CVE-2024-6119 | HIGH | 3.1.7-r0 |
| musl@1.2.4-r1 | CVE-2025-26519 | HIGH | 1.2.4-r3 |
| musl-utils@1.2.4-r1 | CVE-2025-26519 | HIGH | 1.2.4-r3 |
| axios@0.21.0 | CVE-2021-3749 | HIGH | 0.21.2 |
| axios@0.21.0 | CVE-2025-27152 | HIGH | 1.8.2, 0.30.0 |

Total High/Critical en la imagen: 71. Suelen venir de la imagen base: actualizar la etiqueta de `FROM` es lo primero que se prueba.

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
3. Corregir el Dockerfile segun la tabla (por ejemplo, agregar `USER` para no correr como root).
4. Actualizar la imagen base (`FROM`) a una version vigente y reconstruir la imagen.

## Tiempos por etapa
- npm_audit: 444 ms
- osv: 5109 ms
- kev_epss: 231 ms
- secretos: 28 ms
