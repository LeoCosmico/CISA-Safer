# CISA-Safer

Herramienta de línea de comandos (CLI) para auditoría ofensiva de APIs, basada en **OWASP API Security Top 10 (2023)**. Automatiza la detección, prueba y evidencia de tres vulnerabilidades críticas en entornos de laboratorio autorizados.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/Uso-Académico-lightgrey)
![OWASP](https://img.shields.io/badge/OWASP-API%20Top%2010%202023-red)

---

## Vulnerabilidades cubiertas

| Módulo | OWASP | Nombre | Vector |
|--------|-------|--------|--------|
| `api2` | API2:2023 | Broken Authentication | JWT tampering + `alg=none` |
| `api5` | API5:2023 | Broken Function Level Authorization | Invocación de funciones privilegiadas con rol regular |
| `api6` | API6:2023 | Unrestricted Sensitive Business Flows | Repetición de flujos sensibles sin rate-limit |

Cada módulo genera un reporte JSON con código HTTP, cuerpo de respuesta y marcas de tiempo como evidencia.

---

## Requisitos

- Python **3.10+** (solo stdlib — sin dependencias externas)
- Docker Desktop **24+** con Docker Compose **v2**
- Navegador con DevTools (Chrome, Edge o Firefox)

---

## Instalación

```bash
git clone https://github.com/LeoCosmico/CISA-Safer.git
cd CISA-Safer
