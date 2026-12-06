# modules/api5_authz.py
import json
from core.http_client import request

# ═══════════════════════════════════════════════════════════════════
#  API5:2023 — Broken Function Level Authorization (BFLA)
#
#  El namespace /workshop/api/mechanic/* pertenece al rol ROLE_MECHANIC.
#  Un usuario regular (ROLE_USER) no debería poder invocar sus funciones.
#  Si recibe 2xx con token ROLE_USER → BFLA confirmado.
#
#  Requiere que exista un reporte creado por la víctima (yanfri342).
#  El report_id se obtiene al crear el reporte desde la app (Contact Mechanic).
# ═══════════════════════════════════════════════════════════════════
DEFAULT_ENDPOINT = "/workshop/api/mechanic/mechanic_report?report_id=6" #Nota: Aqui tienen que cambiar el ID segun su usuario (Proc. F12)
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]


def run(target: str, token: str, endpoint: str | None = None) -> list[dict]:
    endpoint = endpoint or DEFAULT_ENDPOINT
    url = target.rstrip("/") + endpoint
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    findings: list[dict] = []

    for m in METHODS:
        body = json.dumps({}) if m in ("POST", "PUT", "PATCH") else None
        r = request(m, url, headers=headers, body=body)

        # ── Clasificación del resultado ──
        if r["status"] == 404:
            vuln = False
            desc = (f"Método {m}: reporte inexistente (404). "
                    f"Verificar que report_id exista en crAPI (crear reporte con yanfri342).")
        elif r["status"] == 405:
            vuln = False
            desc = f"Método {m}: método no permitido (405)."
        elif r["status"] >= 500:
            vuln = False
            desc = f"Método {m}: error interno ({r['status']}). No evalúa autorización."
        elif r["status"] < 400:
            vuln = True
            desc = (f"Método {m} devolvió {r['status']} con token ROLE_USER — "
                    f"API5:2023 CONFIRMADO: función del namespace /mechanic/ "
                    f"accesible sin rol ROLE_MECHANIC.")
        else:
            vuln = False
            desc = f"Método {m} rechazado correctamente ({r['status']})."

        findings.append({
            "test": f"metodo_{m.lower()}",
            "method": m,
            "url": url,
            "status": r["status"],
            "body_preview": r["body"][:300],
            "vulnerable": vuln,
            "description": desc,
        })

    # Resumen agregado
    findings.append({
        "test": "resumen_metodos",
        "statuses": sorted({f["status"] for f in findings if "status" in f}),
        "vulnerable": any(f.get("vulnerable") for f in findings),
        "description": "Resumen de códigos HTTP observados por método.",
    })
    return findings
