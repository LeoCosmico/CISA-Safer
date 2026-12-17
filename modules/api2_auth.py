# modules/api2_auth.py
from core.http_client import request
from core.jwt_utils import alg_none, tamper_claim

#  API2:2023 Broken Authenticaciton
#  Un usuario regular no debería burlar la seguridad.
#  Requiere que exista un usuario con token de sesión.
DEFAULT_ENDPOINT = "/identity/api/v2/user/dashboard"   # requiere JWT

def _auth(token):
    return {"Authorization": f"Bearer {token}"} if token else {}


def run(target: str, token: str, endpoint: str | None = None) -> list[dict]:
    endpoint = endpoint or DEFAULT_ENDPOINT
    url = target.rstrip("/") + endpoint
    findings: list[dict] = []

    # 1) Acceso sin token
    r = request("GET", url)
    findings.append({
        "test": "acceso_sin_token", "method": "GET", "url": url,
        "status": r["status"], "body_preview": r["body"][:300],
        "vulnerable": r["status"] < 400,
        "description": "Endpoint protegido respondió sin credenciales.",
    })

    # 2) Token inválido
    r = request("GET", url, headers={"Authorization": "Bearer invalid.token.value"})
    findings.append({
        "test": "token_invalido", "method": "GET", "url": url,
        "status": r["status"], "body_preview": r["body"][:300],
        "vulnerable": r["status"] < 400,
        "description": "Token inválido aceptado por el servidor.",
    })

    if not token:
        return findings

    # 3) Tampering de claim con firma original
    try:
        tampered = tamper_claim(token, {"role": "admin", "is_admin": True})
        r = request("GET", url, headers=_auth(tampered))
        findings.append({
            "test": "jwt_claim_tampering", "method": "GET", "url": url,
            "status": r["status"], "body_preview": r["body"][:300],
            "vulnerable": r["status"] < 400,
            "description": "JWT con claim alterado y firma original fue aceptado.",
        })
    except Exception as e:
        findings.append({"test": "jwt_claim_tampering", "error": str(e)})

    # 4) alg:none
    try:
        none_tok = alg_none(token)
        r = request("GET", url, headers=_auth(none_tok))
        findings.append({
            "test": "jwt_alg_none", "method": "GET", "url": url,
            "status": r["status"], "body_preview": r["body"][:300],
            "vulnerable": r["status"] < 400,
            "description": "Servidor aceptó un JWT con alg=none.",
        })
    except Exception as e:
        findings.append({"test": "jwt_alg_none", "error": str(e)})

    return findings
