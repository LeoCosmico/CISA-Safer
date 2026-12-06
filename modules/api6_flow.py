# modules/api6_flow.py
import json
import time
from core.http_client import request

# Flujo sensible: solicitud de recuperación de contraseña (envío de correo).
# Si un atacante puede automatizarlo N veces sin rate-limit → API6:2023.
# Máximo ético: 10 peticiones secuenciales (no configurable).
DEFAULT_ENDPOINT = "/identity/api/auth/forget-password"
MAX_REQUESTS = 10

# Email de la víctima registrada o usuario 2 en crAPI (ajústenlo si usan otro)
DEFAULT_EMAIL = "yanfri342@gmail.com"


def run(target: str, token: str, endpoint: str | None = None) -> list[dict]:
    endpoint = endpoint or DEFAULT_ENDPOINT
    url = target.rstrip("/") + endpoint
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    t0 = time.time()
    attempts: list[dict] = []
    for i in range(1, MAX_REQUESTS + 1):
        payload = json.dumps({"email": DEFAULT_EMAIL})
        r = request("POST", url, headers=headers, body=payload)
        elapsed = round(time.time() - t0, 3)

        attempts.append({
            "attempt": i,
            "timestamp_s": elapsed,
            "status": r["status"],
            "body_preview": r["body"][:200],
            "success": r["status"] < 400,
        })
        print(f"  [{i:02d}/{MAX_REQUESTS}] status={r['status']} t={elapsed}s")
        time.sleep(0.2)

    # ── Heurística API6: ausencia de rate-limit ──
    statuses = [a["status"] for a in attempts]
    rate_limited = any(s == 429 for s in statuses)  # Too Many Requests
    blocked = any(s == 403 for s in statuses)        # Forbidden
    successes = sum(1 for a in attempts if a["success"])

    vulnerable = (successes == MAX_REQUESTS) and not rate_limited and not blocked

    if vulnerable:
        desc = (f"El endpoint aceptó {MAX_REQUESTS}/{MAX_REQUESTS} solicitudes de "
                f"recuperación de contraseña sin aplicar rate-limit (sin 429/403). "
                f"Permite automatización masiva — API6:2023 CONFIRMADO.")
    elif rate_limited:
        desc = f"El servidor aplicó rate-limit (429 detectado en {statuses.count(429)} intentos)."
    elif blocked:
        desc = f"El servidor bloqueó las solicitudes repetidas (403 detectado)."
    else:
        desc = f"El endpoint rechazó las solicitudes ({successes}/{MAX_REQUESTS} exitosas)."

    return [{
        "test": "flujo_sensible_sin_restriccion",
        "endpoint": url,
        "total_requests": MAX_REQUESTS,
        "successes": successes,
        "rate_limited": rate_limited,
        "blocked": blocked,
        "vulnerable": vulnerable,
        "description": desc,
        "attempts": attempts,
    }]
