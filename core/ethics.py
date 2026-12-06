# core/ethics.py
import sys
from urllib.parse import urlparse

# Lista de objetivos autorizados
WHITELIST_HOSTS   = {"127.0.0.1", "localhost", "::1"}
WHITELIST_NETWORKS = ("192.168.1.", "10.0.0.", "172.16.") # subredes del laboratorio
WHITELIST_DOMAINS  = {"test.local", "crapi.local", "lab.local"}

BANNER = r"""
██████╗██╗███████╗ █████╗       ███████╗ █████╗ ███████╗███████╗██████╗
██╔════╝██║██╔════╝██╔══██╗      ██╔════╝██╔══██╗██╔════╝██╔════╝██╔══██╗
██║     ██║███████╗███████║█████╗███████╗███████║█████╗  █████╗  ██████╔╝
██║     ██║╚════██║██╔══██║╚════╝╚════██║██╔══██║██╔══╝  ██╔══╝  ██╔══██╗
╚██████╗██║███████║██║  ██║      ███████║██║  ██║██║     ███████╗██║  ██║
 ╚═════╝╚═╝╚══════╝╚═╝  ╚═╝      ╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝
 CISA-Safer v1.0  -  Auditoría ofensiva de APIs
 OWASP API Security Top 10 (2023)

 ADVERTENCIA LEGAL
 -----------------
 Esta herramienta está diseñada exclusivamente para auditorías autorizadas
 (White Hat) en entornos propios o de laboratorio. Su uso no autorizado
 constituye un delito según la Ley Especial contra los Delitos Informáticos
 de Venezuela (Art. 6, 9 y 10).

 El usuario declara:
   * Ser profesional / estudiante de ciberseguridad con enfoque ético.
   * Contar con autorización explícita sobre el objetivo.
   * Utilizar los hallazgos solo con fines académicos o defensivos.
"""


def validate_target(target: str) -> bool:
    """Lanza ValueError si el host no está en la lista blanca."""
    host = urlparse(target).hostname
    if not host:
        raise ValueError("Target inválido: no se pudo extraer el host.")
    if host in WHITELIST_HOSTS or host in WHITELIST_DOMAINS:
        return True
    if any(host.startswith(prefix) for prefix in WHITELIST_NETWORKS):
        return True
    raise ValueError(
        f"Target '{host}' no autorizado. Solo se permite localhost, "
        f"subredes del laboratorio o dominios de prueba declarados."
    )


def show_banner_and_accept() -> bool:
    print(BANNER, flush=True)          # ← añadir flush=True
    ans = input("¿Acepta los términos y confirma que tiene autorización? [si/no]: ").strip().lower()
    if ans in ("si", "sí", "s", "yes", "y"):
        print("[+] Términos aceptados. Iniciando módulos...\n")
        return True
    print("[-] Términos NO aceptados. Abortando.")
    return False
