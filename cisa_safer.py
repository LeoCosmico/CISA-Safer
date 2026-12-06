# cisa_safer.py
import argparse
import sys

from core.ethics import BANNER, validate_target
from core.reporter import save_report
from modules import api2_auth, api5_authz, api6_flow

# ── Registro de módulos: nombre → función ejecutable ──
MODULES = {
    "api2": api2_auth.run,
    "api5": api5_authz.run,
    "api6": api6_flow.run,
}


# ──────────────────────────────────────────────────────────────
#  Parser de argumentos (modo CLI / CI)
# ──────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cisa_safer",
        description="CISA-Safer - Herramienta de auditoría ofensiva para APIs (OWASP API Top 10 2023)",
        epilog='Ejemplos:\n'
               '  Un módulo:    --module api2\n'
               '  Dos módulos:  --module api2 api5\n'
               '  Todos:        --module all   (o: --module api2 api5 api6)\n'
               '  Sin --module: equivale a all',
    )
    p.add_argument("--target", required=True,
                   help="URL base de la API objetivo (debe estar en la lista blanca)")
    p.add_argument("--module", nargs="+", default=["all"],
                   choices=list(MODULES.keys()) + ["all"],
                   help="Uno o varios módulos: api2, api5, api6 o all. "
                        "Ej: --module api2 api5   (por defecto: all)")
    p.add_argument("--token",
                   help="JWT de un usuario de bajo privilegio (obligatorio para todos los módulos)")
    p.add_argument("--endpoint",
                   help="Endpoint relativo específico (opcional; si se omite se usa el default del módulo)")
    p.add_argument("--output", default="reports",
                   help="Directorio donde se guardan los reportes JSON (default: reports/)")
    p.add_argument("--yes", action="store_true",
                   help="Acepta el banner automáticamente (solo laboratorio / CI)")
    return p


# ──────────────────────────────────────────────────────────────
#  Utilidades compartidas (interactivo y flags)
# ──────────────────────────────────────────────────────────────

def _accept_disclaimer() -> bool:
    """
    Muestra el logo CISA-Safer (BANNER importado desde core/ethics.py)
    y pide la aceptación ética antes de habilitar los módulos.
    """
    print(BANNER, flush=True)
    ans = input("¿Acepta los términos y confirma que tiene autorización? [si/no]: ").strip().lower()
    if ans in ("si", "sí", "s", "yes", "y"):
        print("[+] Términos aceptados. Iniciando módulos...\n")
        return True
    print("[-] Términos NO aceptados. Abortando.")
    return False


def _execute_modules(target, token, endpoint, modules_to_run, output="reports") -> int:
    """Ejecuta los módulos indicados y guarda los reportes JSON."""
    print(f"[+] Target   : {target}")
    print(f"[+] Módulos  : {', '.join(modules_to_run)}")
    print(f"[+] Endpoint : {endpoint or '(default del módulo)'}\n")

    all_ok = True
    for name in modules_to_run:
        print(f"=== Ejecutando módulo {name.upper()} ===")
        try:
            findings = MODULES[name](target, token, endpoint)
        except Exception as e:
            print(f"[!] Error en {name}: {e}\n")
            all_ok = False
            continue
        path = save_report(name, findings, output)
        print(f"[+] Reporte guardado: {path}\n")

    return 0 if all_ok else 1


# ──────────────────────────────────────────────────────────────
#  Modo interactivo (sin argumentos)
# ──────────────────────────────────────────────────────────────

def run_interactive() -> int:
    """Modo interactivo: logo → aceptación → menú → target → token → ejecución."""

    # ── 1. Logo CISA-Safer (adjuntado desde ethics.py) + aceptación ética ──
    if not _accept_disclaimer():
        return 3

    # ── 2. Menú de opciones (con branding) ──
    print("─" * 60)
    print("  CISA-Safer · Menú de opciones")
    print("  Auditoría Ofensiva de APIs · OWASP API Top 10 (2023)")
    print("─" * 60)
    print("  [1] API2 — Broken Authentication")
    print("  [2] API5 — Broken Function Level Authorization")
    print("  [3] API6 — Unrestricted Sensitive Business Flows")
    print("  [4] Ejecutar TODOS los módulos")
    print("  [0] Salir")
    print("─" * 60)

    mapping = {
        "1": ["api2"],
        "2": ["api5"],
        "3": ["api6"],
        "4": ["api2", "api5", "api6"],
    }

    choice = input("\nSeleccione una opción [0-4]: ").strip()

    if choice == "0":
        print("[+] Saliendo. Hasta pronto.")
        return 0
    if choice not in mapping:
        print("[!] Opción inválida. Debe ser 0, 1, 2, 3 o 4.")
        return 2

    modules_to_run = mapping[choice]

    # ── 3. Target (con validación de whitelist) ──
    target = input("\nTarget [default: http://127.0.0.1:8888]: ").strip() \
             or "http://127.0.0.1:8888"
    try:
        validate_target(target)
    except ValueError as e:
        print(f"[!] {e}")
        return 2

    # ── 4. Token (obligatorio para los tres módulos) ──
    token = input("JWT del usuario de bajo privilegio: ").strip()
    if not token:
        print("[!] El token es obligatorio para ejecutar los módulos.")
        return 4

    # ── 5. Endpoint opcional (Enter = default del módulo) ──
    endpoint = input("Endpoint específico (Enter para default del módulo): ").strip() \
               or None

    # ── 6. Ejecución ──
    print()
    return _execute_modules(target, token, endpoint, modules_to_run)


# ──────────────────────────────────────────────────────────────
#  Modo por flags (CLI / CI)
# ──────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    # Sin argumentos → modo interactivo (logo + menú visible)
    if not argv:
        return run_interactive()

    args = build_parser().parse_args(argv)

    # ── 1. Salvaguarda: target autorizado ──
    try:
        validate_target(args.target)
    except ValueError as e:
        print(f"[!] {e}")
        return 2

    # ── 1b. Salvaguarda: endpoint absoluto (si el usuario lo pasó como URL completa) ──
    if args.endpoint and args.endpoint.startswith(("http://", "https://")):
        try:
            validate_target(args.endpoint)
        except ValueError as e:
            print(f"[!] Endpoint: {e}")
            return 2

    # ── 2. Salvaguarda: banner ético (con logo) ──
    if not args.yes and not _accept_disclaimer():
        return 3

    # ── 3. Prerrequisitos por módulo ──
    if "all" in args.module:
        modules_to_run = list(MODULES.keys())
    else:
        modules_to_run = [m for m in MODULES.keys() if m in args.module]

    if not args.token:
        print("[!] Este proyecto requiere --token (JWT de un usuario de bajo privilegio).")
        return 4

    # ── 4. Ejecución ──
    return _execute_modules(args.target, args.token, args.endpoint,
                            modules_to_run, args.output)


if __name__ == "__main__":
    sys.exit(main())