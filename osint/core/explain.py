"""Convierte hallazgos técnicos en frases comprensibles."""
from __future__ import annotations

from .models import Sev

SEV_LABEL = {
    Sev.CRIT: "Crítico — actúa ya",
    Sev.HIGH: "Alto — importante",
    Sev.MED: "Medio — conviene revisar",
    Sev.LOW: "Bajo — contexto útil",
    Sev.INFO: "Información",
}

# (texto a buscar en título+módulo, explicación). Se usa el primero que coincide.
RULES: list[tuple[str, str]] = [
    ("SPF ausente", "Cualquiera puede enviar correos haciéndose pasar por este dominio."),
    ("DMARC ausente", "No hay política que diga qué hacer con correos falsificados del dominio."),
    ("SPF permisivo", "La política de correo es blanda: los suplantadores no se bloquean."),
    ("DMARC en p=none", "DMARC solo monitoriza: los correos falsificados siguen entregándose."),
    ("DNSSEC", "Las respuestas DNS no van firmadas: son más fáciles de falsificar."),
    ("comodín", "Cualquier subdominio inventado resuelve: complica la enumeración y puede ocultar servicios."),
    ("AXFR", "El servidor DNS entrega su lista completa de nombres: se ven todos los subdominios."),
    ("secuestro", "El subdominio apunta a un servicio sin reclamar: un atacante podría ocuparlo."),
    ("CNAME colgante", "El alias apunta a un nombre que ya no existe: posible secuestro de subdominio."),
    ("CVE", "El servicio expuesto tiene vulnerabilidades públicas conocidas."),
    ("Certificado caducado", "El certificado TLS ha caducado: los navegadores mostrarán un aviso."),
    ("Certificado caduca", "El certificado TLS está a punto de caducar."),
    ("TLS antiguo", "El servidor acepta una versión de TLS obsoleta."),
    ("abierto", "Hay un servicio escuchando; si está desactualizado es una puerta de entrada."),
    ("GPS presente", "La foto guarda las coordenadas exactas de dónde se tomó."),
    ("Sin metadatos", "El archivo no conserva metadatos (redes sociales y WhatsApp los eliminan)."),
    ("Brecha", "El correo aparece en filtraciones conocidas: revisa contraseñas reutilizadas."),
    ("brecha", "El correo aparece en filtraciones conocidas: revisa contraseñas reutilizadas."),
    ("Expuesto", "Hay una ruta sensible publicada en el servidor."),
    (".git", "El repositorio está publicado: se puede reconstruir el código fuente."),
    (".env", "Hay un archivo de variables de entorno accesible: suele contener credenciales."),
    ("Falta cabecera", "El servidor no envía una cabecera de seguridad recomendada."),
    ("Cookie sin", "Una cookie no tiene las protecciones recomendadas (Secure/HttpOnly)."),
    ("Tecnología", "Software identificado: permite buscar vulnerabilidades de esa versión."),
    ("Dominio reciente", "Dominio registrado hace poco: típico de campañas de phishing."),
    ("Registrador", "Empresa con la que se registró el dominio y fechas clave."),
    ("Caduca el dominio", "El dominio expira pronto: si no se renueva, alguien podría comprarlo."),
    ("NS ", "Estos servidores DNS gestionan el dominio."),
    ("Proveedor de correo", "Este proveedor recibe el correo del dominio."),
    ("Host histórico", "Ese nombre existió antes; puede seguir activo o estar libre para toma."),
    ("URL con parámetros", "Las URLs con parámetros suelen revelar tecnologías y puntos de entrada."),
    ("ASN", "Bloque de red del proveedor; sirve para delimitar la infraestructura."),
    ("Cuenta en", "Perfil público encontrado con ese alias."),
    ("rDNS", "Nombre inverso del servidor: revela su función o proveedor."),
    ("Metadatos", "Datos ocultos en el archivo: autor, dispositivo, software y fechas."),
    ("CNAME", "Registro que apunta a otro servicio; puede quedar huérfano y ser tomado."),
    ("Saldo", "La dirección tiene fondos; revisa los movimientos como historial de pagos."),
    ("GitHub", "Perfil público de desarrollo con datos personales y correos en commits."),
    ("Gravatar", "Perfil público asociado al correo: nombre, foto y otras cuentas."),
    ("Registrado en", "El correo tiene cuenta creada en ese servicio."),
    ("desechable", "Correo temporal: suele usarse para registros anónimos o fraude."),
    ("Reputación", "Valoración de servicios de inteligencia sobre si es malicioso."),
    ("Denuncias", "Otros usuarios han denunciado actividad maliciosa desde esta IP."),
    ("Dork", "Búsqueda avanzada preparada: ábrela en el navegador para revisar resultados."),
]

FALLBACK = {
    Sev.CRIT: "Requiere atención inmediata.",
    Sev.HIGH: "Dato relevante para el análisis.",
    Sev.MED: "Dato de contexto que conviene revisar.",
    Sev.LOW: "Detalle secundario, útil para ampliar.",
    Sev.INFO: "Información de referencia.",
}


def explain(res) -> str:
    note = getattr(res, "note", "") if not isinstance(res, dict) else res.get("note", "")
    if note:
        return note
    title = res["title"] if isinstance(res, dict) else res.title
    module = res["module"] if isinstance(res, dict) else res.module
    sev = Sev(res["severity"]) if isinstance(res, dict) else res.severity
    text = f"{title} {module}".lower()
    for needle, phrase in RULES:
        if needle.lower() in text:
            return phrase
    return FALLBACK[sev]


def headline(results: list) -> str:
    real = [r for r in results if r.kind != "error"]
    crit = sum(1 for r in real if r.severity is Sev.CRIT)
    high = sum(1 for r in real if r.severity is Sev.HIGH)
    if crit:
        return f"[bold red]{crit} hallazgo(s) crítico(s).[/bold red] Revísalos antes que nada."
    if high:
        return f"[bold orange1]{high} hallazgo(s) de nivel alto.[/bold orange1] Hay cosas que revisar."
    if real:
        return f"[green]{len(real)} resultados sin urgencia.[/green] Sirven para construir el perfil."
    return "Sin hallazgos."
