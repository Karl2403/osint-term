"""Tabla de detección: (entrada, tipo, confianza, motivo). Errores incluidos."""
from __future__ import annotations

import pytest

from osint.core.detect import CONFIRMAR_BAJO, TYPE_NAMES, Detection, _bech32_ok, detect
from osint.core.models import E

BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
EVM = "0x" + "ab12" * 10
H32, H40 = "8f14e45fceea167a5a36dedd4bea2543", "da39a3ee5e6b4b0d3255bfef95601890afd80709"

# (entrada, tipo | None=error, confianza, motivo, kwargs, meta)
CASOS = [
    ("example.com", E.DOMAIN, 90, "dominio con punto y TLD", {}, {}),
    ("sub.dominio.co.uk", E.DOMAIN, 90, "dominio con punto y TLD", {}, {}),
    ("xn--bcher-kva.example", E.DOMAIN, 90, "dominio con punto y TLD", {}, {}),
    ("https://example.com/ruta?x=1", E.URL, 95, "esquema de URL explícito", {}, {}),
    ("example.com/ruta", E.URL, 75, "host con ruta y sin esquema", {}, {}),
    ("ftp://x.com", E.URL, 95, "esquema de URL explícito", {}, {}),
    ("192.168.1.1", E.IP, 100, "dirección IP", {}, {}),
    ("2001:db8::1", E.IP, 100, "dirección IP", {}, {}),
    ("192.168.1.1:8080", E.IP, 95, "IP con puerto", {}, {"puerto": 8080}),
    ("[2001:db8::1]:443", E.IP, 95, "IP con puerto", {}, {"puerto": 443}),
    ("10.0.0.0/24", E.CIDR, 95, "notación CIDR", {}, {}),
    ("ana@ejemplo.com", E.EMAIL, 95, "formato de correo", {}, {}),
    ("ana.b@ejemplo.com", E.EMAIL, 95, "formato de correo", {}, {}),
    ("mailto:ana@ejemplo.com", E.EMAIL, 95, "prefijo mailto:", {}, {}),
    ("+34600000000", E.PHONE, 90, "prefijo internacional, número válido", {}, {}),
    ("600000000", E.PHONE, 80, "número válido en la región ES", {"phone_region": "ES"}, {"region": "ES"}),
    ("12345678", E.PHONE, 40, "solo dígitos, sin prefijo ni región válida", {}, {}),
    ("AS15169", E.ASN, 95, "formato ASN", {}, {}),
    ("as15169", E.ASN, 95, "formato ASN", {}, {}),
    (H32, E.HASH, 50, "alfabeto hex", {}, {}),
    (H40, E.HASH, 50, "alfabeto hex", {}, {}),
    (BECH32, E.CRYPTO, 90, "dirección Bech32 válida", {}, {}),
    (EVM, E.CRYPTO, 85, "0x + 40 hex (dirección EVM)", {}, {}),
    ("Karl2403", E.USERNAME, 55, "token único sin punto, espacio ni @", {}, {}),
    ("ana_maria", E.USERNAME, 55, "token único sin punto, espacio ni @", {}, {}),
    ("dominio_sin_punto", E.USERNAME, 55, "token único sin punto, espacio ni @", {}, {}),
    ('"Ana"', E.USERNAME, 55, "token único sin punto, espacio ni @", {}, {}),
    ("Juan Pérez García", E.PERSON, 75, "3 palabras alfabéticas", {}, {}),
    ("Ana María", E.PERSON, 65, "2 palabras alfabéticas", {}, {}),
    # negativos
    ("", None, 0, "objetivo vacío", {}, {}),
    ("noexiste.jpg", None, 0, "el archivo no existe: noexiste.jpg", {}, {}),
    ("ASabc", None, 0, "ASN mal formado: ASabc", {}, {}),
]


@pytest.mark.parametrize("entrada,tipo,conf,motivo,kw,meta", CASOS, ids=[c[0][:30] or "vacio" for c in CASOS])
def test_tabla(entrada, tipo, conf, motivo, kw, meta):
    d = detect(entrada, **kw)
    assert isinstance(d, Detection)
    assert (d.entity.type if d.entity else None) is tipo
    assert d.confianza == conf and d.motivo == motivo
    for k, v in meta.items():
        assert d.entity.meta[k] == v


@pytest.mark.parametrize("entrada,tipo,conf,motivo,kw,meta",
                         [c for c in CASOS if c[1] is not None], ids=lambda x: str(x)[:20])
def test_type_gana_siempre(entrada, tipo, conf, motivo, kw, meta):
    """--type fija el tipo con confianza 100, incluso contra lo que diría la heurística."""
    d = detect(entrada, forced=tipo.value)
    assert d.entity is not None and d.entity.type is tipo
    assert d.confianza == 100 and d.motivo == "tipo forzado con --type"


@pytest.mark.parametrize("entrada,forzado,esperado", [
    ("example.com", "username", E.USERNAME), ("10.0.0.1", "company", E.COMPANY),
    (H40, "username", E.USERNAME), ("Ana María", "company", E.COMPANY),
])
def test_type_contra_la_heuristica(entrada, forzado, esperado):
    assert detect(entrada, forced=forzado).entity.type is esperado


def test_type_invalido_o_desconocido_es_error_con_motivo():
    for d in (detect("10.0.0.1", forced="domain"), detect("x", forced="inventado"),
              detect("x", forced="cert")):
        assert d.entity is None and d.confianza == 0 and d.motivo


def test_todo_retorno_lleva_confianza_y_motivo():
    for entrada, *_ in CASOS:
        d = detect(entrada, phone_region="ES")
        assert isinstance(d.confianza, int) and d.motivo


# ── reglas de desambiguación ───────────────────────────────────────────
def test_0x_de_40_hex_es_crypto_nunca_hash():
    assert detect("0x" + "a" * 40).entity.type is E.CRYPTO
    assert detect("a" * 40).entity.type is E.HASH


@pytest.mark.parametrize("h", [H32, H40, "a" * 64])
def test_hex_sin_prefijo_es_hash_con_confianza_50(h):
    d = detect(h)
    assert (d.entity.type, d.confianza, d.motivo) == (E.HASH, 50, "alfabeto hex")


def test_token_unico_es_username_no_dominio():
    assert detect("dominio_sin_punto").entity.type is E.USERNAME
    assert detect("dominio.com").entity.type is E.DOMAIN


def test_espacio_y_dos_tokens_alfabeticos_es_person():
    assert detect("Ana María").entity.type is E.PERSON
    assert detect("Acme SL").entity.type is E.PERSON
    assert detect("123 456 789 foo") .entity is None


def test_ruta_existente_gana_a_todo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for nombre, tipo in (("example.com.jpg", E.IMAGE), ("informe.pdf", E.DOC)):
        (tmp_path / nombre).write_bytes(b"x")
        d = detect(nombre)
        assert d.entity.type is tipo and d.confianza == 100
    (tmp_path / "sin_extension").write_bytes(b"%PDF-1.7 ...")
    d = detect("sin_extension")
    assert d.entity.type is E.DOC and d.confianza == 90 and "contenido" in d.motivo
    (tmp_path / "karl").write_bytes(b"texto")          # archivo no soportado: no reclama el valor
    assert detect("karl").entity.type is E.USERNAME


def test_rutas_de_imagen_con_formas_distintas(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "foto.jpg").write_bytes(b"x")
    (tmp_path / "ruta con espacios").mkdir()
    (tmp_path / "ruta con espacios" / "foto.jpg").write_bytes(b"x")
    (tmp_path / "C:\\ruta\\foto.jpg").write_bytes(b"x")       # nombre válido en Linux
    for entrada in ("foto.jpg", "~/foto.jpg", '"ruta con espacios/foto.jpg"', "C:\\ruta\\foto.jpg"):
        d = detect(entrada)
        assert d.entity is not None and d.entity.type is E.IMAGE and d.confianza == 100, entrada


def test_extension_sin_archivo_es_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for entrada in ("noexiste.jpg", "informe.pdf", "carpeta/foto.png", "C:\\ruta\\foto.jpg"):
        d = detect(entrada)
        assert d.entity is None and d.confianza == 0 and "no existe" in d.motivo
    assert detect("example.com/informe.pdf").entity.type is E.URL      # host con ruta, no archivo


def test_bech32_invalido_no_es_crypto():
    assert _bech32_ok(BECH32) and not _bech32_ok(BECH32[:-1] + "p")
    assert detect(BECH32[:-1] + "p").entity.type is E.USERNAME


def test_confirmacion_bajo_60():
    assert detect("12345678").necesita_confirmacion
    assert detect("Karl2403").confianza < CONFIRMAR_BAJO
    assert not detect("example.com").necesita_confirmacion


def test_social_se_puede_forzar_y_cert_no():
    assert "social" in TYPE_NAMES and "cert" not in TYPE_NAMES


def test_confirmar_semilla_con_y_sin_tty(monkeypatch):
    from osint import cli
    ent = cli.detect("12345678")
    assert ent.meta["deteccion"]["confianza"] == 40
    assert cli.confirmar_semilla(ent, tty=False) is True
    assert ent.meta["deteccion"]["decidido_sin_tty"] is True
    monkeypatch.setattr(cli.console, "input", lambda *_: "n")
    assert cli.confirmar_semilla(cli.detect("12345678"), tty=True) is False
    monkeypatch.setattr(cli.console, "input", lambda *_: "")
    assert cli.confirmar_semilla(cli.detect("12345678"), tty=True) is True
    assert cli.confirmar_semilla(cli.detect("example.com"), tty=True) is True    # no pregunta


def test_cli_detect_lanza_valueerror_con_el_motivo():
    from osint import cli
    with pytest.raises(ValueError, match="no existe"):
        cli.detect("noexiste.jpg")
    assert cli.detect("600000000", phone_region="ES").type is E.PHONE


@pytest.mark.parametrize("tipo", ["image", "doc"])
def test_type_de_archivo_inexistente_es_error(tipo, tmp_path):
    d = detect(str(tmp_path / "no_existe.bin"), forced=tipo)
    assert d.entity is None and d.confianza == 0 and d.motivo.startswith("el archivo no existe")


def test_type_image_con_archivo_existente_sigue_valiendo(tmp_path):
    f = tmp_path / "x.jpg"
    f.write_bytes(b"\xff\xd8\xff")
    d = detect(str(f), forced="image")
    assert d.entity is not None and d.entity.type is E.IMAGE and d.confianza == 100


@pytest.mark.parametrize("entrada", ["mailto:malo", "mailto:a@", "MAILTO:", "mailto:@x.com"])
def test_mailto_invalido_da_error_explicito(entrada):
    d = detect(entrada)
    assert d.entity is None and d.confianza == 0
    assert d.motivo.startswith("correo no válido tras mailto:")


def test_mailto_con_parametros_se_limpia():
    d = detect("mailto:ana@ejemplo.com?subject=hola")
    assert d.entity is not None and d.entity.type is E.EMAIL and d.entity.value == "ana@ejemplo.com"


@pytest.mark.parametrize("entrada,valor,conf,motivo", [
    ("example.com/mi ruta/x", "https://example.com/mi ruta/x", 75, "host con ruta y sin esquema"),
    ("example.com/ruta uno", "https://example.com/ruta uno", 75, "host con ruta y sin esquema"),
    ("example.com ruta", "https://example.com/ruta", 55, "host seguido de ruta separada por espacio"),
])
def test_host_con_ruta_y_espacio_es_url_no_persona(entrada, valor, conf, motivo):
    d = detect(entrada)
    assert d.entity is not None and d.entity.type is E.URL
    assert (d.entity.value, d.confianza, d.motivo) == (valor, conf, motivo)
    assert d.necesita_confirmacion == (conf < CONFIRMAR_BAJO)


def test_dos_palabras_sin_host_siguen_siendo_persona():
    assert detect("Ana María").entity.type is E.PERSON
    assert detect("Juan Pérez García").entity.type is E.PERSON
