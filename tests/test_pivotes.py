"""Motor de pivote: validación del yaml y decisión por confianza, profundidad, actividad y coste."""
from __future__ import annotations

import pytest
import yaml

from osint.core.pivotes import Pivotes
from osint.core.registry import REGISTRY, load_modules


def _p(tmp_path, reglas, umbral=60):
    f = tmp_path / "p.yaml"
    f.write_text(yaml.safe_dump({"version": 1, "reglas": reglas}), encoding="utf-8")
    return Pivotes.cargar(f, umbral)


BASE = {"origen_tipo": "domain", "modulo": "dns.subdomains", "destino_tipo": "domain",
        "accion": "expandir", "confianza_minima": 90, "coste": 1, "profundidad_maxima": 2,
        "activo": False}


def test_resultado_de_confianza_40_sobre_regla_de_90_no_expande(tmp_path):
    d = _p(tmp_path, [BASE]).decidir("dns.subdomains", "domain", "domain", 40, 0, permitir_activo=False)
    assert d.accion == "bajo_umbral" and not d.expande


def test_regla_floja_no_afloja_el_umbral_global(tmp_path):
    p = _p(tmp_path, [{**BASE, "confianza_minima": 40}])
    assert p.decidir("dns.subdomains", "domain", "domain", 50, 0, permitir_activo=False).accion == "bajo_umbral"
    assert p.decidir("dns.subdomains", "domain", "domain", 60, 0, permitir_activo=False).expande


def test_regla_estricta_endurece_el_umbral_global(tmp_path):
    p = _p(tmp_path, [{**BASE, "confianza_minima": 90}])
    assert p.decidir("dns.subdomains", "domain", "domain", 89, 0, permitir_activo=False).accion == "bajo_umbral"
    assert p.decidir("dns.subdomains", "domain", "domain", 90, 0, permitir_activo=False).expande


def test_ambas_por_encima_del_umbral_expande_y_cobra(tmp_path):
    d = _p(tmp_path, [{**BASE, "coste": 3}]).decidir("dns.subdomains", "domain", "domain", 95, 0,
                                                    permitir_activo=False)
    assert d.expande and d.coste == 3


def test_umbral_configurable(tmp_path):
    p = _p(tmp_path, [{**BASE, "confianza_minima": 20}], umbral=30)
    assert p.decidir("dns.subdomains", "domain", "domain", 40, 0, permitir_activo=False).expande
    assert p.decidir("dns.subdomains", "domain", "domain", 25, 0, permitir_activo=False).accion == "bajo_umbral"


def test_profundidad_maxima(tmp_path):
    p = _p(tmp_path, [{**BASE, "confianza_minima": 90, "profundidad_maxima": 1}])
    assert p.decidir("dns.subdomains", "domain", "domain", 90, 1, permitir_activo=False).expande
    assert p.decidir("dns.subdomains", "domain", "domain", 90, 2, permitir_activo=False).accion == "profundidad"


def test_regla_activa_exige_permiso(tmp_path):
    p = _p(tmp_path, [{**BASE, "modulo": "dns.axfr", "activo": True, "coste": 5}])
    assert p.decidir("dns.axfr", "domain", "domain", 90, 0, permitir_activo=False).accion == "activo_no_permitido"
    assert p.decidir("dns.axfr", "domain", "domain", 90, 0, permitir_activo=True).expande


def test_sin_regla_se_distingue(tmp_path):
    d = _p(tmp_path, [BASE]).decidir("dns.subdomains", "domain", "email", 99, 0, permitir_activo=True)
    assert d.accion == "sin_regla" and d.regla is None


def test_grafo_no_expande(tmp_path):
    p = _p(tmp_path, [{**BASE, "accion": "grafo", "coste": 0}])
    d = p.decidir("dns.subdomains", "domain", "domain", 99, 0, permitir_activo=True)
    assert d.accion == "grafo" and not d.expande


@pytest.mark.parametrize("cambio,msg", [
    ({"destino_tipo": "*"}, "comodín"),
    ({"destino_tipo": ["domain", "*"], "accion": "cosechar"}, "comodín"),
    ({"destino_tipo": "inventado"}, "tipo desconocido"),
    ({"accion": "borrar"}, "acción desconocida"),
    ({"activo": True, "coste": 0}, "coste > 0"),
    ({"confianza_minima": 120}, "fuera de 0-100"),
    ({"destino_tipo": ["domain", "ip"]}, "único destino_tipo"),
])
def test_yaml_invalido_se_rechaza(tmp_path, cambio, msg):
    with pytest.raises(ValueError, match=msg):
        _p(tmp_path, [{**BASE, **cambio}])


def test_falta_un_campo(tmp_path):
    r = dict(BASE)
    del r["coste"]
    with pytest.raises(ValueError, match="faltan campos"):
        _p(tmp_path, [r])


# ── el pivotes.yaml real ────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def real():
    load_modules()
    return Pivotes.cargar()


def test_real_modulos_existen(real):
    assert {r.modulo for r in real.reglas} <= set(REGISTRY)


def test_real_cosechar_con_lista_explicita(real):
    cos = [r for r in real.reglas if r.accion == "cosechar"]
    assert len(cos) == 4
    assert all(set(r.destino_tipos) == {"domain", "ip", "email", "url"} for r in cos)


def test_real_modulos_activos_nunca_cuestan_cero(real):
    for r in real.reglas:
        if r.activo or not REGISTRY[r.modulo].passive:
            assert r.activo and r.coste > 0, f"{r.modulo} → {r.destino_tipos}"


def test_real_cohosted_son_grafo(real):
    for m in ("ip.internetdb", "ip.shodan", "ip.censys"):
        assert real.buscar(m, "ip", "domain").accion == "grafo"


def test_real_alias_del_correo_pasa_el_umbral(real):
    assert real.decidir("email.validate", "email", "username", 65, 0, permitir_activo=False).expande
    assert real.decidir("email.validate", "email", "username", 64, 0, permitir_activo=False).accion == "bajo_umbral"


# ── carga segura y duplicados ───────────────────────────────────────────────
def test_duplicado_exacto_se_rechaza(tmp_path):
    with pytest.raises(ValueError, match="duplica a la 1"):
        _p(tmp_path, [BASE, dict(BASE)])


def test_duplicado_solapado_en_lista_de_cosecha(tmp_path):
    a = {**BASE, "accion": "cosechar", "destino_tipo": ["domain", "ip"], "coste": 0}
    b = {**a, "destino_tipo": ["ip", "email"]}
    with pytest.raises(ValueError, match="duplica"):
        _p(tmp_path, [a, b])


def test_mismo_trio_con_distinta_accion_es_valido(tmp_path):
    cos = {**BASE, "accion": "cosechar", "destino_tipo": ["domain", "email"], "coste": 0}
    assert len(_p(tmp_path, [BASE, cos]).reglas) == 2


def test_cargar_seguro_yaml_truncado_no_revienta(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("version: 1\nreglas:\n  - {origen_tipo: domain, modulo: dns.records, destino_tipo: ", encoding="utf-8")
    p = Pivotes.cargar_seguro(f)
    assert p.reglas == [] and len(p.avisos) == 1 and "sin pivotes" in p.avisos[0]
    assert p.decidir("dns.records", "domain", "ip", 99, 0, permitir_activo=True).accion == "sin_regla"


def test_cargar_seguro_tipo_inexistente_no_revienta(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text(yaml.safe_dump({"version": 1, "reglas": [{**BASE, "destino_tipo": "inventado"}]}), encoding="utf-8")
    p = Pivotes.cargar_seguro(f)
    assert p.reglas == [] and "tipo desconocido" in p.avisos[0]


@pytest.mark.parametrize("contenido", ["", "- 1\n- 2\n", "version: 2\nreglas: []\n"])
def test_cargar_seguro_documentos_raros(tmp_path, contenido):
    f = tmp_path / "p.yaml"
    f.write_text(contenido, encoding="utf-8")
    assert Pivotes.cargar_seguro(f).avisos


def test_cargar_seguro_fichero_inexistente(tmp_path):
    assert Pivotes.cargar_seguro(tmp_path / "no.yaml").avisos


def test_cargar_seguro_valido_no_avisa():
    p = Pivotes.cargar_seguro()
    assert p.reglas and not p.avisos


def test_real_urlscan_ip_dominio_cuesta_uno(real):
    assert real.buscar("web.urlscan", "ip", "domain").coste == 1


def test_grafo_no_se_filtra_por_umbral(real):
    """COHOSTED: confianza 0 con umbral 60 sigue siendo 'grafo', nunca 'bajo_umbral' ni 'sin_regla'."""
    for m in ("ip.internetdb", "ip.shodan", "ip.censys"):
        for conf in (0, 10, 59, 100):
            d = real.decidir(m, "ip", "domain", conf, 0, permitir_activo=False)
            assert d.accion == "grafo", (m, conf, d)
        assert real.decidir(m, "ip", "domain", 0, 99, permitir_activo=False).accion == "grafo"


def test_exif_persona_exige_70(real):
    assert real.buscar("media.exif", "image", "person").confianza_minima == 70
    assert real.decidir("media.exif", "image", "person", 65, 0, permitir_activo=False).accion == "bajo_umbral"
    assert real.decidir("media.exif", "image", "person", 70, 0, permitir_activo=False).expande


def test_github_dominio_cuesta_tres(real):
    assert real.buscar("username.github", "username", "domain").coste == 3
