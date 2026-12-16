"""media.exif: marcas, modelos y software no se emiten como persona; las personas reales sí."""
from __future__ import annotations

import pytest

from osint.modules.media.exif import identities


@pytest.mark.parametrize("valor", ["Canon", "Adobe Photoshop", "iPhone 15", "Canon EOS", "Apple",
                                   "Samsung Galaxy", "Adobe Lightroom Classic", "GIMP", "Snapseed",
                                   "Google Pixel", "DJI Mavic", "NIKON CORPORATION", "Picasa"])
def test_equipo_y_software_no_son_personas(valor):
    assert identities({"EXIF:Artist": valor, "EXIF:Creator": valor})["nombres"] == []


def test_nombre_igual_al_modelo_del_propio_fichero_se_descarta():
    tags = {"EXIF:Model": "ZX Vision", "EXIF:Artist": "ZX Vision"}
    assert identities(tags)["nombres"] == []


@pytest.mark.parametrize("valor", ["Ana María López", "Sony Martinez", "Juan Pérez", "Canon Rivera"])
def test_personas_reales_se_conservan(valor):
    assert identities({"EXIF:Artist": valor})["nombres"] == [valor]


def test_equipo_y_persona_en_el_mismo_campo():
    assert identities({"XMP:Creator": "Adobe Photoshop; Ana López"})["nombres"] == ["Ana López"]
