from __future__ import annotations

import os

from osint.report.writers import purge_out


def job(base, nombre, mtime):
    d = base / nombre
    d.mkdir()
    (d / "results.jsonl").write_text("{}")
    os.utime(d, (mtime, mtime))
    return d


def test_purga_deja_los_n_mas_recientes(tmp_path):
    jobs = [job(tmp_path, f"j{i}", 1000 + i) for i in range(5)]
    otro = tmp_path / "no-es-job"
    otro.mkdir()
    borrados = purge_out(tmp_path, 2)
    assert sorted(d.name for d in borrados) == ["j0", "j1", "j2"]
    assert jobs[4].exists() and jobs[3].exists() and otro.exists()


def test_el_job_en_curso_nunca_se_borra(tmp_path):
    viejo = job(tmp_path, "viejo", 1)
    job(tmp_path, "nuevo", 99)
    assert purge_out(tmp_path, 1, protect=viejo) and viejo.exists()
    assert not (tmp_path / "nuevo").exists()


def test_keep_invalido_o_dir_inexistente(tmp_path):
    job(tmp_path, "a", 1)
    assert purge_out(tmp_path, 0) == [] and purge_out(tmp_path / "nada", 3) == []
    assert (tmp_path / "a").exists()
