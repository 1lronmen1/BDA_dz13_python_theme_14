"""Тесты reporting.py — работа с файлами, без сети."""

import json
from pathlib import Path

import pytest

from szi_api_client.reporting import default_output_path, save_json


def test_save_json_creates_file_and_parents(tmp_path):
    target = tmp_path / "deep" / "nested" / "report.json"
    result = {"ip": "1.2.3.4", "verdict": "clean"}
    saved = save_json(result, target)

    assert saved == target
    assert target.is_file()
    assert json.loads(target.read_text(encoding="utf-8")) == result


def test_save_json_overwrites_existing(tmp_path):
    target = tmp_path / "report.json"
    save_json({"v": 1}, target)
    save_json({"v": 2}, target)
    assert json.loads(target.read_text(encoding="utf-8")) == {"v": 2}


def test_save_json_preserves_cyrillic(tmp_path):
    target = tmp_path / "report.json"
    save_json({"note": "привет", "threat": "Троян"}, target)
    raw = target.read_text(encoding="utf-8")
    # ensure_ascii=False — текст виден глазами, а не как \uXXXX
    assert "привет" in raw
    assert "Троян" in raw


def test_save_json_indented(tmp_path):
    target = tmp_path / "report.json"
    save_json({"a": 1, "b": 2}, target)
    raw = target.read_text(encoding="utf-8")
    # indent=2 → есть переводы строк
    assert "\n" in raw


def test_no_tmp_file_left_after_save(tmp_path):
    target = tmp_path / "report.json"
    save_json({"ok": True}, target)
    leftover = list(tmp_path.glob("*.tmp"))
    assert leftover == []


def test_default_output_path():
    p = default_output_path()
    assert p == Path("outputs") / "report.json"


def test_default_output_path_custom_dir(tmp_path):
    p = default_output_path(tmp_path)
    assert p == tmp_path / "report.json"


def test_save_json_raises_on_unwritable_target(tmp_path):
    # путь, где вместо файла уже директория — запись должна упасть с OSError
    dir_as_file = tmp_path / "report.json"
    dir_as_file.mkdir()
    with pytest.raises(OSError):
        save_json({"x": 1}, dir_as_file)