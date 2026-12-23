"""i18n port regression tests: JSON catalogs + JsonTranslator + widget pass.

The Turkish catalog is the reference: upstream's i18n/json/tr.json ported
into this repo. Tests must not depend on the developer's QSettings language,
so the Turkish translator is installed explicitly and removed afterwards.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_catalogs_present_and_turkish_complete():
    from python.gui.i18n import catalog_dir

    tr_path = catalog_dir() / "tr.json"
    en_path = catalog_dir() / "en.json"
    assert tr_path.is_file(), f"missing Turkish catalog at {tr_path}"
    assert en_path.is_file(), f"missing English catalog at {en_path}"
    tr = json.loads(tr_path.read_text(encoding="utf-8"))
    strings = tr.get("strings") or {}
    # Core chrome strings must have Turkish translations.
    assert strings.get("No phone detected") == "Telefon algılanmadı"
    assert strings.get("Connect a device over USB")
    assert strings.get("STOP") == "DUR"
    assert len(strings) > 500


def test_json_translator_lookup_and_fallback():
    from python.gui.i18n import JsonTranslator, catalog_dir

    translator = JsonTranslator(str(catalog_dir() / "tr.json"))
    assert len(translator) > 500
    assert translator.translate("ctx", "No phone detected") == "Telefon algılanmadı"
    # Missing keys fall back to the English source, never crash/empty.
    assert translator.translate("ctx", "ZZZ-not-a-real-string") == "ZZZ-not-a-real-string"
    assert translator.translate("ctx", "") == ""


def test_window_labels_translate_to_turkish(test_window):
    from PyQt6.QtWidgets import QApplication, QLabel

    from python.gui.i18n import reset_for_tests, set_language, translate_existing_widgets

    win = test_window(())  # factory creates the QApplication first
    app = QApplication.instance()
    assert app is not None
    try:
        set_language(app, "tr")
        replaced = translate_existing_widgets(win)
        assert replaced > 0
        texts = [l.text() for l in win.findChildren(QLabel)]
        assert "Telefon algılanmadı" in texts, texts[:10]
    finally:
        reset_for_tests()


def test_settings_language_selector_exists(test_window):
    win = test_window(())
    combo = getattr(win, "_s_language", None)
    assert combo is not None, "settings language selector missing"
    codes = [combo.itemData(i) for i in range(combo.count())]
    assert "tr" in codes and "en" in codes
