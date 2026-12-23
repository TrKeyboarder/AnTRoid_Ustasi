"""Lightweight Qt translation loading.

UI strings stay English in source and are looked up via ``QObject.tr()``.
When a compiled catalog exists at ``translations/antroid_ustasi_<lang>.qm``
(build it with ``lrelease`` from the ``.ts`` sources), it is installed on the
QApplication and ``tr()`` picks translations up with no code change.
"""

import os

from PyQt6.QtCore import QLocale, QTranslator


def install_translator(app, language=None):
    """Install the best available .qm catalog on ``app``. Returns path or None."""
    lang = language or QLocale.system().name() or "en"
    candidates = [lang, lang.split("_")[0], lang.split("-")[0]]
    here = os.path.dirname(os.path.abspath(__file__))
    tdir = os.path.join(here, "translations")
    for cand in dict.fromkeys(candidates):
        qm = os.path.join(tdir, f"antroid_ustasi_{cand}.qm")
        if os.path.exists(qm):
            translator = QTranslator(app)
            if translator.load(qm):
                app.installTranslator(translator)
                return qm
    return None
