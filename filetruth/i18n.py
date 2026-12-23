import json
import os

LANGUAGES = ("en", "zh", "ja")
LANGUAGE_LABELS = {"en": "English", "zh": "中文（简体）", "ja": "日本語"}
DEFAULT_LANGUAGE = "en"
_current = None

try:
    from .translations_en import EN as _EN
except Exception:
    _EN = {}
try:
    from .translations_ja import JA as _JA
except Exception:
    _JA = {}
CATALOG = {"en": _EN, "ja": _JA}


def config_dir():
    return os.environ.get("FILETRUTH_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".filetruth")


def config_path():
    return os.path.join(config_dir(), "config.json")


def load_config():
    try:
        with open(config_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(cfg):
    d = config_dir()
    os.makedirs(d, exist_ok=True)
    with open(config_path(), "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


def resolve_language():
    env = os.environ.get("FILETRUTH_LANG", "").strip().lower()
    if env in LANGUAGES:
        return env
    lang = load_config().get("language")
    if lang in LANGUAGES:
        return lang
    return DEFAULT_LANGUAGE


def get_language():
    global _current
    if _current is None:
        _current = resolve_language()
    return _current


def set_language(lang, persist=True):
    global _current
    if lang not in LANGUAGES:
        raise ValueError("unsupported language: " + str(lang))
    _current = lang
    if persist:
        cfg = load_config()
        cfg["language"] = lang
        save_config(cfg)


def is_first_run():
    if os.environ.get("FILETRUTH_LANG", "").strip().lower() in LANGUAGES:
        return False
    return load_config().get("language") not in LANGUAGES


def tr(text):
    lang = get_language()
    if lang == "zh":
        return text
    table = CATALOG.get(lang)
    if not table:
        return text
    if text in table:
        return table[text]
    return text


def ask_language_choice():
    import tkinter as tk
    root = tk.Tk()
    root.title("FileTruth")
    root.configure(bg="#ffffff")
    root.geometry("460x330")
    root.resizable(False, False)
    try:
        root.eval("tk::PlaceWindow . center")
    except Exception:
        pass
    chosen = {"lang": None}

    def pick(lang):
        chosen["lang"] = lang
        root.destroy()

    tk.Label(root, text="FileTruth", font=("Segoe UI", 22, "bold"), bg="#ffffff", fg="#111827").pack(pady=(26, 4))
    tk.Label(root, text="Choose language  ·  选择语言  ·  言語を選択", font=("Segoe UI", 10),
             bg="#ffffff", fg="#6b7280").pack(pady=(0, 18))
    for lang in LANGUAGES:
        bg = "#2563eb" if lang == DEFAULT_LANGUAGE else "#e5e7eb"
        fg = "white" if lang == DEFAULT_LANGUAGE else "#111827"
        tk.Button(root, text=LANGUAGE_LABELS[lang], command=lambda l=lang: pick(l), font=("Segoe UI", 12),
                  relief="flat", bg=bg, fg=fg, activebackground="#dbeafe", width=24, pady=7,
                  cursor="hand2").pack(pady=5)
    root.protocol("WM_DELETE_WINDOW", lambda: pick(DEFAULT_LANGUAGE))
    root.mainloop()
    return chosen["lang"] or DEFAULT_LANGUAGE


def first_run_setup(dialog=None):
    global _current
    if not is_first_run():
        _current = resolve_language()
        return _current
    chooser = dialog or ask_language_choice
    lang = chooser()
    if lang not in LANGUAGES:
        lang = DEFAULT_LANGUAGE
    set_language(lang, persist=True)
    return lang
