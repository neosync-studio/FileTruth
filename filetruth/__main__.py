import sys

from . import i18n


def _extract_lang_args(argv):
    rest = []
    override = None
    set_lang = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--lang" and i + 1 < len(argv):
            override = argv[i + 1]
            i += 2
            continue
        if a.startswith("--lang="):
            override = a.split("=", 1)[1]
            i += 1
            continue
        if a == "--set-lang" and i + 1 < len(argv):
            set_lang = argv[i + 1]
            i += 2
            continue
        if a.startswith("--set-lang="):
            set_lang = a.split("=", 1)[1]
            i += 1
            continue
        rest.append(a)
        i += 1
    return rest, override, set_lang


def run():
    argv, override, set_lang = _extract_lang_args(sys.argv[1:])
    if override is not None:
        if override not in i18n.LANGUAGES:
            print("Unsupported language: " + override + " (expected en, zh or ja)")
            return 3
        i18n.set_language(override, persist=False)
    if set_lang is not None:
        if set_lang not in i18n.LANGUAGES:
            print("Unsupported language: " + set_lang + " (expected en, zh or ja)")
            return 3
        i18n.set_language(set_lang, persist=True)
        print("Default language set to: " + set_lang)
        if not argv:
            return 0
    if argv:
        from .cli import main
        return main(argv)
    if override is None:
        i18n.first_run_setup()
    from .gui import main as gui_main
    return gui_main()


if __name__ == "__main__":
    sys.exit(run())
