import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from filetruth import i18n  # noqa: E402

if __name__ == "__main__":
    i18n.first_run_setup()
    from filetruth.gui import main  # noqa: E402
    sys.exit(main(sys.argv[1:]))
