from .i18n import tr

import os
import sys

def available():
    return sys.platform == 'win32'

def _project_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _launch_command():
    root = _project_root()
    pyw = os.path.join(root, '.venv', 'Scripts', 'pythonw.exe')
    if not os.path.isfile(pyw):
        pyw = sys.executable
    launcher = os.path.join(root, 'ctx_launch.py')
    return f'"{pyw}" "{launcher}" "%1"'
TARGETS = (('Software\\Classes\\*\\shell\\FileTruth', tr('用 FileTruth 检测')), ('Software\\Classes\\Directory\\shell\\FileTruth', tr('用 FileTruth 检测整个文件夹')))

def is_installed():
    if not available():
        return False
    import winreg
    try:
        for key_path, _ in TARGETS:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path):
                pass
        return True
    except OSError:
        return False

def install():
    if not available():
        raise RuntimeError(tr('资源管理器右键菜单仅支持 Windows'))
    import winreg
    cmd = _launch_command()
    for key_path, label in TARGETS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as k:
            winreg.SetValueEx(k, '', 0, winreg.REG_SZ, label)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path + '\\command') as ck:
            winreg.SetValueEx(ck, '', 0, winreg.REG_SZ, cmd)
    return tr('已开启资源管理器右键菜单：在文件或文件夹上点右键，选择「用 FileTruth 检测」')

def uninstall():
    if not available():
        raise RuntimeError(tr('资源管理器右键菜单仅支持 Windows'))
    import winreg
    for key_path, _ in TARGETS:
        for sub in (key_path + '\\command', key_path):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass
    return tr('已关闭资源管理器右键菜单')
