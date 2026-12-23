from .i18n import tr

import os
import zipfile
KIND_LABEL = {'jpeg': tr('JPEG 图片'), 'png': tr('PNG 图片'), 'gif': tr('GIF 图片'), 'bmp': tr('BMP 图片'), 'webp': tr('WebP 图片'), 'tiff': tr('TIFF 图片'), 'pdf': tr('PDF 文档'), 'pe': tr('Windows 可执行文件 (PE)'), 'elf': tr('Linux 可执行文件 (ELF)'), 'zip': tr('ZIP 压缩包'), 'docx': tr('Word 文档 (docx)'), 'xlsx': tr('Excel 表格 (xlsx)'), 'pptx': tr('PowerPoint 演示文稿 (pptx)'), 'apk': tr('Android 安装包 (apk)'), 'jar': tr('Java 包 (jar)'), 'ole': tr('旧版 Office / MSI 复合文档 (OLE)'), 'rar': tr('RAR 压缩包'), '7z': tr('7z 压缩包'), 'gzip': tr('GZIP 压缩数据'), 'mp4': tr('MP4 / MOV 视频'), 'wav': tr('WAV 音频'), 'mp3': tr('MP3 音频'), 'sqlite': tr('SQLite 数据库'), 'text': tr('文本文件'), 'unknown': tr('未识别格式')}
IMAGE_KINDS = {'jpeg', 'png', 'gif', 'bmp', 'webp', 'tiff'}
ZIP_KINDS = {'zip', 'docx', 'xlsx', 'pptx', 'apk', 'jar'}
EXT_MAP = {'.jpg': {'jpeg'}, '.jpeg': {'jpeg'}, '.jpe': {'jpeg'}, '.png': {'png'}, '.gif': {'gif'}, '.bmp': {'bmp'}, '.webp': {'webp'}, '.tif': {'tiff'}, '.tiff': {'tiff'}, '.pdf': {'pdf'}, '.exe': {'pe'}, '.dll': {'pe'}, '.sys': {'pe'}, '.scr': {'pe'}, '.cpl': {'pe'}, '.ocx': {'pe'}, '.com': {'pe'}, '.msi': {'ole'}, '.doc': {'ole'}, '.xls': {'ole'}, '.ppt': {'ole'}, '.docx': {'docx', 'zip'}, '.xlsx': {'xlsx', 'zip'}, '.pptx': {'pptx', 'zip'}, '.zip': {'zip'}, '.apk': {'apk', 'zip'}, '.jar': {'jar', 'zip'}, '.rar': {'rar'}, '.7z': {'7z'}, '.gz': {'gzip'}, '.tgz': {'gzip'}, '.mp4': {'mp4'}, '.mov': {'mp4'}, '.m4v': {'mp4'}, '.m4a': {'mp4'}, '.3gp': {'mp4'}, '.wav': {'wav'}, '.mp3': {'mp3'}, '.db': {'sqlite'}, '.sqlite': {'sqlite'}, '.txt': {'text'}, '.md': {'text'}, '.csv': {'text'}, '.json': {'text'}, '.xml': {'text'}, '.html': {'text'}, '.htm': {'text'}, '.js': {'text'}, '.ps1': {'text'}, '.bat': {'text'}, '.cmd': {'text'}, '.ini': {'text'}, '.log': {'text'}, '.py': {'text'}, '.c': {'text'}, '.h': {'text'}}
EXECUTABLE_EXTS = {'.exe', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.ps1', '.hta', '.msi', '.lnk', '.dll'}
DOC_EXTS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.jpg', '.jpeg', '.png', '.txt', '.csv'}
PNG_SIG = b'\x89PNG\r\n\x1a\n'
OLE_SIG = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'

def _is_text(data):
    sample = data[:1024]
    if not sample:
        return False
    if sample[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return True
    if b'\x00' in sample:
        return False
    head = sample[:512]
    try:
        head.decode('utf-8')
        return True
    except Exception:
        printable = sum((1 for b in head if 32 <= b < 127 or b >= 128 or b in (9, 10, 13)))
        return printable / max(1, len(head)) > 0.9

def classify_zip(path):
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
    except Exception:
        return 'zip'
    if '[Content_Types].xml' in names:
        if any((n.startswith('word/') for n in names)):
            return 'docx'
        if any((n.startswith('xl/') for n in names)):
            return 'xlsx'
        if any((n.startswith('ppt/') for n in names)):
            return 'pptx'
    if 'AndroidManifest.xml' in names:
        return 'apk'
    if 'META-INF/MANIFEST.MF' in names:
        return 'jar'
    return 'zip'

def _looks_mp4(d):
    n = len(d)
    i = 0
    seen_media = False
    for _ in range(200000):
        if i + 8 > n:
            return seen_media
        raw_size = int.from_bytes(d[i:i + 4], 'big')
        typ = d[i + 4:i + 8]
        header = 8
        if raw_size == 1:
            if i + 16 > n:
                return seen_media
            size = int.from_bytes(d[i + 8:i + 16], 'big')
            header = 16
        elif raw_size == 0:
            size = n - i
        else:
            size = raw_size
        if typ in (b'ftyp', b'styp', b'moov', b'moof'):
            return True
        if typ not in (b'free', b'skip', b'wide', b'mdat', b'uuid', b'pnot', b'pdin', b'sidx', b'emsg', b'prft'):
            return seen_media
        if typ in (b'mdat', b'uuid', b'sidx', b'emsg'):
            seen_media = True
        if size < header or i + size > n:
            return seen_media or typ in (b'mdat', b'moov')
        i += size
        if i >= n:
            return seen_media
    return seen_media

def detect_kind(path, data):
    d = data
    if d[:3] == b'\xff\xd8\xff':
        return 'jpeg'
    if d[:8] == PNG_SIG:
        return 'png'
    if d[:6] in (b'GIF87a', b'GIF89a'):
        return 'gif'
    if d[:2] == b'BM' and len(d) > 18:
        return 'bmp'
    if d[:4] == b'RIFF' and d[8:12] == b'WEBP':
        return 'webp'
    if d[:4] in (b'II*\x00', b'MM\x00*'):
        return 'tiff'
    if d[:4] == b'\x7fELF':
        return 'elf'
    if d[:2] == b'MZ' and len(d) >= 64:
        off = int.from_bytes(d[60:64], 'little')
        if 0 < off < len(d) - 4 and d[off:off + 4] == b'PE\x00\x00':
            return 'pe'
    if d[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return classify_zip(path)
    if d[:4] == b'Rar!':
        return 'rar'
    if d[:6] == b"7z\xbc\xaf'\x1c":
        return '7z'
    if d[:2] == b'\x1f\x8b':
        return 'gzip'
    if d[:8] == OLE_SIG:
        return 'ole'
    if _looks_mp4(d):
        return 'mp4'
    if d[:4] == b'RIFF' and d[8:12] == b'WAVE':
        return 'wav'
    if d[:3] == b'ID3' or d[:2] in (b'\xff\xfb', b'\xff\xf3', b'\xff\xf2'):
        return 'mp3'
    if d[:16] == b'SQLite format 3\x00':
        return 'sqlite'
    if b'%PDF-' in d[:1024]:
        return 'pdf'
    if _is_text(d):
        return 'text'
    return 'unknown'

def check_extension(report, path, kind):
    name = os.path.basename(path)
    ext = report.ext
    if name.lower().count('.') >= 2:
        parts = name.lower().split('.')
        if parts[-1] in EXECUTABLE_EXTS and '.' + parts[-2] in DOC_EXTS:
            report.add('danger', tr('文件名使用双扩展名伪装'), tr('「') + f'{name}' + tr('」实际以 ') + f'{parts[-1]}' + tr(' 结尾，前面的 ') + f'{parts[-2]}' + tr(' 只是骗人的文件名'))
    if ext not in EXT_MAP or kind == 'unknown':
        return
    expected = EXT_MAP[ext]
    if kind in expected:
        return
    if kind == 'pe':
        report.add('danger', tr('扩展名与实际内容不符：文件名为 ') + f'{ext}' + tr('，实际是 Windows 可执行程序'), tr('这是典型的伪装手法（例如把 exe 改名成 .jpg / .pdf 骗人双击）'))
        return
    if kind in ('elf', 'ole') and ext not in expected:
        report.add('warn', tr('扩展名与实际内容不符：扩展名 ') + f'{ext}' + tr('，实际格式为 ') + f'{KIND_LABEL.get(kind, kind)}')
        return
    report.add('warn', tr('扩展名与实际内容不符：扩展名 ') + f'{ext}' + tr('，实际格式为 ') + f'{KIND_LABEL.get(kind, kind)}', tr('文件扩展名可能被改过，或文件被其他程序重新生成'))
