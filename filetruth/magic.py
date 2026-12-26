from .i18n import tr

import os
import re
import zipfile
from .util import safe_display_text
KIND_LABEL = {'jpeg': tr('JPEG 图片'), 'png': tr('PNG 图片'), 'gif': tr('GIF 图片'), 'bmp': tr('BMP 图片'), 'webp': tr('WebP 图片'), 'tiff': tr('TIFF 图片'), 'pdf': tr('PDF 文档'), 'pe': tr('Windows 可执行文件 (PE)'), 'elf': tr('Linux 可执行文件 (ELF)'), 'zip': tr('ZIP 压缩包'), 'docx': tr('Word 文档 (docx)'), 'xlsx': tr('Excel 表格 (xlsx)'), 'pptx': tr('PowerPoint 演示文稿 (pptx)'), 'apk': tr('Android 安装包 (apk)'), 'jar': tr('Java 包 (jar)'), 'ole': tr('旧版 Office / MSI 复合文档 (OLE)'), 'rar': tr('RAR 压缩包'), '7z': tr('7z 压缩包'), 'gzip': tr('GZIP 压缩数据'), 'mp4': tr('MP4 / MOV 视频'), 'wav': tr('WAV 音频'), 'mp3': tr('MP3 音频'), 'sqlite': tr('SQLite 数据库'), 'text': tr('文本文件'), 'unknown': tr('未识别格式'), 'lnk': tr('Windows 快捷方式 (.lnk)'), 'url': tr('Internet 快捷方式 (.url)'), 'reg': tr('Windows 注册表脚本 (.reg)'), 'script': tr('可执行脚本'), 'hta': tr('HTML 应用程序 (.hta)'), 'html': tr('HTML 网页'), 'diskimage': tr('磁盘/光盘映像')}
IMAGE_KINDS = {'jpeg', 'png', 'gif', 'bmp', 'webp', 'tiff'}
ZIP_KINDS = {'zip', 'docx', 'xlsx', 'pptx', 'apk', 'jar'}
EXT_MAP = {'.jpg': {'jpeg'}, '.jpeg': {'jpeg'}, '.jpe': {'jpeg'}, '.png': {'png'}, '.gif': {'gif'}, '.bmp': {'bmp'}, '.webp': {'webp'}, '.tif': {'tiff'}, '.tiff': {'tiff'}, '.pdf': {'pdf'}, '.exe': {'pe'}, '.dll': {'pe'}, '.sys': {'pe'}, '.scr': {'pe'}, '.cpl': {'pe'}, '.ocx': {'pe'}, '.com': {'pe'}, '.msi': {'ole'}, '.doc': {'ole'}, '.xls': {'ole'}, '.ppt': {'ole'}, '.docx': {'docx', 'zip'}, '.docm': {'docx', 'zip'}, '.xlsx': {'xlsx', 'zip'}, '.xlsm': {'xlsx', 'zip'}, '.pptx': {'pptx', 'zip'}, '.pptm': {'pptx', 'zip'}, '.zip': {'zip'}, '.apk': {'apk', 'zip'}, '.jar': {'jar', 'zip'}, '.rar': {'rar'}, '.7z': {'7z'}, '.gz': {'gzip'}, '.tgz': {'gzip'}, '.mp4': {'mp4'}, '.mov': {'mp4'}, '.m4v': {'mp4'}, '.m4a': {'mp4'}, '.3gp': {'mp4'}, '.wav': {'wav'}, '.mp3': {'mp3'}, '.db': {'sqlite'}, '.sqlite': {'sqlite'}, '.txt': {'text'}, '.md': {'text'}, '.csv': {'text'}, '.json': {'text'}, '.xml': {'text'}, '.html': {'html', 'text'}, '.htm': {'html', 'text'}, '.svg': {'html'}, '.js': {'script'}, '.jse': {'script'}, '.vbs': {'script'}, '.vbe': {'script'}, '.wsf': {'script'}, '.wsh': {'script'}, '.ps1': {'script'}, '.bat': {'script'}, '.cmd': {'script'}, '.hta': {'hta'}, '.url': {'url'}, '.lnk': {'lnk'}, '.reg': {'reg'}, '.iso': {'diskimage'}, '.img': {'diskimage'}, '.ini': {'text'}, '.log': {'text'}, '.py': {'text'}, '.c': {'text'}, '.h': {'text'}}
EXECUTABLE_EXTS = {'.exe', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.ps1', '.hta', '.msi', '.lnk', '.url', '.reg', '.dll', '.cpl'}
DOC_EXTS = {'.pdf', '.doc', '.docx', '.docm', '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx', '.pptm', '.jpg', '.jpeg', '.jpe', '.tif', '.tiff', '.png', '.bmp', '.gif', '.webp', '.svg', '.txt', '.md', '.markdown', '.csv', '.json', '.xml', '.html', '.htm', '.rtf', '.mp3', '.wav', '.mp4', '.mov', '.m4v', '.m4a', '.3gp', '.zip', '.rar', '.7z', '.gz', '.tgz', '.apk', '.jar', '.iso', '.img', '.js', '.vbs', '.vbe', '.wsf', '.ps1', '.bat', '.cmd', '.hta', '.py', '.lnk', '.url', '.reg'}
PNG_SIG = b'\x89PNG\r\n\x1a\n'
OLE_SIG = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
LNK_CLSID = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
SCRIPT_EXTS = ('.js', '.jse', '.vbs', '.vbe', '.wsf', '.wsh', '.ps1', '.bat', '.cmd')

def _is_utf16_no_bom(sample):
    if len(sample) < 8 or b'\x00' not in sample[:200]:
        return False
    even = sample[:len(sample) // 2 * 2:2]
    odd = sample[1:len(sample) // 2 * 2:2]
    n = max(1, len(even))
    ev0 = even.count(0)
    od0 = odd.count(0)
    return (od0 > n * 0.35 and ev0 < n * 0.15) or (ev0 > n * 0.35 and od0 < n * 0.15)


def _decode_text_low(data):
    raw = data[:65536]
    if raw.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        return raw.decode('utf-32', 'replace').lower()
    if raw.startswith(b'\xff\xfe'):
        return raw[2:].decode('utf-16-le', 'replace').lower()
    if raw.startswith(b'\xfe\xff'):
        return raw[2:].decode('utf-16-be', 'replace').lower()
    if raw.startswith(b'\xef\xbb\xbf'):
        raw = raw[3:]
    if _is_utf16_no_bom(raw[:1024]):
        even = raw[:len(raw) // 2 * 2:2]
        odd = raw[1:len(raw) // 2 * 2:2]
        n = max(1, len(even))
        if odd.count(0) > n * 0.35 and even.count(0) < n * 0.15:
            return raw[:len(raw) // 2 * 2].decode('utf-16-le', 'replace').lower()
        return raw[:len(raw) // 2 * 2].decode('utf-16-be', 'replace').lower()
    return raw.decode('utf-8', 'replace').lower()


def _is_text(data):
    sample = data[:1024]
    if not sample:
        return False
    if sample[:4] in (b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff'):
        return True
    if sample[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return True
    if _is_utf16_no_bom(sample):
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
            if size < header or i + size > n:
                return seen_media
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

_HTML_LEAD_TAGS = {'html', 'head', 'body', 'title', 'form', 'iframe', 'script', 'meta', 'style', 'link', 'table', 'div', 'p', 'span', 'a', 'img', 'input', 'button', 'textarea', 'select', 'center', 'font', 'ul', 'ol', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'br', 'hr', 'pre', 'code', 'embed', 'object', 'video', 'audio', 'svg', 'template', 'section', 'article', 'header', 'footer', 'nav', 'main', 'canvas', 'noscript', 'base'}


def _looks_bmp(d):
    if len(d) < 26 or d[:2] != b'BM':
        return False
    if d[6:8] != b'\x00\x00' or d[8:10] != b'\x00\x00':
        return False
    off = int.from_bytes(d[10:14], 'little')
    dib = int.from_bytes(d[14:18], 'little')
    if dib not in (12, 16, 40, 52, 56, 64, 108, 124):
        return False
    return off >= 14 + dib


def _looks_fffe_mpeg_chain(d):
    try:
        from .video_check import _parse_mpeg_header, _mpeg_compatible
        first = _parse_mpeg_header(d, 0, len(d))
        if not first:
            return False
        second = _parse_mpeg_header(d, first['frame_len'], len(d))
        return bool(second and _mpeg_compatible(first, second))
    except Exception:
        return False


def _looks_mpeg_audio_header(d):
    if len(d) < 4 or d[0] != 0xFF or (d[1] & 0xE0) != 0xE0:
        return False
    if d[:2] == b'\xff\xfe':
        return _looks_fffe_mpeg_chain(d)
    vbits = (d[1] >> 3) & 3
    lbits = (d[1] >> 1) & 3
    if vbits == 1 or lbits == 0:
        return False
    br_idx = (d[2] >> 4) & 15
    sr_idx = (d[2] >> 2) & 3
    return br_idx not in (0, 15) and sr_idx != 3


def _looks_id3_header(d):
    if len(d) < 10 or d[:3] != b'ID3':
        return False
    if d[3] not in (2, 3, 4) or d[4] == 0xFF:
        return False
    if any(b & 0x80 for b in d[6:10]):
        return False
    return True


_HTML_DOC_TAGS = {'html', 'head', 'body'}
_HTML_RISKY_TAGS = {'form', 'script', 'iframe'}
_TEXT_DOC_EXTS = {'.md', '.markdown', '.rst', '.txt'}


def _html_lead_info(low):
    lead = low.lstrip()
    while True:
        if lead.startswith('<!--'):
            end = lead.find('-->')
            if end < 0:
                break
            lead = lead[end + 3:].lstrip()
            continue
        if lead.startswith('<?'):
            end = lead.find('?>')
            if end < 0:
                break
            lead = lead[end + 2:].lstrip()
            continue
        break
    if lead.startswith('<!doctype html'):
        return ('doctype', lead)
    if lead.startswith('<!doctype svg'):
        return ('svg', lead)
    mt = re.match(r'<([a-z][a-z0-9:-]*)(?=[\s/>])', lead)
    return (mt.group(1) if mt else '', lead)


def _looks_html_lead(low):
    tag, _ = _html_lead_info(low)
    return tag == 'doctype' or tag in _HTML_LEAD_TAGS


def _looks_html_strong(low, doc_ext=False):
    tag, lead = _html_lead_info(low)
    if tag in ('doctype', 'svg') or tag in _HTML_DOC_TAGS:
        return True
    if tag in _HTML_RISKY_TAGS:
        return True
    if tag in _HTML_LEAD_TAGS:
        head = low[:4096]
        if re.search(r'<(?:form|script|iframe)\b', head):
            return True
        if re.search(r'<[a-z][a-z0-9:-]*\b[^>]{0,500}\bon[a-z]{3,}\s*=', head):
            return True
        if re.search(r'<[a-z][a-z0-9:-]*\b[^>]{0,500}(?:href|src|action|formaction|xlink:href|data)\s*=\s*["\']?\s*(?:javascript|vbscript):', head):
            return True
        if re.search(r'<meta\b[^>]*http-equiv\s*=\s*["\']?\s*refresh\b', head):
            return True
        if re.search(r'<svg\b', head):
            return True
    return False


def _looks_hta_doc(low):
    tag, _ = _html_lead_info(low)
    if tag != 'doctype' and tag not in (_HTML_DOC_TAGS | {'hta:application', 'title', 'meta', 'script'}):
        return False
    return '<hta:application' in low[:16384]


def _looks_url_lead(low):
    for line in low.splitlines()[:8]:
        s = line.strip()
        if not s or s.startswith(';') or s.startswith('#'):
            continue
        return s == '[internetshortcut]'
    return False


def detect_kind(path, data):
    d = data
    if d[:3] == b'\xff\xd8\xff':
        return 'jpeg'
    if d[:8] == PNG_SIG:
        return 'png'
    if d[:6] in (b'GIF87a', b'GIF89a'):
        return 'gif'
    if _looks_bmp(d):
        return 'bmp'
    if d[:4] == b'RIFF' and d[8:12] == b'WEBP':
        return 'webp'
    if d[:4] in (b'II*\x00', b'MM\x00*', b'II+\x00', b'MM\x00+'):
        return 'tiff'
    if d[:4] == b'\x7fELF':
        return 'elf'
    if d[:2] == b'MZ' and len(d) >= 64:
        off = int.from_bytes(d[60:64], 'little')
        if 0 < off < len(d) - 4 and d[off:off + 4] == b'PE\x00\x00':
            return 'pe'
    if d[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return classify_zip(path)
    if d[:7] == b'Rar!\x1a\x07\x00' or d[:8] == b'Rar!\x1a\x07\x01\x00':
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
    if _looks_id3_header(d) or _looks_mpeg_audio_header(d):
        return 'mp3'
    if d[:16] == b'SQLite format 3\x00':
        return 'sqlite'
    ext = os.path.splitext(path)[1].lower() if path else ''
    pdf_pos = d.find(b'%PDF-', 0, 1024)
    if pdf_pos == 0 or (pdf_pos > 0 and ext == '.pdf'):
        return 'pdf'
    if d[:4] == b'\x4c\x00\x00\x00' and d[4:20] == LNK_CLSID:
        return 'lnk'
    if len(d) > 32774 and d[32769:32774] == b'CD001':
        return 'diskimage'
    if pdf_pos > 0 and not _is_text(d[:pdf_pos]):
        return 'pdf'
    if _is_text(d):
        low = _decode_text_low(d)
        if _looks_url_lead(low):
            return 'url'
        if 'windows registry editor version' in low[:120] or 'regedit4' in low[:120]:
            return 'reg'
        if _looks_hta_doc(low):
            return 'hta'
        if ext == '.hta':
            return 'hta'
        doc_ext = ext in _TEXT_DOC_EXTS
        if ext in SCRIPT_EXTS:
            if _looks_html_strong(low, doc_ext=False):
                return 'html'
            return 'script'
        if _looks_html_strong(low, doc_ext=doc_ext):
            return 'html'
        if ext in ('.html', '.htm'):
            if _looks_html_lead(low) or any(x in low for x in ('<html', '<!doctype html', '<script', '<body', '<form', '<iframe', '<div', '<meta', '<a ')):
                return 'html'
        if ext in ('.iso', '.img'):
            return 'diskimage'
        return 'text'
    if ext in ('.iso', '.img'):
        return 'diskimage'
    return 'unknown'

def check_extension(report, path, kind):
    name = safe_display_text(os.path.basename(path))
    ext = report.ext
    if name.lower().count('.') >= 2:
        parts = name.lower().split('.')
        if ('.' + parts[-1]) in EXECUTABLE_EXTS and ('.' + parts[-2]) in DOC_EXTS:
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
