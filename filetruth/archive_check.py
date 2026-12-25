from .i18n import tr

import io
import os
import struct
import zipfile
from xml.etree import ElementTree as ET
from .model import Report
from .util import human_size
EXEC_EXTS = ('.exe', '.dll', '.scr', '.com', '.pif', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.ps1', '.hta', '.msi', '.lnk', '.url', '.cpl', '.reg')
ZIP_CRC_TEST_LIMIT = 256 * 1024 * 1024
ZIP_MEMBER_READ_LIMIT = 4 * 1024 * 1024


def _zip_read_limited(zf, name, limit=ZIP_MEMBER_READ_LIMIT):
    try:
        info = zf.getinfo(name)
        if info.file_size > limit:
            return None
        with zf.open(info) as f:
            raw = f.read(limit + 1)
    except Exception:
        return None
    if len(raw) > limit:
        return None
    return raw


def _clip_text(value, limit):
    value = value or ''
    return value if len(value) <= limit else value[:limit]


def _office_meta(report, zf, names):
    lower = [n.lower() for n in names]
    skipped_large = False
    macros = [n for n in names if n.lower().endswith('vbaproject.bin')]
    if macros:
        report.add('warn', tr('文档包含 VBA 宏工程 (vbaProject.bin)'), tr('打开文档时可能执行宏代码，除非确认来源否则不要启用宏'))
    embeds = [n for n in names if '/embeddings/' in n.lower()]
    if embeds:
        report.add('info', tr('文档内嵌了 ') + f'{len(embeds)}' + tr(' 个对象/附件'), '、'.join(_clip_text(x, 200) for x in embeds[:5]) + (tr(' 等') if len(embeds) > 5 else ''))
    ext_links = []
    for n in names:
        if n.lower().endswith('.rels'):
            raw = _zip_read_limited(zf, n)
            if raw is None:
                skipped_large = True
                continue
            try:
                root = ET.fromstring(raw)
            except Exception:
                continue
            for elem in root.iter():
                if not isinstance(elem.tag, str) or elem.tag.rsplit('}', 1)[-1] != 'Relationship':
                    continue
                mode = (elem.attrib.get('TargetMode') or elem.attrib.get('targetmode') or '').strip().lower()
                if mode != 'external':
                    continue
                rel_type = (elem.attrib.get('Type') or '').lower()
                if 'hyperlink' in rel_type:
                    continue
                target = (elem.attrib.get('Target') or '').strip()
                if target:
                    val = _clip_text(target, 300)
                    if val and val not in ext_links:
                        ext_links.append(val)
    if ext_links:
        report.add('info', tr('文档引用了 ') + f'{len(ext_links)}' + tr(' 个外部链接'), '、'.join(ext_links[:4])[:1200])
    core = {}
    app = {}
    for target in ('docProps/core.xml', 'docProps/app.xml'):
        try:
            zf.getinfo(target)
        except KeyError:
            continue
        raw = _zip_read_limited(zf, target)
        if raw is None:
            skipped_large = True
            continue
        try:
            root = ET.fromstring(raw)
        except Exception:
            continue
        vals = {}
        for el in root.iter():
            tag = el.tag.split('}')[-1]
            if el.text and el.text.strip():
                vals[tag] = el.text.strip()
        if target.endswith('core.xml'):
            core = vals
        else:
            app = vals
    if core:
        creator = _clip_text(core.get('creator', ''), 200)
        last = _clip_text(core.get('lastModifiedBy', ''), 200)
        created = _clip_text(core.get('created', ''), 64)
        modified = _clip_text(core.get('modified', ''), 64)
        revision = _clip_text(core.get('revision', ''), 32)
        title = _clip_text(core.get('title', ''), 500)
        if title:
            report.fact(tr('文档标题'), title)
        report.fact(tr('创建者'), creator)
        report.fact(tr('最后修改者'), last)
        report.fact(tr('创建时间'), created.replace('T', ' ').replace('Z', ' UTC'))
        report.fact(tr('修改时间'), modified.replace('T', ' ').replace('Z', ' UTC'))
        report.fact(tr('修订次数'), revision)
        if creator and last and (creator != last):
            report.add('info', tr('最后修改者与创建者不是同一人'), tr('创建者: ') + f'{creator}' + tr('；最后修改者: ') + f'{last}')
        if created and modified and (modified > created):
            report.add('info', tr('文档创建之后被修改过'), tr('创建 ') + f'{created[:19]}' + tr(' → 修改 ') + f'{modified[:19]}')
    else:
        report.fact(tr('文档属性'), tr('未找到 docProps/core.xml'))
    if app:
        appname = _clip_text(app.get('Application', ''), 200)
        company = _clip_text(app.get('Company', ''), 200)
        if appname:
            report.fact(tr('生成软件'), appname)
            report.add('info', tr('文档由 ') + f'{appname}' + tr(' 生成/保存'))
        if company:
            report.fact(tr('公司'), company)
    if skipped_large:
        report.add('info', tr('压缩包内部分条目过大，已跳过读取'))

class _SliceReader(io.RawIOBase):
    def __init__(self, data, end):
        self._data = memoryview(data)[:end]
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def read(self, n=-1):
        if self._pos >= len(self._data):
            return b''
        if n is None or n < 0:
            n = len(self._data) - self._pos
        chunk = self._data[self._pos:self._pos + n].tobytes()
        self._pos += len(chunk)
        return chunk

    def seek(self, off, whence=0):
        if whence == 0:
            pos = off
        elif whence == 1:
            pos = self._pos + off
        elif whence == 2:
            pos = len(self._data) + off
        else:
            raise ValueError('invalid whence')
        if pos < 0:
            raise ValueError('negative seek position')
        self._pos = pos
        return self._pos

    def tell(self):
        return self._pos


def _zip_eocd_info(data, pos):
    if pos < 0 or pos + 22 > len(data) or data[pos:pos + 4] != b'PK\x05\x06':
        return None
    try:
        disk, cd_disk, n_disk, n_total, cd_size, cd_off, clen = struct.unpack('<HHHHIIH', data[pos + 4:pos + 22])
    except Exception:
        return None
    if pos + 22 + clen > len(data):
        return None
    end = pos + 22 + clen
    if n_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        loc = pos - 20
        if loc >= 0 and data[loc:loc + 4] == b'PK\x06\x07':
            return (end, True, None)
        return None
    if n_total == 0 and cd_size == 0:
        return (end, False, pos)
    valid_cd = False
    if cd_size <= pos and data[pos - cd_size:pos - cd_size + 4] == b'PK\x01\x02':
        valid_cd = True
    elif cd_off < pos and cd_off + cd_size <= pos and data[cd_off:cd_off + 4] == b'PK\x01\x02':
        valid_cd = True
    if not valid_cd:
        return None
    archive_start = pos - cd_size - cd_off
    if archive_start < 0:
        archive_start = None
    return (end, n_total > 0 or cd_size > 0, archive_start)


def _zip_eocd_valid(data, pos):
    return _zip_eocd_info(data, pos) is not None


def _find_zip_eocd_end(data):
    pos = 0
    found = 0
    start0 = None
    first_nonempty = None
    first_empty = None
    while True:
        pos = data.find(b'PK\x05\x06', pos)
        if pos == -1:
            break
        found += 1
        if found > 100000:
            break
        info = _zip_eocd_info(data, pos)
        if info is not None:
            end, nonempty, archive_start = info
            if archive_start == 0:
                if start0 is None or nonempty:
                    start0 = (end, nonempty)
            elif nonempty and first_nonempty is None:
                first_nonempty = (end, nonempty)
            elif not nonempty and first_empty is None:
                first_empty = (end, nonempty)
        pos += 4
    best = start0 or first_nonempty or first_empty
    return best[0] if best else None

def analyze_zip(report, path, data, kind):
    eocd_end = _find_zip_eocd_end(data) if data else None
    zf = None
    if eocd_end is not None:
        try:
            zf = zipfile.ZipFile(_SliceReader(data, eocd_end))
        except Exception:
            zf = None
            eocd_end = None
    if zf is None:
        try:
            if path and os.path.isfile(path):
                zf = zipfile.ZipFile(path)
            else:
                zf = zipfile.ZipFile(io.BytesIO(data))
        except Exception as e:
            report.add('danger', tr('ZIP 结构损坏，无法正常打开'), f'{type(e).__name__}: {e}')
            return
    with zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        report.fact(tr('压缩包条目数'), len(infos))
        total = sum((i.file_size for i in infos))
        comp = sum((i.compress_size for i in infos)) or 1
        ratio_bomb = total > 50 * 1024 * 1024 and total / comp > 100
        if ratio_bomb:
            report.add('warn', tr('压缩比异常高，疑似压缩炸弹'), f'{human_size(comp)}' + tr(' 解压后达 ') + f'{human_size(total)}')
        encrypted = [i for i in infos if getattr(i, 'flag_bits', 0) & 0x1]
        if encrypted:
            enc_names = [i.filename for i in encrypted]
            report.add('info', tr('压缩包内含加密条目，已跳过全量 CRC 校验'), f'{len(encrypted)} ' + tr('个加密条目') + ': ' + '、'.join(enc_names[:5]))
        elif ratio_bomb or total > ZIP_CRC_TEST_LIMIT:
            report.add('info', tr('解压后体积较大或压缩比过高，已跳过全量 CRC 校验'), human_size(comp) + ' -> ' + human_size(total))
        else:
            bad = None
            err = None
            try:
                bad = zf.testzip()
            except Exception as e:
                err = e
            if err is not None:
                report.add('info', tr('压缩包 CRC 校验未完成'), f'{type(err).__name__}: {err}')
            elif bad:
                report.add('warn', tr('压缩包内有文件的 CRC 校验失败'), tr('首个出错文件: ') + f'{bad}' + tr('；内容损坏或被改动'))
            else:
                report.add('ok', tr('压缩包内全部文件 CRC 校验通过'))
        report.fact(tr('解压后总大小'), human_size(total))
        susp = [n for n in names if n.lower().endswith(EXEC_EXTS)]
        if susp:
            report.add('info', tr('压缩包内含 ') + f'{len(susp)}' + tr(' 个可执行/脚本类文件'), tr('、').join(susp[:6]) + (tr(' 等') if len(susp) > 6 else ''))
        if zf.comment:
            report.add('info', tr('压缩包带有注释'), zf.comment.decode('utf-8', 'replace')[:160])
        if kind in ('docx', 'xlsx', 'pptx'):
            _office_meta(report, zf, names)
        elif kind in ('zip', 'apk', 'jar'):
            for n in names[:200]:
                low = n.lower()
                if low.endswith('.apk') and kind == 'zip':
                    report.add('info', tr('压缩包内含 APK 安装包'), n)
                if kind == 'jar' and low == 'meta-inf/manifest.mf':
                    raw = _zip_read_limited(zf, n, 256 * 1024)
                    if raw is not None:
                        txt = raw.decode('utf-8', 'replace')[:300]
                        report.fact('JAR Manifest', txt.replace('\r', '').replace('\n', ' | ')[:200])
    if eocd_end is not None and eocd_end < len(data):
        tail = data[eocd_end:]
        report.add('warn', tr('压缩包末尾附加了 ') + f'{len(tail)}' + tr(' 字节额外数据'), tr('正常 ZIP 不应在结束记录后还有数据，可能被拼接了其他文件'))

def analyze_ole(report, data, path):
    report.add('info', tr('旧版 OLE 复合文档（.doc / .xls / .ppt / .msi 之一）'))
    vba = '_VBA_PROJECT'.encode('utf-16le') in data or '_VBA_PROJECT'.encode('ascii') in data
    if vba:
        report.add('warn', tr('疑似包含 VBA 宏工程'), tr('检测到 _VBA_PROJECT 流名，打开时可能执行宏'))
    if data[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        report.add('ok', tr('OLE 文件头正常'))
