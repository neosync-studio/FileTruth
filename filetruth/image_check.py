from .i18n import tr

import hashlib
import io
import re
import struct
import zlib
from .model import Report
try:
    from PIL import Image
except Exception:
    Image = None
EDIT_SOFTWARE = ('photoshop', 'adobe', 'lightroom', 'gimp', 'snapseed', 'picsart', 'canva', 'corel', 'paint.net', 'affinity', 'inkscape', 'meitu', '美图', '醒图', '光影', 'acdsee', 'pixelmator', 'krita', 'capture one', 'dxo', 'luminar', 'picasa', 'fotor', 'fotor', '剪映', '美颜', '轻颜', 'b612')
MAX_DECODE_PIXELS = 64_000_000
MAX_PNG_TEXT_CHUNK = 1024 * 1024
MAX_PNG_TEXT_BYTES = 2 * 1024 * 1024
MAX_PNG_CHUNKS = 100000
MAX_JPEG_SEGMENTS = 20000
MAX_JPEG_SEGMENT_BYTES = 32 * 1024 * 1024
AI_KEYS = ('parameters', 'prompt', 'workflow', 'sd-metadata', 'invokeai_metadata', 'invokeai_graph')
ZIGZAG = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63]
IJG_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
IJG_CHROMA = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99]

def _ijg_table(base, q):
    q = max(1, min(100, q))
    scale = 200 - 2 * q if q >= 50 else max(1, 5000 // q)
    out = []
    for k in range(64):
        v = base[ZIGZAG[k]]
        t = (v * scale + 50) // 100
        out.append(max(1, min(255, t)))
    return out

def _quality_from_table(table, base):
    exact = None
    for q in range(1, 101):
        if _ijg_table(base, q) == table:
            exact = q
            break
    total = 0.0
    cnt = 0
    for k in range(64):
        b = base[ZIGZAG[k]]
        if b:
            total += 100.0 * table[k] / b
            cnt += 1
    avg = total / cnt if cnt else 0.0
    if avg <= 100:
        est = (200 - avg) / 2
    else:
        est = 5000.0 / avg
    return (exact, int(round(est)))

def _parse_dqt(payload, tables):
    j = 0
    n = len(payload)
    while j < n:
        pq = payload[j] >> 4
        tq = payload[j] & 15
        j += 1
        if pq == 0:
            if j + 64 > n:
                break
            vals = list(payload[j:j + 64])
            j += 64
        else:
            if j + 128 > n:
                break
            vals = [struct.unpack('>H', payload[j + 2 * k:j + 2 * k + 2])[0] for k in range(64)]
            j += 128
        if len(vals) == 64:
            tables[tq] = vals

def _dqt_summary(tables):
    luma = tables.get(0)
    if not luma:
        return None
    exact, est = _quality_from_table(luma, IJG_LUMA)
    info = {'quality': exact if exact is not None else est, 'exact': exact is not None, 'fp': hashlib.md5(bytes(luma)).hexdigest()[:12], 'luma': luma}
    chroma = tables.get(1)
    if chroma:
        cexact, cest = _quality_from_table(chroma, IJG_CHROMA)
        info['cquality'] = cexact if cexact is not None else cest
    return info

def _jpeg_dqt(data):
    tables = {}
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 255:
            break
        while i < n and data[i] == 255:
            i += 1
        if i >= n:
            break
        m = data[i]
        i += 1
        if m in (217, 218):
            break
        if m == 1 or 208 <= m <= 215:
            continue
        if i + 2 > n:
            break
        ln = struct.unpack('>H', data[i:i + 2])[0]
        if ln < 2:
            break
        payload = data[i + 2:i + ln]
        if m == 219:
            _parse_dqt(payload, tables)
        i += ln
    return tables

def _exif_thumbnail_bytes(app1):
    if len(app1) < 12:
        return None
    tiff = app1[6:]
    start = tiff.find(b'\xff\xd8\xff')
    if start == -1:
        return None
    end = tiff.rfind(b'\xff\xd9')
    if end == -1 or end <= start:
        return None
    return tiff[start:end + 2]

def _check_thumbnail(report, im, exif_payload, main_tables, main_q):
    tb = _exif_thumbnail_bytes(exif_payload)
    if not tb:
        return
    try:
        th = Image.open(io.BytesIO(tb))
        th.load()
        tw, thh = th.size
    except Exception:
        report.add('info', tr('EXIF 里内嵌了缩略图，但无法解码'))
        return
    report.fact(tr('EXIF 缩略图'), tr('包含 (') + f'{tw}' + ' x ' + f'{thh}' + ')')
    if im is not None:
        try:
            resample = Image.Resampling.LANCZOS
            a = im.convert('L').resize((32, 32), resample).tobytes()
            b = th.convert('L').resize((32, 32), resample).tobytes()
            diff = sum((abs(x - y) for x, y in zip(a, b))) / max(1, len(a))
            ra = im.width / max(1, im.height)
            rb = tw / max(1, thh)
            if diff <= 12:
                report.add('ok', tr('EXIF 缩略图与主图内容一致'), tr('32x32 灰度平均差 ') + f'{diff:.1f}' + '/255')
            elif diff >= 24:
                report.add('warn', tr('EXIF 缩略图与主图内容明显不一致'), tr('平均灰度差 ') + f'{diff:.1f}' + tr('/255，宽高比 ') + f'{ra:.2f}' + ' → ' + f'{rb:.2f}' + tr('；主图可能在拍完后被替换或大面积修改，而缩略图仍是原始画面'))
            else:
                report.add('info', tr('EXIF 缩略图与主图存在一定差异'), tr('平均灰度差 ') + f'{diff:.1f}' + tr('/255，可能经过裁切或轻度修图'))
        except Exception:
            pass
    if main_q is not None:
        ttables = _jpeg_dqt(tb)
        tq = _dqt_summary(ttables)
        if tq and ttables.get(0) != main_tables.get(0):
            report.add('info', tr('主图与 EXIF 缩略图的 JPEG 量化表不同'), tr('缩略图质量估计 Q≈') + f"{tq['quality']}" + tr('，主图 Q≈') + f"{main_q['quality']}" + tr('；主图很可能在生成缩略图之后又被重新压缩保存过'))

def _clean(v):
    if v is None:
        return ''
    if isinstance(v, bytes):
        return v.split(b'\x00')[0].decode('utf-8', 'replace').strip()
    if isinstance(v, tuple):
        return ', '.join((_clean(x) for x in v))
    return str(v).strip()

def _parse_dt(s):
    s = (s or '').strip()
    m = re.match('(\\d{4})[:\\-](\\d{2})[:\\-](\\d{2})[ T](\\d{2}):(\\d{2}):(\\d{2})', s)
    if not m:
        return None
    try:
        return ''.join(m.groups())
    except Exception:
        return None

def _gps_dec(vals, ref):
    try:
        d = float(vals[0])
        m = float(vals[1])
        s = float(vals[2])
        dec = d + m / 60.0 + s / 3600.0
        if str(ref).strip().upper() in ('S', 'W'):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None

def _scan_xmp(report, data):
    from .xmp import extract_xmp_packets
    packets = extract_xmp_packets(data)
    if not packets:
        return
    data = b'\n'.join(packets[:8])[:4 * 1024 * 1024]
    if b'adobe.com/xap' not in data and b'xmpmeta' not in data and (b'xmp:' not in data):
        return
    m = re.search(b'CreatorTool\\s*[=>]\\s*[\\"\']([^\\"\'<>]{1,120})', data)
    if not m:
        m = re.search(b'<[a-zA-Z0-9]+:CreatorTool>([^<]{1,120})</', data)
    if m:
        tool = m.group(1).decode('utf-8', 'replace').strip()
        if tool:
            report.fact(tr('XMP 编辑工具'), tool)
            low = tool.lower()
            if any((k in low for k in EDIT_SOFTWARE)):
                report.add('warn', tr('XMP 元数据记录显示经过编辑软件处理'), f'CreatorTool: {tool}')
    if b'stEvt:' in data or b'photoshop:History' in data or b'xmpMM:History' in data:
        report.add('info', tr('图片包含 XMP 编辑历史记录'), tr('说明图片被编辑软件打开并保存过，可在属性中查看具体步骤'))
    if b'plus:ImageCreator' in data or b'photoshop:Credit' in data:
        report.add('info', tr('图片包含创作者/版权标识 (XMP)'))

def _check_editing_software(report, sw, source):
    if not sw:
        return
    low = sw.lower()
    hit = [k for k in EDIT_SOFTWARE if k in low]
    if hit:
        report.add('warn', f'{source}' + tr(' 显示图片经过编辑软件处理'), f'{source}: {sw}')
    else:
        report.fact(source, sw)

def _check_exif(report, im):
    try:
        exif = im.getexif()
    except Exception:
        return
    if not exif:
        report.fact(tr('EXIF 信息'), tr('无'))
        return
    sw = _clean(exif.get(305))
    make = _clean(exif.get(271))
    model = _clean(exif.get(272))
    artist = _clean(exif.get(315))
    dt = _clean(exif.get(306))
    dto = ''
    dtl = ''
    try:
        sub = exif.get_ifd(34665) or {}
        dto = _clean(sub.get(36867)) if isinstance(sub, dict) else ''
        dtl = _clean(sub.get(36868)) if isinstance(sub, dict) else ''
    except Exception:
        sub = {}
    if make:
        report.fact(tr('相机厂商'), make)
    if model:
        report.fact(tr('相机型号'), model)
    if artist:
        report.fact(tr('作者'), artist)
    if dto:
        report.fact(tr('拍摄时间'), dto)
    if dt:
        report.fact(tr('修改时间'), dt)
    if dto and dt and (dt != dto):
        a, b = (_parse_dt(dto), _parse_dt(dt))
        if a and b and (b > a):
            report.add('info', tr('文件记录的修改时间晚于拍摄时间'), tr('拍摄 ') + f'{dto}' + tr(' → 修改 ') + f'{dt}' + tr('（可能经过重新保存或编辑）'))
    if sw:
        _check_editing_software(report, sw, 'EXIF Software')
    try:
        gps = exif.get_ifd(34853) or {}
        if isinstance(gps, dict) and gps.get(2) and gps.get(4):
            lat = _gps_dec(gps.get(2), gps.get(1))
            lon = _gps_dec(gps.get(4), gps.get(3))
            if lat is not None and lon is not None:
                report.fact(tr('GPS 位置'), f'{lat}, {lon}')
                report.add('info', tr('图片包含 GPS 定位信息'), tr('拍摄地点坐标: ') + f'{lat}' + ', ' + f'{lon}' + tr('；发到网上前建议清除'))
    except Exception:
        pass
    try:
        thumb = exif.get_ifd(1)
        if isinstance(thumb, dict) and thumb.get(513):
            report.fact(tr('EXIF 缩略图'), tr('包含'))
    except Exception:
        pass

def _png_check(report, data):
    i = 8
    crc_bad = 0
    texts = []
    dims = None
    skipped_text = False
    text_bytes = 0
    chunks = 0
    stopped_early = False
    seen_iend = False
    truncated = False
    mv = memoryview(data)
    while i + 8 <= len(data):
        if chunks >= MAX_PNG_CHUNKS:
            report.add('info', tr('PNG 数据块数量过多，已跳过后续部分'))
            stopped_early = True
            break
        chunks += 1
        ln = struct.unpack('>I', data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        if i + 12 + ln > len(data):
            report.add('danger', tr('PNG 数据块被截断'), f"{typ.decode('latin-1', 'replace')}" + tr(' 块声明长度 ') + f'{ln}' + tr(' 超出文件范围，文件可能损坏或被剪裁'))
            truncated = True
            break
        payload = mv[i + 8:i + 8 + ln]
        crc = struct.unpack('>I', data[i + 8 + ln:i + 12 + ln])[0]
        calc = zlib.crc32(payload, zlib.crc32(typ)) & 4294967295
        if calc != crc:
            crc_bad += 1
        if typ == b'IHDR' and ln >= 8:
            w, h = struct.unpack('>II', payload[:8])
            dims = (w, h)
        elif typ in (b'tEXt', b'iTXt', b'zTXt'):
            if skipped_text or ln > MAX_PNG_TEXT_CHUNK:
                if not skipped_text:
                    report.add('info', tr('PNG 文本块体积过大，已跳过'))
                    skipped_text = True
            else:
                pb = payload.tobytes()
                budget = MAX_PNG_TEXT_BYTES - text_bytes
                if typ == b'tEXt' and ln >= 3:
                    if len(pb) > budget:
                        if not skipped_text:
                            report.add('info', tr('PNG 文本块体积过大，已跳过'))
                            skipped_text = True
                    elif b'\x00' in pb:
                        text_bytes += len(pb)
                        key, val = pb.split(b'\x00', 1)
                        texts.append((key.decode('latin-1', 'replace'), val.decode('latin-1', 'replace')))
                elif typ == b'iTXt' and ln >= 3:
                    if b'\x00' in pb:
                        key_b, rest = pb.split(b'\x00', 1)
                        if len(rest) >= 2:
                            comp_flag = rest[0]
                            comp_method = rest[1]
                            rem = rest[2:]
                            lang_end = rem.find(b'\x00')
                            trans_end = rem.find(b'\x00', lang_end + 1) if lang_end >= 0 else -1
                            if trans_end >= 0:
                                text_raw = rem[trans_end + 1:]
                                key = key_b.decode('latin-1', 'replace')
                                val = None
                                if comp_flag == 0:
                                    if len(text_raw) <= budget:
                                        text_bytes += len(text_raw)
                                        val = text_raw.decode('utf-8', 'replace')
                                    elif not skipped_text:
                                        report.add('info', tr('PNG 文本块体积过大，已跳过'))
                                        skipped_text = True
                                elif comp_flag == 1 and comp_method == 0:
                                    if budget <= 0:
                                        if not skipped_text:
                                            report.add('info', tr('PNG 文本块体积过大，已跳过'))
                                            skipped_text = True
                                    else:
                                        try:
                                            dec = zlib.decompressobj()
                                            raw = dec.decompress(text_raw, budget + 1)
                                            if len(raw) > budget or dec.unconsumed_tail or not dec.eof:
                                                if not skipped_text:
                                                    report.add('info', tr('PNG 文本块体积过大，已跳过'))
                                                    skipped_text = True
                                            else:
                                                text_bytes += len(raw)
                                                val = raw.decode('utf-8', 'replace')
                                        except Exception:
                                            val = None
                                    if val is None and not skipped_text:
                                        report.add('info', tr('PNG 压缩文本块无法解析，已跳过'))
                                elif not skipped_text:
                                    report.add('info', tr('PNG 压缩文本块无法解析，已跳过'))
                                if val is not None:
                                    texts.append((key, val))
                elif typ == b'zTXt':
                    if b'\x00' in pb:
                        key, rest = pb.split(b'\x00', 1)
                        if len(rest) >= 1 and rest[0] != 0:
                            report.add('info', tr('PNG 压缩文本块无法解析，已跳过'))
                        elif budget <= 0:
                            if not skipped_text:
                                report.add('info', tr('PNG 文本块体积过大，已跳过'))
                                skipped_text = True
                        else:
                            val = None
                            try:
                                dec = zlib.decompressobj()
                                raw = dec.decompress(rest[1:], budget + 1)
                                if len(raw) > budget or dec.unconsumed_tail or not dec.eof:
                                    if not skipped_text:
                                        report.add('info', tr('PNG 文本块体积过大，已跳过'))
                                        skipped_text = True
                                else:
                                    text_bytes += len(raw)
                                    val = raw.decode('latin-1', 'replace')
                            except Exception:
                                val = None
                            if val is None and not skipped_text:
                                report.add('info', tr('PNG 压缩文本块无法解析，已跳过'))
                            elif val is not None:
                                texts.append((key.decode('latin-1', 'replace'), val))
        i += 12 + ln
        if typ == b'IEND':
            seen_iend = True
            break
    if crc_bad:
        report.add('warn', tr('PNG 有 ') + f'{crc_bad}' + tr(' 个数据块 CRC 校验失败'), tr('数据块内容与自带的校验值对不上，说明文件被改动过或者损坏'))
    elif i > 8 and not stopped_early and seen_iend:
        report.add('ok', tr('PNG 全部数据块 CRC 校验通过'))
    if stopped_early:
        pos = data.find(b'\x00\x00\x00\x00IEND\xae\x42\x60\x82', i)
        if pos != -1:
            tail = data[pos + 12:]
            if tail:
                report.add('warn', tr('PNG 末尾附加了 ') + f'{len(tail)}' + tr(' 字节额外数据'), _describe_tail(tail))
        else:
            report.add('warn', tr('PNG 解析到上限后未找到结束块 IEND'), tr('无法确认文件是否完整或末尾是否附加数据'))
    elif not truncated:
        if seen_iend:
            if i < len(data):
                tail = data[i:]
                report.add('warn', tr('PNG 末尾附加了 ') + f'{len(tail)}' + tr(' 字节额外数据'), _describe_tail(tail))
        else:
            report.add('warn', tr('PNG 缺少结束块 IEND'), tr('文件在 IEND 结束块之前就结束了，可能被截断或损坏'))
    for key, val in texts:
        k = key.lower()
        v = (val or '').strip()
        if not v:
            continue
        short = v[:160].replace('\n', ' ')
        report.fact(tr('PNG 文本块 ') + f'{key}', short)
        if k in AI_KEYS:
            report.add('warn', tr('检测到 AI 生成工具的元数据（') + f'{key}' + tr('）'), tr('PNG 中写入了 Stable Diffusion / ComfyUI 一类工具的生成参数，图片很可能是 AI 生成的'))
        elif k == 'software':
            _check_editing_software(report, v, 'PNG Software')
        elif k in ('author', 'copyright', 'comment', 'source'):
            report.add('info', tr('PNG 内嵌了作者/来源信息（') + f'{key}' + tr('）'), short)

def _describe_tail(tail):
    head = tail[:16]
    if head[:2] == b'MZ':
        return tr('附加数据以 MZ 开头，像是把可执行程序藏在图片后面')
    if head[:4] == b'PK\x03\x04':
        return tr('附加数据是 ZIP 压缩包，常见于把压缩包拼接进图片')
    if head[:4] == b'%PDF':
        return tr('附加数据是 PDF 文档')
    if head[:3] == b'\xff\xd8\xff':
        return tr('附加数据是另一张 JPEG 图片')
    if head[:8] == b'\x89PNG\r\n\x1a\n':
        return tr('附加数据是另一张 PNG 图片')
    try:
        txt = tail[:60].decode('utf-8')
        if txt.isprintable():
            return tr('内容开头是文本: ') + f'{txt!r}'
    except Exception:
        pass
    return tr('内容不是图片数据的一部分，可能藏有额外文件或信息')

def _jpeg_eoi_end(data):
    n = len(data)
    i = 2
    while i < n:
        if data[i] != 255:
            i += 1
            continue
        while i < n and data[i] == 255:
            i += 1
        if i >= n:
            return -1
        marker = data[i]
        i += 1
        if marker == 217:
            return i
        if marker == 0 or marker == 1 or 208 <= marker <= 216:
            continue
        if i + 2 > n:
            return -1
        ln = int.from_bytes(data[i:i + 2], 'big')
        if ln < 2 or i + ln > n:
            return -1
        if marker == 218:
            i += ln
            while i < n:
                j = data.find(b'\xff', i)
                if j == -1:
                    return -1
                k = j + 1
                while k < n and data[k] == 255:
                    k += 1
                if k >= n:
                    return -1
                nxt = data[k]
                if nxt == 0 or 208 <= nxt <= 215:
                    i = k + 1
                    continue
                if nxt == 217:
                    return k + 1
                i = j
                break
            continue
        i += ln
    return -1


def _jpeg_check(report, data, im=None):
    i = 2
    segs = []
    seg_bytes = 0
    n = len(data)
    while i + 4 <= n:
        if len(segs) >= MAX_JPEG_SEGMENTS or seg_bytes > MAX_JPEG_SEGMENT_BYTES:
            report.add('info', tr('JPEG 段数量过多，仅解析前一部分'))
            break
        if data[i] != 255:
            break
        while i < n and data[i] == 255:
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker == 217:
            break
        if marker == 218:
            segs.append((218, b''))
            break
        if marker == 1 or 208 <= marker <= 215:
            continue
        if i + 2 > n:
            break
        ln = struct.unpack('>H', data[i:i + 2])[0]
        if ln < 2:
            break
        payload = data[i + 2:i + ln]
        seg_bytes += len(payload)
        segs.append((marker, payload))
        i += ln
    app13 = 0
    has_xmp = False
    has_exif = False
    has_mpf = False
    has_icc = False
    comments = []
    dqt_tables = {}
    exif_payload = None
    for marker, payload in segs:
        if marker == 225 and payload.startswith(b'Exif\x00\x00'):
            has_exif = True
            exif_payload = payload
        elif marker == 225 and (b'ns.adobe.com/xap' in payload[:64] or b'xmpmeta' in payload[:256]):
            has_xmp = True
        elif marker == 237:
            if payload.startswith(b'Photoshop 3.0'):
                app13 += 1
        elif marker == 226:
            if payload.startswith(b'ICC_PROFILE'):
                has_icc = True
            elif payload.startswith(b'MPF\x00'):
                has_mpf = True
        elif marker == 254:
            comments.append(payload.decode('utf-8', 'replace').strip())
        elif marker == 219:
            _parse_dqt(payload, dqt_tables)
    main_q = _dqt_summary(dqt_tables)
    if main_q:
        label = f"Q≈{main_q['quality']}" + (tr('（标准 libjpeg 表）') if main_q.get('exact') else tr('（非标准表）'))
        report.fact(tr('JPEG 质量估计（量化表指纹）'), f'{label}' + tr(' · 亮度表指纹 ') + f"{main_q['fp']}")
        if not main_q.get('exact'):
            report.add('info', tr('JPEG 量化表不是标准 libjpeg 表'), tr('亮度表估算质量 Q≈') + f"{main_q['quality']}" + tr('，指纹 ') + f"{main_q['fp']}" + tr('；可能来自相机/手机或特定软件自带的编码器'))
    if exif_payload:
        _check_thumbnail(report, im, exif_payload, dqt_tables, main_q)
    if app13:
        report.add('warn', tr('JPEG 内带有 Photoshop 写入的 APP13 元数据段'), tr('说明图片被 Photoshop 打开并保存过（哪怕 EXIF 里的软件字段被清掉了）'))
    if has_mpf:
        report.add('info', tr('包含 MPF 多图信息'), tr('常见于手机拍摄的 HDR / 景深 / 动态照片，属于正常现象'))
    if has_icc:
        report.fact(tr('色彩配置'), tr('内嵌 ICC'))
    if has_xmp:
        report.add('info', tr('包含 XMP 元数据块'))
    if comments:
        report.add('info', tr('JPEG 注释段内容'), comments[0][:160])
    end = _jpeg_eoi_end(data)
    if end != -1 and end < n:
        tail = data[end:]
        report.add('warn', tr('JPEG 结尾之后附加了 ') + f'{len(tail)}' + tr(' 字节额外数据'), _describe_tail(tail))
    elif end == -1:
        report.add('danger', tr('JPEG 缺少结束标记 (FFD9)'), tr('文件可能被截断或损坏'))
    if not has_exif:
        report.fact(tr('EXIF 信息'), tr('无（可能被清除，或本来就没有）'))

def _webp_check(report, data):
    if len(data) >= 8:
        declared = struct.unpack('<I', data[4:8])[0] + 8
        if declared < len(data):
            report.add('warn', tr('WebP 末尾附加了 ') + f'{len(data) - declared}' + tr(' 字节数据'), _describe_tail(data[declared:]))
        elif declared > len(data):
            report.add('danger', tr('WebP 文件长度与头部声明不符'), tr('头部声明 ') + f'{declared}' + tr(' 字节，实际只有 ') + f'{len(data)}' + tr(' 字节，文件可能被截断'))

def _bmp_check(report, data):
    if len(data) >= 6:
        declared = struct.unpack('<I', data[2:6])[0]
        if 0 < declared < len(data):
            report.add('warn', tr('BMP 末尾附加了 ') + f'{len(data) - declared}' + tr(' 字节数据'), _describe_tail(data[declared:]))
        elif declared > len(data):
            report.add('warn', tr('BMP 头部声明的文件长度大于实际长度，文件可能被截断'))

def _gif_skip_subblocks(data, pos):
    n = len(data)
    while pos < n:
        sz = data[pos]
        pos += 1
        if sz == 0:
            return pos
        pos += sz
        if pos > n:
            return -1
    return -1


def _gif_end(data):
    n = len(data)
    if n < 13 or data[:6] not in (b'GIF87a', b'GIF89a'):
        return (-1, 'bad')
    packed = data[10]
    pos = 13
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 7) + 1))
    if pos > n:
        return (-1, 'truncated')
    while pos < n:
        b = data[pos]
        if b == 0x3B:
            return (pos + 1, 'ok')
        if b == 0x21:
            if pos + 2 > n:
                return (-1, 'truncated')
            pos += 2
            pos = _gif_skip_subblocks(data, pos)
            if pos < 0:
                return (-1, 'truncated')
            continue
        if b == 0x2C:
            if pos + 10 > n:
                return (-1, 'truncated')
            packed = data[pos + 9]
            pos += 10
            if packed & 0x80:
                pos += 3 * (1 << ((packed & 7) + 1))
            if pos >= n:
                return (-1, 'truncated')
            pos += 1
            pos = _gif_skip_subblocks(data, pos)
            if pos < 0:
                return (-1, 'truncated')
            continue
        return (-1, 'bad')
    return (-1, 'truncated')


def _gif_check(report, data):
    end, status = _gif_end(data)
    if status == 'ok':
        if end < len(data):
            tail = data[end:]
            report.add('warn', tr('GIF 末尾附加了 ') + f'{len(tail)}' + tr(' 字节额外数据'), _describe_tail(tail))
    elif status == 'truncated':
        report.add('warn', tr('GIF 结束标记异常或末尾有额外数据'), tr('正常 GIF 应以 0x3B 结尾') + tr('（未找到完整的结束标记，文件可能被截断）'))
    else:
        report.add('warn', tr('GIF 结束标记异常或末尾有额外数据'), tr('正常 GIF 应以 0x3B 结尾') + tr('（解析到未知或损坏的数据块）'))


def _is_pillow_text_limit_error(e):
    msg = str(e).lower()
    return ('max_text_chunk' in msg or 'max_text_memory' in msg
            or ('decompressed data too large' in msg)
            or ('text chunk' in msg and 'large' in msg))


def _is_pillow_decompression_bomb_error(e):
    bomb_cls = getattr(Image, 'DecompressionBombError', None)
    if bomb_cls is not None and isinstance(e, bomb_cls):
        return True
    msg = str(e).lower()
    return 'decompressionbomb' in msg or ('image size' in msg and 'exceeds limit of' in msg and 'pixels' in msg)


def analyze_image(report, data, path):
    if Image is None:
        report.add('info', tr('未安装 Pillow，跳过图片结构检测'))
        return
    im = None
    pillow_text_skipped = False
    pillow_bomb_skipped = False
    try:
        probe = Image.open(io.BytesIO(data))
        probe.verify()
    except Exception as e:
        if report.kind == 'png' and _is_pillow_text_limit_error(e):
            pillow_text_skipped = True
        elif _is_pillow_decompression_bomb_error(e):
            pillow_bomb_skipped = True
        else:
            report.add('danger', tr('图片未通过完整性校验'), f'{type(e).__name__}: {e}')
    try:
        im = Image.open(io.BytesIO(data))
    except Exception as e:
        im = None
        if report.kind == 'png' and _is_pillow_text_limit_error(e):
            pillow_text_skipped = True
        elif _is_pillow_decompression_bomb_error(e):
            pillow_bomb_skipped = True
        else:
            report.add('warn', tr('图片解码失败或不完整（可能被截断或损坏）'), f'{type(e).__name__}: {e}')
    if im is not None:
        if im.width * im.height > MAX_DECODE_PIXELS:
            report.add('info', tr('图片像素过大，已跳过完整解码'), f'{im.width} x {im.height}')
            im = None
        else:
            try:
                im.load()
            except Exception as e:
                if report.kind == 'png' and _is_pillow_text_limit_error(e):
                    pillow_text_skipped = True
                    report.fact(tr('尺寸'), f'{im.width} x {im.height}')
                    report.fact(tr('色彩模式'), im.mode)
                else:
                    report.add('warn', tr('图片解码失败或不完整（可能被截断或损坏）'), f'{type(e).__name__}: {e}')
            else:
                report.fact(tr('尺寸'), f'{im.width} x {im.height}')
                report.fact(tr('色彩模式'), im.mode)
                report.add('ok', tr('图片可以正常解码'), f'{im.format}  {im.width} x {im.height}  {im.mode}')
    if pillow_bomb_skipped:
        report.add('info', tr('图片像素过大，已跳过完整解码'), tr('像素数超过 Pillow 安全上限（DecompressionBombError），未执行完整解码'))
    if pillow_text_skipped:
        report.add('info', tr('PNG 文本块超出 Pillow 解析上限，已跳过文本解析'), tr('图像像素仍按正常流程检查'))
    if im is not None:
        _check_exif(report, im)
    _scan_xmp(report, data)
    if b'c2pa' in data or b'jumbf' in data:
        report.add('info', tr('包含 C2PA 内容凭证'), tr('这是相机或平台写入的来源签名，可用于确认图片来源'))
    kind = report.kind
    if kind == 'png':
        _png_check(report, data)
    elif kind == 'jpeg':
        _jpeg_check(report, data, im)
    elif kind == 'webp':
        _webp_check(report, data)
    elif kind == 'bmp':
        _bmp_check(report, data)
    elif kind == 'gif':
        _gif_check(report, data)
    if im is not None:
        try:
            from .screenshot_check import check_screenshot
            check_screenshot(report, data, im)
        except Exception as e:
            report.add('info', tr('截图特征扫描未完成'), f'{type(e).__name__}: {e}')
