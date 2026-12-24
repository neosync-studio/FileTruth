from .i18n import tr

import datetime
import struct
from .util import human_size

_EPOCH_1904 = datetime.datetime(1904, 1, 1, tzinfo=datetime.timezone.utc)
_CONTAINERS = {'moov', 'trak', 'mdia', 'minf', 'stbl', 'udta', 'edts', 'dinf', 'mvex', 'moof', 'traf'}
_META_CONTAINERS = {'meta', 'ilst'}
MAX_BOXES = 50000
MAX_ID3_FRAMES = 5000


def _parse_boxes(data, start, end):
    boxes = []
    errors = []
    i = start
    while i + 8 <= end:
        if len(boxes) >= MAX_BOXES:
            typ = data[i + 4:i + 8].decode('latin-1', 'replace')
            errors.append(('limit', typ, end - i))
            break
        size = struct.unpack('>I', data[i:i + 4])[0]
        typ = data[i + 4:i + 8].decode('latin-1', 'replace')
        header = 8
        if size == 1:
            if i + 16 > end:
                errors.append(('header', typ, end - i))
                break
            size = struct.unpack('>Q', data[i + 8:i + 16])[0]
            header = 16
        elif size == 0:
            size = end - i
        if size < header or i + size > end:
            typ_ok = all((32 <= ord(c) < 127) for c in typ)
            if (not typ_ok) or size > 1024 ** 4:
                trailing = data[i:end]
                break
            errors.append(('truncated', typ, size, end - i))
            break
        boxes.append({'type': typ, 'start': i, 'size': size, 'payload': i + header, 'end': i + size})
        i += size
    trailing = data[i:end] if i < end and not errors else b''
    return boxes, errors, trailing


def _children(data, box, skip_fourcc=False):
    start = box['payload'] + (4 if skip_fourcc or box['type'] == 'meta' else 0)
    if start > box['end']:
        return [], [], b''
    return _parse_boxes(data, start, box['end'])


def _locate(data, box):
    subs, _, _ = _children(data, box)
    return subs


def _child(data, box, typ):
    for b in _locate(data, box):
        if b['type'] == typ:
            return b
    return None


def _children_of_type(data, box, typ):
    return [b for b in _locate(data, box) if b['type'] == typ]


def _fourcc(raw):
    return raw.decode('latin-1', 'replace').strip('\x00 ')


def _fmt_time(sec):
    try:
        sec = int(sec)
        if sec <= 0:
            return ''
        dt = _EPOCH_1904 + datetime.timedelta(seconds=sec)
        return dt.strftime('%Y-%m-%d %H:%M:%S UTC')
    except Exception:
        return ''


def _fmt_duration(sec):
    try:
        sec = float(sec)
        if sec < 0:
            return ''
        if sec < 60:
            return f'{sec:.2f}' + tr(' 秒')
        m = int(sec // 60)
        s = sec - m * 60
        return f'{m}' + tr(' 分 ') + f'{s:.1f}' + tr(' 秒')
    except Exception:
        return ''


def _parse_mvhd(data, box):
    p = box['payload']
    end = box['end']
    if p + 4 > end:
        return {}
    ver = data[p]
    try:
        if ver == 1:
            if p + 4 + 28 > end:
                return {}
            creation, modification = struct.unpack('>QQ', data[p + 4:p + 20])
            timescale, duration = struct.unpack('>IQ', data[p + 20:p + 32])
            return {'creation': creation, 'modification': modification, 'timescale': timescale, 'duration': duration, 'version': 1}
        creation, modification, timescale, duration = struct.unpack('>IIII', data[p + 4:p + 20])
        return {'creation': creation, 'modification': modification, 'timescale': timescale, 'duration': duration, 'version': 0}
    except Exception:
        return {}


def _handler_of(data, trak):
    mdia = _child(data, trak, 'mdia')
    if not mdia:
        return ''
    hdlr = _child(data, mdia, 'hdlr')
    if not hdlr:
        return ''
    p = hdlr['payload']
    if p + 12 <= hdlr['end']:
        return _fourcc(data[p + 8:p + 12]).lower()
    return ''


def _codec_of(data, trak):
    mdia = _child(data, trak, 'mdia')
    if not mdia:
        return ''
    minf = _child(data, mdia, 'minf')
    if not minf:
        return ''
    stbl = _child(data, minf, 'stbl')
    if not stbl:
        return ''
    stsd = _child(data, stbl, 'stsd')
    if not stsd:
        return ''
    p = stsd['payload']
    if p + 16 <= stsd['end']:
        return _fourcc(data[p + 12:p + 16])
    return ''


def _track_size(data, trak):
    tkhd = _child(data, trak, 'tkhd')
    if not tkhd:
        return None
    payload = data[tkhd['payload']:tkhd['end']]
    if len(payload) < 8:
        return None
    try:
        w, h = struct.unpack('>II', payload[-8:])
        w = w >> 16
        h = h >> 16
        if 0 < w < 100000 and 0 < h < 100000:
            return w, h
    except Exception:
        pass
    return None


def _elst_info(data, trak):
    edts = _child(data, trak, 'edts')
    if not edts:
        return None
    elst = _child(data, edts, 'elst')
    if not elst:
        return None
    p = elst['payload']
    end = elst['end']
    if p + 8 > end:
        return None
    ver = data[p]
    count = struct.unpack('>I', data[p + 4:p + 8])[0]
    pos = p + 8
    entries = []
    for _ in range(min(count, 10000)):
        if ver == 1:
            if pos + 20 > end:
                break
            dur, mtime = struct.unpack('>Qq', data[pos:pos + 16])
            pos += 20
        else:
            if pos + 12 > end:
                break
            dur, mtime = struct.unpack('>Ii', data[pos:pos + 8])
            pos += 12
        entries.append((dur, mtime))
    return {'count': count, 'entries': entries}


def _data_value(data, box):
    p = box['payload']
    end = box['end']
    if p + 8 > end:
        return ''
    dtype = struct.unpack('>I', data[p:p + 4])[0]
    raw = data[p + 8:end]
    if dtype == 1:
        return raw.decode('utf-8', 'replace').strip('\x00 ')
    if dtype == 2:
        return raw.decode('utf-16-be', 'replace').strip('\x00 ')
    if dtype in (21, 22):
        return str(int.from_bytes(raw[:8], 'big', signed=True)) if len(raw) >= 4 else ''
    try:
        s = raw.decode('utf-8')
        if all((c.isprintable() or c in '\r\n\t ') for c in s):
            return s.strip('\x00 ')
    except Exception:
        pass
    return ''


def _meta_tags(data, meta_box):
    tags = {}
    start = meta_box['payload'] + 4
    subs, _, _ = _parse_boxes(data, start, meta_box['end'])
    ilst = None
    for b in subs:
        if b['type'] == 'ilst':
            ilst = b
            break
    if ilst is None:
        for b in subs:
            if b['type'] == 'meta':
                ilst = _child(data, b, 'ilst')
                if ilst:
                    break
    if ilst is None:
        return tags
    items, _, _ = _parse_boxes(data, ilst['payload'], ilst['end'])
    for item in items:
        key = item['type']
        children, _, _ = _parse_boxes(data, item['payload'], item['end'])
        vals = []
        for c in children:
            if c['type'] == 'data':
                v = _data_value(data, c)
                if v:
                    vals.append(v)
        if vals:
            tags[key] = vals[0]
    return tags


def _find_meta_boxes(data, moov):
    out = []
    direct = _children_of_type(data, moov, 'meta')
    out.extend(direct)
    for udta in _children_of_type(data, moov, 'udta'):
        out.extend(_children_of_type(data, udta, 'meta'))
        udta_ilst = _child(data, udta, 'ilst')
        if udta_ilst:
            out.append(udta_ilst)
    return out


def _describe_tail(tail):
    if tail[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return tr('附加数据包含 ZIP 压缩包特征 (PK)')
    if tail[:2] == b'MZ':
        return tr('附加数据包含 Windows 可执行文件特征 (MZ)')
    if tail[:5] == b'%PDF-':
        return tr('附加数据包含 PDF 文档特征')
    if tail[:3] == b'\xff\xd8\xff' or tail[:8] == b'\x89PNG\r\n\x1a\n' or tail[:4] in (b'GIF8', b'RIFF'):
        return tr('附加数据包含图片文件特征')
    if tail[:4] == b'Rar!':
        return tr('附加数据包含 RAR 压缩包特征')
    if tail:
        return tr('附加数据开头字节: ') + tail[:16].hex(' ')
    return ''


def _check_time_order(report, mvhd):
    creation = mvhd.get('creation', 0)
    modification = mvhd.get('modification', 0)
    ctext = _fmt_time(creation)
    mtext = _fmt_time(modification)
    if ctext:
        report.fact(tr('创建时间 (mvhd)'), ctext)
    if mtext:
        report.fact(tr('修改时间 (mvhd)'), mtext)
    if not ctext and not mtext:
        report.fact(tr('时间戳'), tr('未记录（mvhd 中为 0）'))
        return
    if creation and modification:
        if modification < creation - 60:
            report.add('warn', tr('视频修改时间早于创建时间（时间倒挂）'), tr('创建: ') + ctext + tr('；修改: ') + mtext + tr('。可能是系统时间不准、时区问题，或文件时间字段被改写'))
        elif modification > creation + 60:
            diff = modification - creation
            report.add('info', tr('视频保存/修改时间晚于创建时间'), tr('创建: ') + ctext + tr('；修改: ') + mtext + tr('；相差 ') + _fmt_duration(diff) + tr('。常见于剪辑、重新编码或重新封装，也可能是正常保存'))


def analyze_mp4(report, data):
    if len(data) < 8:
        report.add('danger', tr('MP4/MOV 文件过短或已损坏'), tr('不足以解析容器头部'))
        return
    top, errors, trailing = _parse_boxes(data, 0, len(data))
    if not top:
        report.add('danger', tr('无法解析 MP4/MOV 容器结构'), tr('文件开头不是有效的 ISO BMFF/QuickTime 盒结构'))
        return
    limited = int(getattr(report, 'size', 0) or 0) > len(data)
    if limited and errors:
        report.add('info', tr('文件超过 400MB，仅解析了前 400MB 的容器结构'), tr('末尾盒可能不完整，未据此判定截断'))
    else:
        for err in errors:
            kind = err[0]
            typ = err[1]
            if kind == 'truncated':
                declared, remain = err[2], err[3]
                if typ == 'mdat':
                    report.add('danger', tr('MP4 文件被截断（mdat 媒体数据不完整）'), tr('mdat 盒声明 ') + f'{declared}' + tr(' 字节，实际只剩 ') + f'{remain}' + tr(' 字节'))
                else:
                    report.add('warn', tr('MP4 盒结构异常或文件被截断'), tr('盒 ') + f"'{typ}'" + tr(' 声明 ') + f'{declared}' + tr(' 字节，实际只剩 ') + f'{remain}' + tr(' 字节'))
            elif kind == 'limit':
                report.add('info', tr('MP4 盒数量过多，仅解析前一部分'))
            else:
                report.add('warn', tr('MP4 盒头部不完整'), tr('盒 ') + f"'{typ}'" + tr(' 的扩展长度字段缺失'))
    ftyps = [b for b in top if b['type'] == 'ftyp']
    styp = [b for b in top if b['type'] == 'styp']
    moovs = [b for b in top if b['type'] == 'moov']
    moofs = [b for b in top if b['type'] == 'moof']
    mdats = [b for b in top if b['type'] == 'mdat']
    if len(ftyps) > 1:
        report.add('warn', tr('存在多个 ftyp 盒'), tr('共 ') + f'{len(ftyps)}' + tr(' 个；可能是拼接或二次封装导致'))
    if len(moovs) > 1:
        report.add('warn', tr('存在多个 moov 盒'), tr('共 ') + f'{len(moovs)}' + tr(' 个；可能经过二次封装、拼接或编辑'))
    brand_box = ftyps[0] if ftyps else (styp[0] if styp else None)
    if brand_box:
        f = brand_box
        payload = data[f['payload']:f['end']]
        if len(payload) >= 8:
            major = _fourcc(payload[:4])
            minor = struct.unpack('>I', payload[4:8])[0]
            brands = []
            for k in range(8, len(payload) - 3, 4):
                b = _fourcc(payload[k:k + 4])
                if b and b not in brands:
                    brands.append(b)
            label = major + (tr('（兼容品牌: ') + ', '.join(brands[:8]) + tr('）') if brands else '')
            report.fact(tr('容器品牌 (ftyp)') if ftyps else tr('分片品牌 (styp)'), label)
            if ftyps:
                if major == 'qt' or 'qt' in brands:
                    report.fact(tr('容器类型'), 'QuickTime MOV')
                else:
                    report.fact(tr('容器类型'), 'MP4 / ISO BMFF')
    order = [b['type'] for b in top]
    if moovs and mdats:
        moov_index = min(i for i, b in enumerate(top) if b['type'] == 'moov')
        mdat_index = min(i for i, b in enumerate(top) if b['type'] == 'mdat')
        if moov_index < mdat_index:
            report.add('info', tr('已做流媒体优化（moov 位于 mdat 之前）'), tr('网页或边下边播时可以更快开始播放'))
        else:
            report.add('info', tr('moov 位于 mdat 之后（未做流媒体优化）'), tr('常见于手机/相机原始录制，属于正常现象，不代表文件有问题'))
    if not moovs:
        if limited:
            report.add('info', tr('前 400MB 内未找到 moov 盒'), tr('moov 可能位于文件更靠后的位置，未继续判定'))
        elif moofs:
            report.add('info', tr('MP4 分片片段（含 moof 盒，moov 可能位于初始化片段中）'))
        else:
            report.add('warn', tr('缺少 moov 盒'), tr('无法读取时长、轨道和元数据；文件可能尚未封装完成或被截断'))
    free_boxes = [b for b in top if b['type'] in ('free', 'skip')]
    if free_boxes:
        total_free = sum(b['size'] for b in free_boxes)
        if max(b['size'] for b in free_boxes) >= 1024 * 1024:
            report.fact(tr('填充/保留块 (free/skip)'), human_size(total_free))
            report.add('info', tr('存在较大的 free/skip 填充块'), tr('共 ') + human_size(total_free) + tr('；通常用于对齐或预留空间，但也可以被用来夹带额外数据'))
    uuid_boxes = [b for b in top if b['type'] == 'uuid']
    if uuid_boxes:
        for ub in uuid_boxes:
            seg = data[ub['payload']:min(ub['end'], ub['payload'] + 4096)]
            if b'c2pa' in seg or b'jumbf' in seg:
                report.add('info', tr('包含 C2PA / JUMBF 内容凭证'), tr('可能来自相机、剪辑软件或平台的来源签名'))
                break
    if trailing and not limited:
        report.add('warn', tr('MP4 末尾附加了 ') + f'{len(trailing)}' + tr(' 字节额外数据'), _describe_tail(trailing))
    elif errors and errors[0][0] == 'truncated':
        pass
    for moov in moovs:
        _analyze_moov(report, data, moov)


def _analyze_moov(report, data, moov):
    subs, errs, _ = _children(data, moov)
    for err in errs:
        if err[0] == 'truncated' and err[1] in ('trak', 'mvhd'):
            report.add('warn', tr('moov 内部盒不完整或被截断'), tr('盒 ') + f"'{err[1]}'" + tr(' 声明长度超出父盒范围'))
    if _child(data, moov, 'cmov'):
        report.add('info', tr('moov 使用了压缩结构 (cmov)'), tr('需要先解压才能读取内部轨道信息'))
    mvhd_box = _child(data, moov, 'mvhd')
    if mvhd_box:
        mvhd = _parse_mvhd(data, mvhd_box)
        if mvhd:
            _check_time_order(report, mvhd)
            ts = mvhd.get('timescale') or 0
            dur = mvhd.get('duration') or 0
            if ts and dur:
                seconds = dur / float(ts)
                report.fact(tr('时长'), _fmt_duration(seconds))
    traks = _children_of_type(data, moov, 'trak')
    handlers = []
    codecs = []
    video_size = None
    elst_list = []
    for trak in traks:
        h = _handler_of(data, trak)
        if h:
            handlers.append(h)
        codec = _codec_of(data, trak)
        if codec and codec not in codecs:
            codecs.append(codec)
        if h == 'vide' and video_size is None:
            video_size = _track_size(data, trak)
        el = _elst_info(data, trak)
        if el and el['count'] > 0:
            elst_list.append(el)
    if traks:
        vcount = sum(1 for h in handlers if h == 'vide')
        acount = sum(1 for h in handlers if h == 'soun')
        other = [h for h in handlers if h not in ('vide', 'soun')]
        parts = []
        if vcount:
            parts.append(f'{vcount} ' + tr('视频轨'))
        if acount:
            parts.append(f'{acount} ' + tr('音频轨'))
        for o in other:
            parts.append(o or tr('未知'))
        if parts:
            report.fact(tr('轨道'), tr('、').join(parts))
    if video_size:
        report.fact(tr('视频尺寸'), f'{video_size[0]} x {video_size[1]}')
    if codecs:
        report.fact(tr('编码格式'), ', '.join(codecs[:8]))
    if elst_list:
        total_entries = sum(e['count'] for e in elst_list)
        if total_entries > sum(1 for _ in elst_list) or total_entries > 1:
            report.add('info', tr('包含编辑列表 (edts/elst)'), tr('共 ') + f'{total_entries}' + tr(' 个编辑项；常见于剪辑、裁切、音画偏移或剪辑软件导出'))
        else:
            report.fact(tr('编辑列表 (elst)'), tr('有（1 项）'))
    tags = {}
    for meta in _find_meta_boxes(data, moov):
        if meta['type'] == 'ilst':
            continue
        tags.update(_meta_tags(data, meta))
    if tags:
        mapping = [
            ('©too', tr('编码器标签 (©too)')),
            ('©swr', tr('编码软件标签 (©swr)')),
            ('©enc', tr('编码软件标签 (©enc)')),
            ('©nam', tr('标题')),
            ('©ART', tr('艺术家')),
            ('©alb', tr('专辑')),
            ('©day', tr('日期')),
            ('©cmt', tr('注释')),
            ('©mak', tr('设备厂商')),
            ('©mod', tr('设备型号')),
            ('©xyz', tr('GPS 位置')),
        ]
        for key, label in mapping:
            if key in tags and tags[key]:
                report.fact(label, tags[key][:300])
                if key == '©xyz':
                    report.add('info', tr('视频元数据包含 GPS 位置'), tags[key][:120])
        if '©too' not in tags and '©swr' not in tags and '©enc' not in tags:
            report.add('info', tr('未找到编码器标签'), tr('可能是设备未写入、被清理，或该封装规范不包含 ©too 字段'))
    else:
        report.add('info', tr('未找到可读的 MP4/MOV 元数据标签'), tr('可能被清除，或文件没有写入标题/编码器/定位等标签'))
    if not traks and not _child(data, moov, 'cmov'):
        report.add('info', tr('moov 中未解析到轨道'), tr('可能不是完整的视频封装'))


_MP3_BITRATES = {
    (1, 1): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
    (1, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
    (1, 3): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    (2, 1): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
    (2, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    (2, 3): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
}
_MP3_RATES = {
    1: [44100, 48000, 32000],
    2: [22050, 24000, 16000],
    3: [11025, 12000, 8000],
}


def _find_mpeg_frame(data, start, end):
    i = start
    limit = min(end - 4, start + 65536)
    while i <= limit:
        b0 = data[i]
        if b0 == 0xFF:
            b1 = data[i + 1]
            if (b1 & 0xE0) == 0xE0:
                vbits = (b1 >> 3) & 3
                lbits = (b1 >> 1) & 3
                b2 = data[i + 2]
                br_idx = (b2 >> 4) & 15
                sr_idx = (b2 >> 2) & 3
                if vbits != 1 and lbits != 0 and 0 < br_idx < 15 and sr_idx != 3:
                    ver = 1 if vbits == 3 else 2
                    layer = 4 - lbits
                    rate_ver = 1 if vbits == 3 else (2 if vbits == 2 else 3)
                    rate = _MP3_RATES[rate_ver][sr_idx]
                    br = _MP3_BITRATES[(ver, layer)][br_idx]
                    mode = (data[i + 3] >> 6) & 3
                    return {'offset': i, 'mpeg': 'MPEG-1' if ver == 1 else ('MPEG-2' if ver == 2 else 'MPEG-2.5'), 'layer': 'I' if layer == 1 else ('II' if layer == 2 else 'III'), 'bitrate': br, 'samplerate': rate, 'channels': 1 if mode == 3 else 2}
        i += 1
    return None


def _decode_id3_text(payload):
    if not payload:
        return ''
    enc = payload[0]
    raw = payload[1:2049]
    try:
        if enc == 0:
            return raw.split(b'\x00')[0].decode('latin-1', 'replace').strip()
        if enc == 1:
            return raw.decode('utf-16', 'replace').split('\x00')[0].strip('\ufeff ')
        if enc == 2:
            return raw.decode('utf-16-be', 'replace').split('\x00')[0].strip()
        if enc == 3:
            return raw.split(b'\x00')[0].decode('utf-8', 'replace').strip()
    except Exception:
        return ''
    return ''


def _synchsafe(b):
    return ((b[0] & 0x7F) << 21) | ((b[1] & 0x7F) << 14) | ((b[2] & 0x7F) << 7) | (b[3] & 0x7F)


def _parse_id3v2(report, data, start):
    if data[start:start + 3] != b'ID3' or start + 10 > len(data):
        return start
    ver = data[start + 3]
    flags = data[start + 5]
    size = _synchsafe(data[start + 6:start + 10])
    total = 10 + size + (10 if flags & 0x10 else 0)
    report.fact(tr('ID3v2 版本'), f'2.{ver}.{data[start + 4]}' + tr('，标签大小 ') + human_size(size))
    if start + total > len(data):
        report.add('danger', tr('MP3 的 ID3v2 标签被截断'), tr('标签声明 ') + human_size(size) + tr('，但文件剩余部分不足'))
        return len(data)
    body_start = start + 10
    body_end = start + 10 + size
    pos = body_start
    tags = {}
    apic = 0
    comm = ''
    frames = 0
    if ver >= 3:
        while pos + 10 <= body_end:
            if frames >= MAX_ID3_FRAMES:
                report.add('info', tr('ID3v2 标签帧数量过多，仅解析前一部分'))
                break
            frames += 1
            fid = data[pos:pos + 4]
            if fid == b'\x00\x00\x00\x00' or not all((48 <= c <= 57 or 65 <= c <= 90) for c in fid):
                break
            if ver == 4:
                fsize = _synchsafe(data[pos + 4:pos + 8])
            else:
                fsize = struct.unpack('>I', data[pos + 4:pos + 8])[0]
            if fsize < 0 or pos + 10 + fsize > body_end:
                break
            raw = data[pos + 10:pos + 10 + fsize]
            name = fid.decode('ascii', 'replace')
            if name.startswith('T') and name != 'TXXX':
                val = _decode_id3_text(raw)
                if val:
                    tags[name] = val
            elif name == 'TXXX':
                enc = raw[0] if raw else 0
                rest = raw[1:]
                sep = b'\x00\x00' if enc in (1, 2) else b'\x00'
                parts = rest.split(sep, 1)
                if len(parts) == 2:
                    desc = _decode_id3_text(bytes([enc]) + parts[0])
                    val = _decode_id3_text(bytes([enc]) + parts[1])
                    if desc:
                        tags['TXXX:' + desc] = val
            elif name == 'APIC':
                apic += 1
            elif name == 'COMM' and not comm:
                try:
                    comm = raw[4:2052].decode('utf-8', 'replace').strip('\x00 ')
                except Exception:
                    comm = ''
            pos += 10 + fsize
            if fsize == 0:
                break
    report.fact(tr('ID3 标签帧数'), str(len(tags) + apic + (1 if comm else 0)))
    label_map = {
        'TSSE': tr('编码软件标签 (TSSE)'),
        'TENC': tr('编码者标签 (TENC)'),
        'TIT2': tr('标题'),
        'TPE1': tr('艺术家'),
        'TALB': tr('专辑'),
        'TDRC': tr('年份'),
        'TYER': tr('年份'),
        'TCON': tr('流派'),
    }
    for fid, label in label_map.items():
        if fid in tags and tags[fid]:
            report.fact(label, tags[fid][:300])
    for k, v in tags.items():
        if k.startswith('TXXX:'):
            key = k[5:]
            low = key.lower()
            if any((w in low for w in ('encoder', 'software', 'tool', '编码', '工具'))):
                report.fact(tr('编码软件标签 (TXXX)'), (key + ': ' + v)[:300])
    if apic:
        report.fact(tr('内嵌封面'), tr('有（') + f'{apic}' + tr(' 张）'))
    if comm:
        report.fact(tr('注释'), comm[:200])
    if 'TSSE' not in tags and 'TENC' not in tags and not any((w in k.lower() for k in tags if k.startswith('TXXX:') for w in ('encoder', 'software', 'tool', '编码', '工具'))):
        report.add('info', tr('未找到编码软件标签'), tr('可能是标签被清除，或写入时没有记录编码器'))
    return start + total


def analyze_mp3(report, data):
    pos = 0
    if data[:3] == b'ID3':
        pos = _parse_id3v2(report, data, 0)
        if data[pos:pos + 3] == b'ID3':
            report.add('info', tr('存在连续多个 ID3v2 标签'), tr('可能经过多次标签编辑或重新封装'))
    audio_end = len(data)
    id3v1 = data[-128:-125] == b'TAG' if len(data) >= 128 else False
    if id3v1:
        audio_end -= 128
        report.fact(tr('ID3v1 标签'), tr('有'))
        try:
            title = data[-125:-95].split(b'\x00')[0].decode('latin-1', 'replace').strip()
            artist = data[-95:-65].split(b'\x00')[0].decode('latin-1', 'replace').strip()
            if title:
                report.fact(tr('ID3v1 标题'), title)
            if artist:
                report.fact(tr('ID3v1 艺术家'), artist)
        except Exception:
            pass
    if len(data) >= 32 and data[-32:-24] == b'APETAGEX':
        report.add('info', tr('包含 APEv2 标签'), tr('位于文件末尾，常见于无损音频或部分 MP3 文件'))
    if pos >= audio_end:
        report.add('warn', tr('未找到 MP3 音频帧'), tr('文件只有标签或长度不足'))
        return
    frame = _find_mpeg_frame(data, pos, audio_end)
    if not frame:
        report.add('warn', tr('未找到有效的 MPEG 音频帧'), tr('可能不是真正的 MP3 音频流，或文件被截断/伪装'))
        return
    ch = tr('单声道') if frame['channels'] == 1 else tr('立体声')
    report.fact(tr('音频参数'), f"{frame['mpeg']} Layer {frame['layer']}, {frame['bitrate']} kbps, {frame['samplerate']} Hz, {ch}")
    if frame['bitrate'] > 0 and audio_end > frame['offset']:
        dur = (audio_end - frame['offset']) * 8.0 / (frame['bitrate'] * 1000.0)
        report.fact(tr('约时长'), f'{dur:.2f}' + tr(' 秒（按首个音频帧比特率估算）'))
    if pos > frame['offset'] and frame['offset'] - pos > 0:
        gap = frame['offset'] - pos
        if gap > 4096:
            report.add('info', tr('ID3v2 标签与首个音频帧之间有较大空白'), human_size(gap) + tr('，可能是标签填充，也可能夹带数据'))
    tail = data[audio_end:]
    if tail and len(tail) > 0:
        report.add('info', tr('MP3 末尾存在 ID3v1 标签'), tr('共 128 字节'))