from .i18n import tr

import datetime
import os
import re
import struct
import zipfile
from xml.etree import ElementTree as ET

_UTC = datetime.timezone.utc
_EXIF_TIME_TAGS = (
    (306, 'EXIF 修改时间 (DateTime)', 'modified'),
    (36867, 'EXIF 拍摄时间 (DateTimeOriginal)', 'created'),
    (36868, 'EXIF 数字化时间 (DateTimeDigitized)', 'created'),
)


def _extract_offset(s):
    m = re.search(r"([+-])(\d{2})(?::|')?(\d{2})'?(?:\s*UTC)?$", (s or '').strip())
    if not m:
        return None, False
    hh, mm = int(m.group(2)), int(m.group(3))
    bad = hh > 14 or mm > 59 or (hh == 14 and mm != 0)
    return m.group(0), bad


def _parse_datetime(value, offset_suffix=''):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value
    s = str(value).strip().strip('"\'')
    if not s or s in ('0', '0000:00:00 00:00:00', '0000-00-00 00:00:00'):
        return None
    if offset_suffix and _extract_offset(s)[0] is None:
        s += offset_suffix.strip()
    s = re.sub(r'([+-]\d{2}:?\d{2})\s+UTC$', r'\1', s)
    s = s.replace('UTC', 'Z')
    if s.startswith('D:'):
        s = s[2:]
    s = re.sub(r"([+-])(\d{2})'(\d{2})'?$", r'\1\2\3', s)
    s = re.sub(r"Z00'?00'?$", 'Z', s)
    m = re.match(r'^(\d{4})[:\-](\d{2})[:\-](\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.(\d+))?)?\s*(Z|[+-]\d{2}:?\d{2})?$', s)
    if m:
        y, mo, d, hh, mi, ss, frac, tz = m.groups()
        if not hh and len(s) >= 14 and s[:14].isdigit() and ':' not in s[:14]:
            pass
        try:
            micro = int((frac or '0')[:6].ljust(6, '0'))
            tzinfo = None
            if tz == 'Z':
                tzinfo = _UTC
            elif tz:
                sign = 1 if tz[0] == '+' else -1
                z = tz[1:].replace(':', '')
                tzinfo = datetime.timezone(sign * datetime.timedelta(hours=int(z[:2]), minutes=int(z[2:4])))
            return datetime.datetime(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0), micro, tzinfo=tzinfo)
        except Exception:
            return None
    p = re.match(r'^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?\s*(Z|[+-]\d{2}:?\d{2})?$', s)
    if p:
        y, mo, d, hh, mi, ss, tz = p.groups()
        try:
            tzinfo = None
            if tz == 'Z':
                tzinfo = _UTC
            elif tz:
                sign = 1 if tz[0] == '+' else -1
                z = tz[1:].replace(':', '')
                tzinfo = datetime.timezone(sign * datetime.timedelta(hours=int(z[:2]), minutes=int(z[2:4])))
            return datetime.datetime(int(y), int(mo), int(d), int(hh or 0), int(mi or 0), int(ss or 0), tzinfo=tzinfo)
        except Exception:
            return None
    return None


def _fmt_dt(dt):
    if dt is None:
        return ''
    if dt.tzinfo is None:
        dt = dt.astimezone()
    utc = dt.astimezone(_UTC)
    return utc.strftime('%Y-%m-%d %H:%M:%S UTC')


def _to_ts(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    try:
        return dt.timestamp()
    except Exception:
        return None


def _add_event(events, dt, raw, label, source, detail=''):
    events.append({
        'time': _fmt_dt(dt) if dt is not None else str(raw or '')[:64],
        'ts': _to_ts(dt),
        'label': label,
        'source': source,
        'detail': detail,
    })


def _check_tz_anomaly(events, anomalies, raw, label):
    off, bad = _extract_offset(raw)
    if bad:
        anomalies.append({'level': 'warn', 'title': tr('元数据时区偏移异常'), 'detail': f'{label}: {raw}'})


def _check_default_time(dt, label, anomalies):
    if dt is None:
        return
    if dt.year < 1990 or (dt.year in (1980, 2000) and dt.month == 1 and dt.day == 1):
        anomalies.append({'level': 'warn', 'title': tr('元数据时间为典型默认值或已被清零'), 'detail': f'{label}: {_fmt_dt(dt)}'})


def _xmp_values(data):
    from .xmp import extract_xmp_packets
    vals = {}
    packets = extract_xmp_packets(data)
    if not packets:
        return vals
    for packet in packets[:8]:
        if not packet or len(packet) > 2 * 1024 * 1024:
            continue
        try:
            for tag in (b'<x:xmpmeta', b'<xmpmeta'):
                pos = packet.find(tag)
                if pos == -1:
                    continue
                close_tag = b'</x:xmpmeta>'
                end = packet.find(close_tag, pos)
                if end == -1:
                    close_tag = b'</xmpmeta>'
                    end = packet.find(close_tag, pos)
                if end == -1 or end - pos > 2 * 1024 * 1024:
                    continue
                chunk = packet[pos:end + len(close_tag)].split(b'\x00', 1)[0]
                root = ET.fromstring(chunk)
                for el in root.iter():
                    local = el.tag.split('}')[-1]
                    text = (el.text or '').strip()
                    for attr, av in el.attrib.items():
                        an = attr.split('}')[-1]
                        if an in ('CreateDate', 'ModifyDate', 'MetadataDate', 'DateCreated', 'CreatorTool', 'Producer', 'Software') and av.strip():
                            vals.setdefault(an, av.strip())
                    if local in ('CreateDate', 'ModifyDate', 'MetadataDate', 'DateCreated', 'CreatorTool', 'Producer', 'Software') and text:
                        vals.setdefault(local, text)
                break
        except Exception:
            pass
        if vals:
            break
    if not vals:
        for packet in packets[:8]:
            if not packet or len(packet) > 2 * 1024 * 1024:
                continue
            for key in ('CreateDate', 'ModifyDate', 'MetadataDate', 'DateCreated', 'CreatorTool', 'Producer'):
                m = re.search((key + r'\s*(?:=\s*["\']|>)\s*([^"\'<>]{4,40})').encode('ascii'), packet[:2 * 1024 * 1024])
                if m:
                    try:
                        vals[key] = m.group(1).decode('utf-8', 'replace').strip()
                    except Exception:
                        pass
            if vals:
                break
    return vals


def _extract_image(path, data, events, anomalies, info):
    try:
        from PIL import Image
        im = Image.open(path)
        exif = im.getexif()
        nested = {}
        try:
            nested = im.getexif().get_ifd(0x8769) or {}
        except Exception:
            nested = {}
        merged = dict(exif)
        merged.update(nested)
        offsets = {}
        for tag in (36880, 36881, 36882):
            v = merged.get(tag)
            if isinstance(v, bytes):
                v = v.decode('ascii', 'replace')
            if v:
                offsets[tag] = str(v).strip().strip('\x00')
        for tag, label, role in _EXIF_TIME_TAGS:
            v = merged.get(tag)
            if isinstance(v, bytes):
                v = v.decode('ascii', 'replace')
            if not v:
                continue
            off = ''
            if tag == 36867:
                off = offsets.get(36881, '')
            elif tag == 36868:
                off = offsets.get(36882, '')
            elif tag == 306:
                off = offsets.get(36880, '')
            raw = str(v).strip().strip('\x00') + ((' ' + off) if off else '')
            _check_tz_anomaly(events, anomalies, raw, label)
            dt = _parse_datetime(v, off)
            if dt is None:
                continue
            _check_default_time(dt, label, anomalies)
            _add_event(events, dt, raw, tr(label), tr('EXIF'), f'role={role}')
            info.setdefault('meta_times', []).append(('exif', role, dt, label))
        sw = merged.get(305) or exif.get(305)
        if sw:
            info['exif_software'] = str(sw)
            info['exif_make'] = str(merged.get(271) or exif.get(271) or '')
            info['exif_model'] = str(merged.get(272) or exif.get(272) or '')
    except Exception:
        pass
    xmp = _xmp_values(data or b'')
    mapping = (
        ('CreateDate', 'XMP 创建时间 (CreateDate)', 'created'),
        ('DateCreated', 'XMP 创作时间 (DateCreated)', 'created'),
        ('ModifyDate', 'XMP 修改时间 (ModifyDate)', 'modified'),
        ('MetadataDate', 'XMP 元数据修改时间 (MetadataDate)', 'modified'),
    )
    for key, label, role in mapping:
        v = xmp.get(key)
        if not v:
            continue
        _check_tz_anomaly(events, anomalies, v, label)
        dt = _parse_datetime(v)
        if dt is None:
            continue
        _check_default_time(dt, label, anomalies)
        _add_event(events, dt, v, tr(label), 'XMP', f'role={role}')
        info.setdefault('meta_times', []).append(('xmp', role, dt, label))
    if xmp.get('CreatorTool'):
        info['xmp_creator_tool'] = xmp['CreatorTool']
    if xmp.get('Producer'):
        info['xmp_producer'] = xmp['Producer']


def _extract_pdf(data, events, anomalies, info):
    try:
        from .pdf_check import _extract_info, _pdf_date, _strip_streams, _pdf_scan_window
        meta = _extract_info(_pdf_scan_window(_strip_streams(data or b'')))
        for key, label, role in (('CreationDate', 'PDF 创建时间 (Info/CreationDate)', 'created'), ('ModDate', 'PDF 修改时间 (Info/ModDate)', 'modified')):
            raw = meta.get(key)
            if not raw:
                continue
            dt = _parse_datetime(raw)
            if dt is None:
                norm = _pdf_date(raw)
                dt = _parse_datetime(norm) if norm else None
            _check_tz_anomaly(events, anomalies, raw, label)
            if dt is not None:
                _check_default_time(dt, label, anomalies)
            _add_event(events, dt, raw, tr(label), 'PDF Info', f'role={role}')
            if dt is not None:
                info.setdefault('meta_times', []).append(('pdf', role, dt, label))
        info['pdf_creator'] = meta.get('Creator', '')
        info['pdf_producer'] = meta.get('Producer', '')
    except Exception:
        pass


def _extract_office(path, events, anomalies, info):
    if not path or not os.path.isfile(path):
        return
    try:
        with zipfile.ZipFile(path) as zf:
            raw = None
            for target in ('docProps/core.xml', 'docProps/app.xml'):
                try:
                    zi = zf.getinfo(target)
                    if zi.file_size > 1024 * 1024:
                        continue
                    raw = zf.read(zi)
                except Exception:
                    continue
                root = ET.fromstring(raw)
                vals = {}
                for el in root.iter():
                    tag = el.tag.split('}')[-1]
                    if el.text and el.text.strip():
                        vals[tag] = el.text.strip()
                if target.endswith('core.xml'):
                    for key, label, role in (('created', '文档创建时间 (core.xml)', 'created'), ('modified', '文档修改时间 (core.xml)', 'modified')):
                        v = vals.get(key)
                        if not v:
                            continue
                        dt = _parse_datetime(v)
                        _check_tz_anomaly(events, anomalies, v, label)
                        if dt is not None:
                            _check_default_time(dt, label, anomalies)
                        _add_event(events, dt, v, tr(label), 'Office', f'role={role}')
                        if dt is not None:
                            info.setdefault('meta_times', []).append(('office', role, dt, label))
                    rev = vals.get('revision', '')
                    if rev.isdigit():
                        info['revision'] = int(rev)
                    info['office_creator'] = vals.get('creator', '')
                    info['office_last_by'] = vals.get('lastModifiedBy', '')
                else:
                    if vals.get('Application'):
                        info['office_app'] = vals['Application']
    except Exception:
        pass


def _extract_mp4(data, events, anomalies, info):
    try:
        from . import video_check as vc
        top, _, _ = vc._parse_boxes(data or b'', 0, len(data or b''))
        moovs = [b for b in top if b['type'] == 'moov']
        if not moovs:
            return
        mvhd_box = vc._child(data, moovs[0], 'mvhd')
        if mvhd_box:
            mvhd = vc._parse_mvhd(data, mvhd_box)
            for key, label, role in (('creation', '视频创建时间 (mvhd)', 'created'), ('modification', '视频修改时间 (mvhd)', 'modified')):
                sec = int((mvhd or {}).get(key) or 0)
                if sec <= 0:
                    continue
                dt = datetime.datetime(1904, 1, 1, tzinfo=_UTC) + datetime.timedelta(seconds=sec)
                _check_default_time(dt, label, anomalies)
                _add_event(events, dt, vc._fmt_time(sec), tr(label), 'MP4 mvhd', f'role={role}')
                info.setdefault('meta_times', []).append(('mp4', role, dt, label))
        tags = {}
        for meta in vc._find_meta_boxes(data, moovs[0]):
            tags.update(vc._meta_tags(data, meta))
        for udta in vc._children_of_type(data, moovs[0], 'udta'):
            tags.update(vc._quicktime_udta_tags(data, udta))
        info['mp4_encoder'] = tags.get('©too', '') or tags.get('©swr', '') or tags.get('©enc', '')
        day = tags.get('©day', '')
        if day:
            dt = _parse_datetime(day)
            if dt is not None:
                _add_event(events, dt, day, tr('视频标签日期 (©day)'), tr('MP4 标签'), '')
                info.setdefault('meta_times', []).append(('mp4', 'other', dt, '©day'))
    except Exception:
        pass


def _check_reversed(meta_times, anomalies):
    groups = {}
    for src, role, dt, label in meta_times:
        groups.setdefault(src, {}).setdefault(role, []).append((dt, label))
    for src, roles in groups.items():
        for cdt, clabel in roles.get('created', []):
            cts = _to_ts(cdt)
            if cts is None:
                continue
            for mdt, mlabel in roles.get('modified', []):
                mts = _to_ts(mdt)
                if mts is None:
                    continue
                if mts < cts - 1:
                    anomalies.append({
                        'level': 'warn',
                        'title': tr('修改时间早于创建时间'),
                        'detail': f'{_fmt_dt(cdt)} -> {_fmt_dt(mdt)}' + tr('（来源: ') + src + ')',
                    })


def _software_family(name):
    s = (name or '').lower()
    tokens = [t for t in re.split(r'[^0-9a-z\u4e00-\u9fff]+', s) if t and not any(ch.isdigit() for ch in t)]
    return ' '.join(tokens[:2]) or s.strip()


def _check_software(info, anomalies):
    creator = _software_family(info.get('pdf_creator') or '')
    producer = _software_family(info.get('pdf_producer') or '')
    if creator and producer and creator != producer:
        anomalies.append({
            'level': 'info',
            'title': tr('PDF 创建软件与生成器不一致'),
            'detail': tr('Creator: ') + info.get('pdf_creator', '') + tr('；Producer: ') + info.get('pdf_producer', '') + tr('。不同软件链常见于二次编辑或导出，也可能只是阅读器重存'),
        })
    exif_sw = _software_family(info.get('exif_software') or '')
    xmp_sw = _software_family(info.get('xmp_creator_tool') or '')
    if exif_sw and xmp_sw and exif_sw != xmp_sw:
        anomalies.append({
            'level': 'info',
            'title': tr('EXIF 与 XMP 记录的软件不一致'),
            'detail': tr('EXIF Software: ') + info.get('exif_software', '') + tr('；XMP CreatorTool: ') + info.get('xmp_creator_tool', ''),
        })


def _check_revision_history(path, revision, anomalies):
    if revision is None:
        return
    try:
        from .history import get_previous_revision
        prev = get_previous_revision(path)
        if prev is not None and revision < prev:
            anomalies.append({
                'level': 'warn',
                'title': tr('修订版本号回退'),
                'detail': tr('历史台账记录 Revision ') + str(prev) + tr('，当前为 ') + str(revision) + tr('；文档可能被旧版本覆盖或回滚'),
            })
    except Exception:
        pass


def analyze_timeline(rep, path, data, kind):
    events = []
    anomalies = []
    info = {}
    try:
        st = os.stat(path)
        mdt = datetime.datetime.fromtimestamp(st.st_mtime, tz=_UTC).astimezone()
        cdt = datetime.datetime.fromtimestamp(st.st_ctime, tz=_UTC).astimezone()
        _add_event(events, mdt, '', tr('文件修改时间'), tr('文件系统'), 'mtime')
        _add_event(events, cdt, '', tr('文件创建时间') if os.name == 'nt' else tr('inode 变更时间 (ctime)'), tr('文件系统'), 'ctime')
        info['fs_mtime'] = st.st_mtime
    except Exception:
        pass
    if kind in ('jpeg', 'png', 'webp', 'tiff', 'gif', 'bmp'):
        _extract_image(path, data, events, anomalies, info)
    elif kind == 'pdf':
        _extract_pdf(data, events, anomalies, info)
    elif kind in ('docx', 'xlsx', 'pptx'):
        _extract_office(path, events, anomalies, info)
    elif kind == 'mp4':
        _extract_mp4(data, events, anomalies, info)
    meta_times = info.get('meta_times') or []
    _check_reversed(meta_times, anomalies)
    _check_software(info, anomalies)
    _check_revision_history(path, info.get('revision'), anomalies)
    if 'fs_mtime' in info:
        for group, role, dt, label in meta_times:
            if role == 'created':
                mts = info['fs_mtime']
                cts = _to_ts(dt)
                if cts is not None and mts < cts - 86400:
                    anomalies.append({
                        'level': 'warn',
                        'title': tr('文件修改时间明显早于内容记录的创建时间'),
                        'detail': tr('文件系统 mtime: ') + _fmt_dt(datetime.datetime.fromtimestamp(mts, tz=_UTC)) + tr('；内容创建时间: ') + _fmt_dt(dt) + tr('（相差超过 24 小时；可能有时钟/时区因素，也可能文件时间被改过）'),
                    })
                    break
    events.sort(key=lambda e: (e['ts'] is None, e['ts'] if e['ts'] is not None else 0))
    if meta_times:
        rep.fact(tr('元数据时间线事件数'), len(events))
    for item in anomalies:
        rep.add(item['level'], item['title'], item['detail'])
    rep.timeline = {'events': events, 'anomalies': anomalies, 'revision': info.get('revision')}
    return rep.timeline
