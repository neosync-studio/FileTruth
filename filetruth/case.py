from .i18n import tr

import datetime
import hashlib
import json
import os
import struct
import tempfile
import zipfile
from . import __version__
from .batch import render_html
from .engine import analyze_file, report_to_dict
from .util import compute_hashes, safe_display_text

CASE_FORMAT = 'ftcase'
CASE_VERSION = 1
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024


class CaseError(ValueError):
    pass


def _sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _canonical_content(manifest):
    core = {k: v for k, v in manifest.items() if k != 'content_sha256'}
    raw = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return _sha_bytes(raw)


def _collect_images(path, rep, tmpdir):
    from .screenshot_check import render_heatmap, render_forensic_maps
    out = {}
    notes = []
    if rep.kind in ('jpeg', 'png', 'webp', 'bmp'):
        try:
            hp = os.path.join(tmpdir, 'heatmap.png')
            render_heatmap(path, hp, kind=rep.kind)
            with open(hp, 'rb') as f:
                out['heatmap.png'] = ('heatmap', f.read())
        except Exception as e:
            notes.append(tr('热力图未生成: ') + f'{type(e).__name__}: {e}')
        try:
            maps = render_forensic_maps(path, tmpdir, kind=rep.kind)
            for key, name, role in (('ela_path', 'ela.png', 'ela'), ('ghost_path', 'jpeg_ghost.png', 'jpeg_ghost')):
                p = maps.get(key)
                if p and os.path.isfile(p):
                    with open(p, 'rb') as f:
                        out[name] = (role, f.read())
        except Exception as e:
            notes.append(tr('ELA / JPEG Ghost 线索图未生成: ') + f'{type(e).__name__}: {e}')
    return out, notes


def _collect_video_frames(path, rep, tmpdir):
    out = {}
    notes = []
    if rep.kind != 'mp4':
        return out, notes
    vf = getattr(rep, 'video_frames', None) or {}
    if not vf.get('available') or not vf.get('decoded'):
        return out, notes
    try:
        from .video_frames import export_video_thumbnails
        times = list(vf.get('scenes') or [])[:3] or None
        frames = export_video_thumbnails(path, tmpdir, times=times, max_frames=3)
        for i, item in enumerate(frames, 1):
            p = item.get('path')
            if p and os.path.isfile(p):
                with open(p, 'rb') as f:
                    out[f'frames/frame_{i:02d}.jpg'] = ('video_frame', f.read())
    except Exception as e:
        notes.append(tr('视频帧缩略图未生成: ') + f'{type(e).__name__}: {e}')
    return out, notes


def create_case(file_path, case_path):
    if not os.path.isfile(file_path):
        raise CaseError(tr('待打包文件不存在: ') + str(file_path))
    out_abs = os.path.abspath(case_path)
    try:
        if os.path.exists(out_abs) and os.path.samefile(os.path.abspath(file_path), out_abs):
            raise CaseError(tr('输出路径不能与输入文件相同，请换一个文件名'))
    except CaseError:
        raise
    except Exception:
        if os.path.normcase(os.path.realpath(file_path)) == os.path.normcase(os.path.realpath(out_abs)):
            raise CaseError(tr('输出路径不能与输入文件相同，请换一个文件名'))
    rep = analyze_file(file_path)
    artifacts = {}
    notes = []
    with tempfile.TemporaryDirectory(prefix='filetruth_case_') as td:
        img_arts, img_notes = _collect_images(file_path, rep, td)
        vid_arts, vid_notes = _collect_video_frames(file_path, rep, td)
        notes.extend(img_notes)
        notes.extend(vid_notes)
        artifacts.update(img_arts)
        artifacts.update(vid_arts)
    report_json = json.dumps(report_to_dict(rep), ensure_ascii=False, indent=2).encode('utf-8')
    report_html = render_html([rep]).encode('utf-8')
    all_arts = {'report.json': ('report_json', report_json), 'report.html': ('report_html', report_html)}
    all_arts.update(artifacts)
    artifact_list = []
    for name in sorted(all_arts):
        role, raw = all_arts[name]
        artifact_list.append({'name': name, 'role': role, 'size': len(raw), 'sha256': _sha_bytes(raw)})
    created = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    manifest = {
        'format': CASE_FORMAT,
        'version': CASE_VERSION,
        'tool': 'FileTruth',
        'tool_version': __version__,
        'created': created,
        'target': {'name': safe_display_text(os.path.basename(file_path)), 'size': rep.size, 'hashes': dict(rep.hashes)},
        'verdict': rep.verdict,
        'verdict_text': rep.verdict_text,
        'facts': [{'label': k, 'value': v} for k, v in rep.facts],
        'findings': [{'level': f.level, 'title': f.title, 'detail': f.detail} for f in rep.findings],
        'timeline': rep.timeline,
        'video_frames': rep.video_frames,
        'evidence_notes': notes,
        'artifacts': artifact_list,
    }
    manifest['content_sha256'] = _canonical_content(manifest)
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode('utf-8')
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise CaseError(tr('证据包内文件过大: ') + 'manifest.json')
    if len(report_json) > MAX_MANIFEST_BYTES:
        raise CaseError(tr('证据包内文件过大: ') + 'report.json')
    if len(report_html) > MAX_MANIFEST_BYTES:
        raise CaseError(tr('证据包内文件过大: ') + 'report.html')
    for name in sorted(all_arts):
        if len(all_arts[name][1]) > MAX_ARTIFACT_BYTES:
            raise CaseError(tr('证据包内文件过大: ') + name)
    out_dir = os.path.dirname(out_abs)
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.ftcase_', suffix='.tmp', dir=out_dir or '.')
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('manifest.json', manifest_bytes)
            for name in sorted(all_arts):
                zf.writestr(name, all_arts[name][1])
        os.replace(tmp_path, out_abs)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
    return {
        'case': out_abs,
        'package_sha256': _sha_file(out_abs),
        'content_sha256': manifest['content_sha256'],
        'created': created,
        'target': manifest['target'],
        'verdict': rep.verdict,
        'verdict_text': rep.verdict_text,
        'artifacts': artifact_list,
        'evidence_notes': notes,
    }


def _read_limited(zf, name, limit):
    try:
        info = zf.getinfo(name)
    except KeyError:
        raise CaseError(tr('证据包缺少文件: ') + name)
    if info.file_size > limit:
        raise CaseError(tr('证据包内文件过大: ') + name)
    with zf.open(info) as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise CaseError(tr('证据包内文件过大: ') + name)
    return raw


def _safe_member(name):
    if not name or name.startswith('/') or '\\' in name or ':' in name:
        return False
    parts = name.split('/')
    return all(p not in ('', '.', '..') for p in parts)


def _zip_span_anomaly(path):
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size < 22:
        return None
    tail_len = min(size, 65557 + 128)
    try:
        with open(path, 'rb') as f:
            f.seek(size - tail_len)
            tail = f.read()
    except OSError:
        return None
    base = size - tail_len
    search = len(tail)
    while True:
        idx = tail.rfind(b'PK\x05\x06', 0, search)
        if idx < 0:
            break
        if idx + 22 <= len(tail):
            try:
                n_disk, n_total, cd_size, cd_off, clen = struct.unpack_from('<HHIIH', tail, idx + 8)
            except Exception:
                n_disk = n_total = cd_size = cd_off = clen = 0
            if idx + 22 + clen <= len(tail):
                end = base + idx + 22 + clen
                ok = False
                if n_total == 0 and cd_size == 0:
                    ok = True
                elif cd_size > 0:
                    cd_abs = base + idx - cd_size
                    if cd_abs >= 0:
                        try:
                            with open(path, 'rb') as f:
                                f.seek(cd_abs)
                                ok = f.read(4) == b'PK\x01\x02'
                        except OSError:
                            ok = False
                if ok:
                    if end < size:
                        return ('tail', size - end)
                    if end > size:
                        return ('truncated', end - size)
                    if n_total != 0 or cd_size != 0:
                        archive_start = base + idx - cd_size - cd_off
                        if archive_start > 0:
                            return ('prefix', archive_start)
                    return None
        search = idx


def verify_case(case_path, original_path=None):
    if not os.path.isfile(case_path):
        raise CaseError(tr('证据包不存在: ') + str(case_path))
    errors = []
    package_sha = _sha_file(case_path)
    try:
        zf = zipfile.ZipFile(case_path)
    except Exception as e:
        raise CaseError(tr('无法打开证据包（不是有效的 .ftcase）: ') + f'{e}')
    span = _zip_span_anomaly(case_path)
    if span is not None:
        kind, amount = span
        if kind == 'tail':
            errors.append(tr('证据包末尾存在额外数据: ') + f'{amount} ' + tr('字节'))
        elif kind == 'prefix':
            errors.append(tr('证据包开头存在额外数据: ') + f'{amount} ' + tr('字节'))
        else:
            errors.append(tr('证据包 ZIP 结构不完整: ') + f'{amount} ' + tr('字节'))
    with zf:
        names = zf.namelist()
        if len(names) != len(set(names)):
            errors.append(tr('证据包内存在重复文件名'))
        if 'manifest.json' not in names:
            raise CaseError(tr('证据包缺少 manifest.json'))
        try:
            manifest = json.loads(_read_limited(zf, 'manifest.json', MAX_MANIFEST_BYTES).decode('utf-8'))
        except CaseError:
            raise
        except Exception as e:
            raise CaseError(tr('证据包清单损坏: ') + f'{e}')
        if not isinstance(manifest, dict) or manifest.get('format') != CASE_FORMAT:
            raise CaseError(tr('不是 FileTruth 证据包格式'))
        raw_version = manifest.get('version')
        if isinstance(raw_version, bool) or not isinstance(raw_version, int):
            errors.append(tr('证据包版本字段无效'))
        elif raw_version > CASE_VERSION:
            errors.append(tr('证据包版本高于当前工具支持的版本'))
        elif raw_version != CASE_VERSION:
            errors.append(tr('证据包版本字段无效'))
        stored_content = manifest.get('content_sha256')
        try:
            calc_content = _canonical_content(manifest)
        except Exception:
            calc_content = ''
        if not stored_content or stored_content != calc_content:
            errors.append(tr('证据包清单内容校验失败（manifest 被改动或损坏）'))
        artifacts = manifest.get('artifacts')
        if not isinstance(artifacts, list) or not artifacts:
            errors.append(tr('证据包清单缺少 artifacts 列表'))
            artifacts = []
        listed = set()
        for art in artifacts:
            if not isinstance(art, dict):
                errors.append(tr('证据包 artifacts 条目格式错误'))
                continue
            name = str(art.get('name') or '')
            if not _safe_member(name):
                errors.append(tr('证据包内存在不安全的文件路径: ') + name)
                continue
            if name == 'manifest.json':
                errors.append(tr('证据包 artifacts 不得包含 manifest.json'))
                continue
            listed.add(name)
            if name not in names:
                errors.append(tr('证据包缺少声明的文件: ') + name)
                continue
            try:
                info = zf.getinfo(name)
            except Exception:
                errors.append(tr('证据包缺少声明的文件: ') + name)
                continue
            try:
                declared_size = int(art.get('size') or -1)
            except Exception:
                errors.append(tr('证据包 artifacts 条目格式错误'))
                continue
            if int(info.file_size) != declared_size:
                errors.append(tr('文件大小不一致: ') + name)
            if info.file_size > MAX_ARTIFACT_BYTES:
                errors.append(tr('证据包内文件过大: ') + name)
                continue
            try:
                raw = zf.read(info)
            except Exception as e:
                errors.append(tr('读取证据包文件失败: ') + name + f' ({e})')
                continue
            if _sha_bytes(raw) != art.get('sha256'):
                errors.append(tr('文件哈希不匹配（可能被改动）: ') + name)
        extra = [n for n in names if n != 'manifest.json' and n not in listed]
        if extra:
            errors.append(tr('证据包包含未在清单中声明的文件: ') + ', '.join(extra[:5]))
        if 'report.json' not in listed:
            errors.append(tr('证据包缺少 report.json 报告'))
        else:
            try:
                report_data = json.loads(_read_limited(zf, 'report.json', MAX_MANIFEST_BYTES).decode('utf-8'))
                target = manifest.get('target') if isinstance(manifest.get('target'), dict) else {}
                target_hashes = target.get('hashes') if isinstance(target.get('hashes'), dict) else {}
                report_hashes = report_data.get('hashes') if isinstance(report_data, dict) and isinstance(report_data.get('hashes'), dict) else {}
                if not isinstance(report_data, dict) or report_data.get('verdict') != manifest.get('verdict'):
                    errors.append(tr('报告结论与清单记录不一致'))
                if report_hashes.get('sha256') != target_hashes.get('sha256'):
                    errors.append(tr('报告文件哈希与清单记录不一致'))
            except Exception as e:
                errors.append(tr('report.json 解析失败: ') + f'{e}')
    original_check = None
    if original_path:
        if not os.path.isfile(original_path):
            errors.append(tr('用于核对的原始文件不存在: ') + str(original_path))
        else:
            actual = compute_hashes(original_path)
            _target = manifest.get('target') if isinstance(manifest.get('target'), dict) else {}
            expected = _target.get('hashes') if isinstance(_target.get('hashes'), dict) else {}
            match = actual.get('sha256') == expected.get('sha256') and actual.get('sha1') == expected.get('sha1') and actual.get('md5') == expected.get('md5')
            original_check = {'path': safe_display_text(os.path.abspath(original_path)), 'match': match, 'hashes': actual, 'expected': expected}
            if not match:
                errors.append(tr('原始文件哈希与证据包记录不一致（文件已变化或不是同一份）'))
    return {
        'case': os.path.abspath(case_path),
        'valid': len(errors) == 0,
        'errors': errors,
        'package_sha256': package_sha,
        'content_sha256': stored_content,
        'created': manifest.get('created'),
        'tool_version': manifest.get('tool_version'),
        'target': manifest.get('target'),
        'verdict': manifest.get('verdict'),
        'verdict_text': manifest.get('verdict_text'),
        'artifacts': artifacts,
        'original_check': original_check,
    }
