from .i18n import tr

import os
import re
from .archive_check import analyze_ole, analyze_zip
from .image_check import analyze_image
from .magic import IMAGE_KINDS, KIND_LABEL, ZIP_KINDS, check_extension, detect_kind
from .model import Report
from .pdf_check import analyze_pdf
from .pe_check import analyze_pe
from .risky_check import analyze_diskimage, analyze_html, analyze_lnk, analyze_reg, analyze_script, analyze_url
from .video_check import analyze_mp3, analyze_mp4
from .video_frames import analyze_video_frames
from .timeline import analyze_timeline
from .util import compute_hashes, safe_display_text
MAX_FULL_READ = 400 * 1024 * 1024

def analyze_file(path):
    rep = Report(path=safe_display_text(path))
    rep.size = os.path.getsize(path)
    rep.ext = safe_display_text(os.path.splitext(path)[1].lower())
    rep.hashes = compute_hashes(path)
    with open(path, 'rb') as f:
        data = f.read(MAX_FULL_READ)
    if rep.size > MAX_FULL_READ:
        rep.add('info', tr('文件超过 400MB，仅分析前 400MB 内容'), tr('哈希值仍按完整文件计算'))
    kind = detect_kind(path, data)
    rep.kind = kind
    rep.kind_label = KIND_LABEL.get(kind, kind)
    check_extension(rep, path, kind)
    try:
        if kind in IMAGE_KINDS:
            analyze_image(rep, data, path)
        elif kind == 'pdf':
            analyze_pdf(rep, data)
        elif kind == 'pe':
            analyze_pe(rep, data, path)
        elif kind in ZIP_KINDS:
            analyze_zip(rep, path, data, kind)
        elif kind == 'ole':
            analyze_ole(rep, data, path)
        elif kind == 'mp4':
            analyze_mp4(rep, data)
            analyze_video_frames(rep, path)
        elif kind == 'mp3':
            analyze_mp3(rep, data)
        elif kind == 'lnk':
            analyze_lnk(rep, data, path)
        elif kind == 'url':
            analyze_url(rep, data, path)
        elif kind == 'reg':
            analyze_reg(rep, data, path)
        elif kind == 'script':
            analyze_script(rep, data, path)
        elif kind == 'hta':
            analyze_script(rep, data, path, is_hta=True)
        elif kind == 'html':
            analyze_html(rep, data, path)
        elif kind == 'diskimage':
            analyze_diskimage(rep, data, path, rep.ext)
        elif kind == 'text':
            rep.add('info', tr('文本文件，不含可校验的结构信息'))
        else:
            rep.add('info', tr('该格式暂不做深度结构检测，仅提供类型识别与哈希'))
    except Exception as e:
        rep.add('warn', tr('深度检测过程出错'), f'{type(e).__name__}: {e}')
    try:
        analyze_timeline(rep, path, data, kind)
    except Exception as e:
        rep.add('info', tr('时间线分析未完成'), f'{type(e).__name__}: {e}')
    rep.sort()
    return rep

def normalize_hash(s):
    s = (s or '').strip().lower()
    s = re.sub('^(sha256|sha-256|sha1|sha-1|md5)\\s*[:=]\\s*', '', s)
    s = re.sub('\\s+', '', s)
    return s

def compare_with_hash(rep, expected):
    exp = normalize_hash(expected)
    if not exp:
        return ('warn', tr('未填写期望哈希值'), '')
    if not re.fullmatch('[0-9a-f]+', exp):
        return ('warn', tr('期望哈希格式不正确'), tr('只能包含 0-9 和 a-f'))
    algo = {32: 'md5', 40: 'sha1', 64: 'sha256'}.get(len(exp))
    if not algo:
        return ('warn', tr('期望哈希长度不正确'), tr('当前长度 ') + f'{len(exp)}' + tr('，应为 32 (MD5)、40 (SHA1) 或 64 (SHA256)'))
    actual = rep.hashes.get(algo, '')
    if actual == exp:
        return ('ok', tr('哈希一致（') + f'{algo.upper()}' + tr('）'), tr('文件内容与期望值完全一致，未被改动'))
    return ('danger', tr('哈希不一致（') + f'{algo.upper()}' + tr('）'), tr('期望: ') + f'{exp}' + tr('\n实际: ') + f'{actual}' + tr('\n说明你手里的文件和官方/原始文件不是同一份'))

def compare_files(path_a, path_b):
    res = {'a': path_a, 'b': path_b, 'size_a': os.path.getsize(path_a), 'size_b': os.path.getsize(path_b), 'same': False, 'first_diff': None, 'diff_bytes': 0}
    if res['size_a'] == res['size_b']:
        res['same'] = _same_file(path_a, path_b)
    if not res['same']:
        res['first_diff'], res['diff_bytes'] = _diff_stats(path_a, path_b)
    return res

def _same_file(a, b):
    with open(a, 'rb') as fa, open(b, 'rb') as fb:
        while True:
            ca = fa.read(1024 * 1024)
            cb = fb.read(1024 * 1024)
            if ca != cb:
                return False
            if not ca:
                return True

def _diff_stats(a, b):
    first = None
    diff_bytes = 0
    offset = 0
    with open(a, 'rb') as fa, open(b, 'rb') as fb:
        while True:
            ca = fa.read(1024 * 1024)
            cb = fb.read(1024 * 1024)
            if not ca and (not cb):
                break
            if ca != cb:
                common = min(len(ca), len(cb))
                for i in range(common):
                    if ca[i] != cb[i]:
                        if first is None:
                            first = offset + i
                        diff_bytes += 1
                if len(ca) != len(cb):
                    if first is None:
                        first = offset + common
                    diff_bytes += abs(len(ca) - len(cb))
            offset += max(len(ca), len(cb))
    return (first, diff_bytes)

def report_to_dict(rep):
    return {'path': rep.path, 'name': os.path.basename(rep.path), 'size': rep.size, 'kind': rep.kind, 'kind_label': rep.kind_label, 'ext': rep.ext, 'verdict': rep.verdict, 'verdict_text': rep.verdict_text, 'facts': [{'label': l, 'value': v} for l, v in rep.facts], 'findings': [{'level': f.level, 'title': f.title, 'detail': f.detail} for f in rep.findings], 'hashes': rep.hashes, 'timeline': rep.timeline, 'video_frames': rep.video_frames}
