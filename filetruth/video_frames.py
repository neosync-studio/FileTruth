from .i18n import tr

import os
import re
import shutil
import subprocess


def find_ffmpeg():
    env = os.environ.get('FILETRUTH_FFMPEG', '').strip()
    if env and os.path.isfile(env):
        return env
    return shutil.which('ffmpeg')


def _run(cmd, timeout=15):
    try:
        cp = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return cp.returncode, cp.stdout.decode('utf-8', 'replace'), cp.stderr.decode('utf-8', 'replace')
    except Exception as e:
        return -1, '', f'{type(e).__name__}: {e}'


def _tail_text(text, limit=180):
    s = ' '.join((text or '').split())
    return s[-limit:]


def _parse_freezes(err, duration=None):
    freezes = []
    pending_start = None
    pending_duration = None
    for m in re.finditer(r'freeze_(start|duration|end):\s*([0-9]+(?:\.[0-9]+)?)', err or ''):
        kind = m.group(1)
        try:
            t = round(float(m.group(2)), 2)
        except Exception:
            continue
        if kind == 'start':
            if pending_start is not None:
                prior_end = None
                if pending_duration is not None and pending_duration > 0:
                    prior_end = pending_start + pending_duration
                elif duration is not None and duration >= pending_start:
                    prior_end = duration
                if prior_end is not None and prior_end >= pending_start:
                    freezes.append((pending_start, round(prior_end, 2)))
            pending_start = t
            pending_duration = None
        elif kind == 'duration' and pending_start is not None:
            pending_duration = t
        elif kind == 'end' and pending_start is not None:
            if t >= pending_start:
                freezes.append((pending_start, t))
            pending_start = None
            pending_duration = None
    if pending_start is not None:
        end = None
        if pending_duration is not None and pending_duration > 0:
            end = pending_start + pending_duration
        elif duration is not None and duration >= pending_start:
            end = duration
        if end is None:
            end = pending_start
        if end >= pending_start:
            freezes.append((pending_start, round(end, 2)))
    return freezes


def analyze_video_frames(rep, path):
    if rep.kind != 'mp4':
        return
    if getattr(rep, '_has_video_track', None) is False:
        rep.video_frames = {'available': True, 'decoded': False, 'audio_only': True}
        rep.add('info', tr('未检测到视频轨（可能是纯音频 M4A），已跳过视频帧分析'), tr('文件容器只包含音频轨，无需执行视频滤镜分析'))
        return
    exe = find_ffmpeg()
    if not exe:
        rep.video_frames = {'available': False, 'decoded': False}
        rep.add('info', tr('未检测到 ffmpeg，视频仅做容器结构分析'), tr('安装 ffmpeg 后可启用场景切换、黑场、冻结画面与缩略图线索；当前回退为容器分析'))
        return
    if not path or not os.path.isfile(path):
        return
    try:
        if os.path.getsize(path) > 2 * 1024 * 1024 * 1024:
            rep.video_frames = {'available': True, 'decoded': False, 'error': 'file_too_large'}
            rep.add('info', tr('视频超过 2GB，已跳过滤镜帧级分析'))
            return
    except Exception:
        pass
    vf = "blackdetect=d=0.5:pix_th=0.10,freezedetect=n=0.003:d=0.5,select='gt(scene\\,0.35)',showinfo"
    rc, out, err = _run([exe, '-hide_banner', '-nostats', '-i', path, '-an', '-vf', vf, '-f', 'null', '-'], timeout=20)
    scenes = []
    for m in re.finditer(r'pts_time:([0-9]+(?:\.[0-9]+)?)', err):
        try:
            t = round(float(m.group(1)), 2)
            if t >= 0 and (not scenes or abs(t - scenes[-1]) > 0.01):
                scenes.append(t)
        except Exception:
            pass
    scenes = scenes[:50]
    black = []
    for m in re.finditer(r'black_start:([0-9]+(?:\.[0-9]+)?)\s+black_end:([0-9]+(?:\.[0-9]+)?)', err):
        try:
            black.append((round(float(m.group(1)), 2), round(float(m.group(2)), 2)))
        except Exception:
            pass
    starts_n = len(re.findall(r'freeze_start:', err))
    ends_n = len(re.findall(r'freeze_end:', err))
    freezes = _parse_freezes(err)
    if starts_n > ends_n:
        freezes = _parse_freezes(err, _probe_duration(exe, path))
    decoded = rc == 0 or bool(scenes or black or freezes) or ('frame=' in err)
    if not decoded:
        rep.video_frames = {'available': True, 'decoded': False, 'error': _tail_text(err, 160)}
        rep.add('info', tr('ffmpeg 无法解码该视频，已保留容器结构分析结果'), _tail_text(err, 160))
        return
    black = black[:30]
    freezes = freezes[:30]
    rep.video_frames = {'available': True, 'decoded': True, 'scenes': scenes, 'black': black, 'freezes': freezes}
    def fmt_t(t):
        return f'{t:.2f}s'
    rep.fact(tr('ffmpeg 帧级分析'), tr('场景切换 ') + f'{len(scenes)}' + tr(' 处 / 黑场 ') + f'{len(black)}' + tr(' 段 / 冻结 ') + f'{len(freezes)}' + tr(' 段'))
    if scenes:
        rep.add('info', tr('检测到场景切换/剪辑点'), tr('共 ') + f'{len(scenes)}' + tr(' 处：') + '、'.join(fmt_t(t) for t in scenes[:12]) + (tr(' 等') if len(scenes) > 12 else '') + tr('。正常剪辑和转场也会触发，需结合内容判断'))
    if black:
        rep.add('info', tr('检测到黑场片段'), '、'.join(fmt_t(a) + '-' + fmt_t(b) for a, b in black[:8]) + tr('。片头片尾黑场常见，也可能是遮挡或转场'))
    if freezes:
        rep.add('info', tr('检测到静止/冻结画面片段'), '、'.join(fmt_t(a) + '-' + fmt_t(b) for a, b in freezes[:8]) + tr('。静态画面、幻灯片或录屏停顿也会触发，不能单独作为篡改依据'))
    if not scenes and not black and not freezes:
        rep.add('info', tr('未检测到明显场景切换、黑场或冻结片段'), tr('只说明这几项帧级线索不明显，不能证明视频未经剪辑'))


def _probe_duration(exe, path):
    probe_name = 'ffprobe.exe' if exe.lower().endswith('.exe') else 'ffprobe'
    ffprobe = os.path.join(os.path.dirname(exe), probe_name)
    probe = ffprobe if os.path.isfile(ffprobe) else shutil.which('ffprobe')
    if probe:
        rc, out, err = _run([probe, '-v', 'error', '-show_entries', 'format=duration', '-of', 'default=nw=1:nk=1', path], timeout=10)
        try:
            v = float(out.strip().splitlines()[-1])
            if v > 0:
                return v
        except Exception:
            pass
    rc, out, err = _run([exe, '-hide_banner', '-i', path], timeout=10)
    m = re.search(r'Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)', err)
    if m:
        return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    return None


def _same_target(cand, target):
    try:
        if os.path.normcase(os.path.abspath(cand)) == os.path.normcase(os.path.abspath(target)):
            return True
        return os.path.exists(cand) and os.path.exists(target) and os.path.samefile(cand, target)
    except OSError:
        return False


def _unique_frame_path(out_dir, name, path, avoid_paths):
    stem, ext = os.path.splitext(name)
    n = 0
    while True:
        cand = os.path.join(out_dir, name if n == 0 else f'{stem}_{n}{ext}')
        blocked = os.path.lexists(cand) or _same_target(cand, path)
        if not blocked:
            for ap in avoid_paths or ():
                if ap and _same_target(cand, ap):
                    blocked = True
                    break
        if not blocked:
            return cand
        n += 1


def export_video_thumbnails(path, out_dir, times=None, max_frames=6, width=640, avoid_paths=None):
    exe = find_ffmpeg()
    if not exe:
        raise RuntimeError(tr('未检测到 ffmpeg，无法导出视频帧缩略图'))
    if not os.path.isfile(path):
        raise ValueError(tr('视频文件不存在: ') + path)
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    times = list(times or [])
    if not times:
        dur = _probe_duration(exe, path)
        if dur and dur > 0.2:
            n = max(1, int(max_frames))
            times = [round(dur * (i + 0.5) / n, 2) for i in range(n)]
        else:
            times = [0.0]
    times = [float(t) for t in times if float(t) >= 0][:max(1, int(max_frames))]
    out = []
    stem = re.sub(r'[^A-Za-z0-9_-]+', '_', os.path.splitext(os.path.basename(path))[0]) or 'video'
    for i, t in enumerate(times, 1):
        base_name = f'{stem}_frame_{i:02d}_{t:.2f}s.jpg'
        dst = _unique_frame_path(out_dir, base_name, path, avoid_paths)
        rc, so, se = _run([exe, '-y', '-v', 'error', '-ss', f'{t:.3f}', '-i', path, '-frames:v', '1', '-vf', f'scale={int(width)}:-2:force_original_aspect_ratio=decrease', dst], timeout=20)
        if rc == 0 and os.path.isfile(dst) and os.path.getsize(dst) > 0:
            out.append({'time': t, 'path': os.path.abspath(dst), 'size': os.path.getsize(dst)})
    if not out:
        raise RuntimeError(tr('ffmpeg 未能导出任何视频帧，视频可能损坏或无法解码'))
    return out
