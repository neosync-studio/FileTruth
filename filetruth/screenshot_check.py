from .i18n import tr

import io
import os


def _load_pillow():
    from PIL import Image, ImageChops, ImageFilter
    return Image, ImageChops, ImageFilter


def _jpeg_quality(data):
    try:
        from .image_check import _dqt_summary, _jpeg_dqt
        info = _dqt_summary(_jpeg_dqt(data))
        if info and info.get('quality'):
            return int(max(30, min(98, info['quality'])))
    except Exception:
        pass
    return 88


def _grid_values(img, gw, gh):
    Image, _, _ = _load_pillow()
    g = img.resize((gw, gh), Image.Resampling.BOX)
    getter = getattr(g, 'get_flattened_data', g.getdata)
    return [int(v) for v in getter()]


def _block_scores(im, data, is_jpeg, quality, max_side=1024, cell=16):
    Image, ImageChops, ImageFilter = _load_pillow()
    ow, oh = im.size
    work = im.convert('RGB')
    scale = min(1.0, float(max_side) / float(max(ow, oh)))
    if scale < 1.0:
        nw = max(1, int(round(ow * scale)))
        nh = max(1, int(round(oh * scale)))
        work = work.resize((nw, nh), Image.Resampling.LANCZOS)
    gray = work.convert('L')
    blur = gray.filter(ImageFilter.GaussianBlur(2))
    hp_img = ImageChops.difference(gray, blur)
    gw = max(1, work.width // cell)
    gh = max(1, work.height // cell)
    hp_grid = hp_img.resize((gw, gh), Image.Resampling.BOX)
    hp_smooth = hp_grid.filter(ImageFilter.BoxBlur(1))
    hp = _grid_values(hp_smooth, gw, gh)
    ela = [0] * (gw * gh)
    if is_jpeg:
        buf = io.BytesIO()
        work.save(buf, 'JPEG', quality=quality)
        buf.seek(0)
        again = Image.open(buf).convert('RGB')
        ela_img = ImageChops.difference(work, again).convert('L')
        ela_grid = ela_img.resize((gw, gh), Image.Resampling.BOX)
        ela_smooth = ela_grid.filter(ImageFilter.BoxBlur(1))
        ela = _grid_values(ela_smooth, gw, gh)
    combined = [min(255, max(hp[i], int(ela[i] * 2))) for i in range(gw * gh)]
    ordered = sorted(hp)
    median = ordered[len(ordered) // 2] if ordered else 0
    devs = sorted(abs(v - median) for v in hp)
    mad = devs[len(devs) // 2] if devs else 0
    if is_jpeg:
        threshold = max(18.0, median * 2.4 + 4.0, median + mad * 5.0 + 4.0)
    else:
        threshold = max(24.0, median * 2.6 + 6.0, median + mad * 5.0 + 6.0)
    mask = [v >= threshold for v in hp]
    min_area = 4 if is_jpeg else 6
    seen = [False] * len(mask)
    regions = []
    for idx in range(len(mask)):
        if not mask[idx] or seen[idx]:
            continue
        stack = [idx]
        seen[idx] = True
        cells = []
        while stack:
            cur = stack.pop()
            cells.append(cur)
            cy, cx = divmod(cur, gw)
            for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
                if 0 <= nx < gw and 0 <= ny < gh:
                    ni = ny * gw + nx
                    if mask[ni] and not seen[ni]:
                        seen[ni] = True
                        stack.append(ni)
        if len(cells) < min_area:
            continue
        xs = [i % gw for i in cells]
        ys = [i // gw for i in cells]
        x0, x1 = min(xs), max(xs) + 1
        y0, y1 = min(ys), max(ys) + 1
        vals = [hp[i] for i in cells]
        mean_v = sum(vals) / len(vals)
        peak_v = max(vals)
        sx = float(ow) / float(gw)
        sy = float(oh) / float(gh)
        regions.append({
            'x': int(round(x0 * sx)), 'y': int(round(y0 * sy)),
            'w': int(round((x1 - x0) * sx)), 'h': int(round((y1 - y0) * sy)),
            'cells': len(cells), 'mean': round(mean_v, 1), 'peak': int(peak_v),
            'score': round(mean_v * len(cells) / float(gw * gh), 4),
        })
    regions.sort(key=lambda r: r['cells'] * r['peak'], reverse=True)
    ela_ordered = sorted(ela)
    ela_med = ela_ordered[len(ela_ordered) // 2] if ela_ordered else 0
    return {
        'grid_w': gw, 'grid_h': gh, 'scores': combined,
        'median': median, 'mad': mad, 'threshold': round(threshold, 1),
        'ela_median': ela_med, 'regions': regions[:5],
        'block_px': int(round(cell / scale)), 'width': ow, 'height': oh,
    }

def _palette_color(t):
    t = max(0.0, min(1.0, float(t)))
    stops = [(0.0, (0, 0, 0)), (0.2, (30, 90, 220)), (0.5, (255, 205, 0)), (0.78, (255, 90, 0)), (1.0, (220, 0, 0))]
    for i in range(len(stops) - 1):
        p0, c0 = stops[i]
        p1, c1 = stops[i + 1]
        if t <= p1 or i == len(stops) - 2:
            u = (t - p0) / (p1 - p0) if p1 > p0 else 0.0
            u = max(0.0, min(1.0, u))
            return tuple(int(round(c0[k] + (c1[k] - c0[k]) * u)) for k in range(3))
    return (220, 0, 0)


def _build_grid_map(stats):
    Image, _, _ = _load_pillow()
    gw, gh = stats['grid_w'], stats['grid_h']
    raw = stats['scores']
    vmax = max(raw) if raw else 1
    vmax = max(1, vmax)
    heat = Image.new('RGB', (gw, gh))
    px = heat.load()
    for y in range(gh):
        row = y * gw
        for x in range(gw):
            t = raw[row + x] / float(vmax)
            px[x, y] = _palette_color(t)
    return heat, vmax


def analyze_heatmap(im, data=None, kind=None, max_side=1024):
    Image, _, _ = _load_pillow()
    is_jpeg = bool(kind == 'jpeg' or (kind is None and data is not None and data[:2] == b'\xff\xd8'))
    quality = _jpeg_quality(data) if is_jpeg and data else 88
    stats = _block_scores(im, data or b'', is_jpeg, quality, max_side=max_side)
    stats['kind'] = 'jpeg' if is_jpeg else 'image'
    stats['quality'] = quality
    return stats


MAX_HEATMAP_BYTES = 400 * 1024 * 1024
MAX_HEATMAP_PIXELS = 64_000_000

def render_heatmap(path_or_data, out_path, kind=None, max_side=1024):
    Image, _, _ = _load_pillow()
    if not isinstance(path_or_data, (bytes, bytearray)) and _same_output_target(out_path, path_or_data):
        raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
    if isinstance(path_or_data, (bytes, bytearray)):
        if len(path_or_data) > MAX_HEATMAP_BYTES:
            raise ValueError(tr('文件超过 400MB，无法生成热力图'))
        data = bytes(path_or_data)
    else:
        with open(path_or_data, 'rb') as f:
            data = f.read(MAX_HEATMAP_BYTES + 1)
        if len(data) > MAX_HEATMAP_BYTES:
            raise ValueError(tr('文件超过 400MB，无法生成热力图'))
    im = Image.open(io.BytesIO(data))
    if im.width * im.height > MAX_HEATMAP_PIXELS:
        raise ValueError(tr('图片像素过大，无法生成热力图'))
    im.load()
    if kind is None:
        fmt = (im.format or '').upper()
        kind = 'jpeg' if fmt in ('JPEG', 'JPG') else fmt.lower()
    stats = analyze_heatmap(im, data, kind=kind, max_side=max_side)
    heat, vmax = _build_grid_map(stats)
    base = im.convert('RGB')
    ow, oh = base.size
    scale = min(1.0, float(max_side) / float(max(ow, oh)))
    if scale < 1.0:
        base = base.resize((max(1, int(round(ow * scale))), max(1, int(round(oh * scale)))), Image.Resampling.LANCZOS)
    heat_big = heat.resize(base.size, Image.Resampling.NEAREST)
    overlay = Image.blend(base, heat_big, 0.42)
    ow2, oh2 = overlay.size
    bar_w = max(60, min(220, ow2 // 5))
    bar_h = max(8, min(14, oh2 // 120))
    margin = max(8, min(20, ow2 // 60))
    x0 = ow2 - margin - bar_w
    y0 = oh2 - margin - bar_h
    if x0 > 0 and y0 > 0:
        px = overlay.load()
        for dx in range(bar_w):
            col = _palette_color(dx / float(max(1, bar_w - 1)))
            for dy in range(bar_h):
                px[x0 + dx, y0 + dy] = col
        for dx in range(bar_w):
            px[x0 + dx, y0 - 1] = (20, 20, 20)
            px[x0 + dx, y0 + bar_h] = (20, 20, 20)
        for dy in range(bar_h):
            px[x0 - 1, y0 + dy] = (20, 20, 20)
            px[x0 + bar_w, y0 + dy] = (20, 20, 20)
    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    overlay.save(out_path, 'PNG')
    stats = dict(stats)
    stats.pop('grid', None)
    stats.pop('scores', None)
    stats['out_path'] = os.path.abspath(out_path)
    stats['vmax'] = vmax
    return stats


def _region_text(regions):
    parts = []
    for r in regions[:5]:
        parts.append(tr('区域 ') + f"({r['x']},{r['y']}) {r['w']}x{r['h']}" + tr('，强度 ') + f"{r['peak']}")
    return tr('；').join(parts)


def check_screenshot(report, data, im):
    if im is None:
        return
    try:
        w, h = im.size
        if w < 64 or h < 64 or w * h > 40000000:
            return
        make = ''
        model = ''
        try:
            exif = im.getexif()
            if exif:
                make = str(exif.get(271) or '').strip()
                model = str(exif.get(272) or '').strip()
        except Exception:
            pass
        no_camera = not make and not model
        if no_camera:
            report.add('info', tr('可能是屏幕截图或经平台转发的图片'), tr('未发现相机厂商/型号 EXIF；尺寸 ') + f'{w} x {h}' + tr('。EXIF 缺失不能单独判定图片真假，只说明来源线索有限'))
        kind = report.kind
        if kind not in ('jpeg', 'png', 'webp', 'bmp'):
            return
        stats = analyze_heatmap(im, data, kind=kind, max_side=900)
        regions = stats.get('regions') or []
        med = stats.get('median', 0)
        if kind == 'jpeg':
            report.fact(tr('压缩一致性扫描'), tr('网格 ') + f"{stats['grid_w']}x{stats['grid_h']}" + tr('，中位高频残差 ') + f'{med}' + tr('，重压缩参考 Q≈') + f"{stats['quality']}")
            if regions:
                report.add('warn', tr('局部区域压缩特征与全图不一致'), tr('发现 ') + f'{len(regions)}' + tr(' 处较大异常块集群：') + _region_text(regions) + tr('。可能由局部拼接、涂抹、截图后二次压缩或缩放造成，属于线索而非绝对鉴定；可点击“截图热力图”查看叠加图'))
            else:
                report.add('info', tr('未发现大面积局部压缩/纹理差异'), tr('局部高频残差与重压缩误差在全图较均匀；这只能说明该线索不明显，不能证明图片未经修改'))
        else:
            report.fact(tr('局部纹理一致性扫描'), tr('网格 ') + f"{stats['grid_w']}x{stats['grid_h']}" + tr('，中位高频残差 ') + f'{med}')
            if regions:
                report.add('warn', tr('局部区域纹理/噪声特征明显异常'), tr('发现 ') + f'{len(regions)}' + tr(' 处较大异常块集群：') + _region_text(regions) + tr('。可能与拼接、局部缩放粘贴或涂抹有关，属于线索而非绝对鉴定；可点击“截图热力图”查看叠加图'))
            else:
                report.add('info', tr('局部纹理扫描未见大块异常区域'), tr('这只能说明该线索不明显，不能证明图片未经修改'))
        try:
            ela_s = analyze_ela_stats(im, data, kind=kind, max_side=384)
            ghost_s = analyze_ghost_stats(im, max_side=256)
            report.fact(tr('ELA 重压缩误差'), tr('平均 ') + f"{ela_s['mean_error']}" + tr(' / 峰值 ') + f"{ela_s['max_error']}" + tr('（参考质量 Q≈') + f"{ela_s['quality']}" + ')')
            edge = tr('（位于测试范围边界，结果不确定）') if ghost_s.get('boundary') else ''
            report.fact(tr('JPEG Ghost 估计质量'), tr('Q≈') + f"{ghost_s['best_quality']}" + tr('（最小重压缩误差 ') + f"{ghost_s['min_error']}" + tr('）') + edge)
            report.add('info', tr('ELA / JPEG Ghost 双压缩线索已计算'), tr('ELA 重新压缩后看误差分布，JPEG Ghost 比较不同质量重压缩误差来估计原始质量区间；二者仅为调查线索，不能单独证明图片经过二次保存，可能因缩放、截图或正常转码造成误判'))
        except Exception as e:
            report.add('info', tr('ELA / JPEG Ghost 线索计算未完成'), f'{type(e).__name__}: {e}')
    except Exception as e:
        report.add('info', tr('截图特征扫描未完成'), f'{type(e).__name__}: {e}')

def _work_rgb(im, max_side):
    Image, _, _ = _load_pillow()
    rgb = im.convert('RGB')
    ow, oh = rgb.size
    scale = min(1.0, float(max_side) / float(max(ow, oh)))
    if scale < 1.0:
        rgb = rgb.resize((max(1, int(round(ow * scale))), max(1, int(round(oh * scale)))), Image.Resampling.LANCZOS)
    return rgb


def _mean_abs_diff(a, b):
    Image, ImageChops, _ = _load_pillow()
    diff = ImageChops.difference(a.convert('RGB'), b.convert('RGB')).convert('L')
    hist = diff.histogram()
    total = float(sum(hist)) or 1.0
    mean = sum(i * c for i, c in enumerate(hist)) / total
    lo, hi = diff.getextrema()
    return mean, hi, diff


def analyze_ela_stats(im, data=None, kind=None, max_side=384, quality=None, amplify=20):
    Image, _, _ = _load_pillow()
    is_jpeg = bool(kind == 'jpeg' or (kind is None and data is not None and data[:2] == b'\xff\xd8'))
    q = int(quality) if quality else (_jpeg_quality(data) if is_jpeg and data else 90)
    q = max(30, min(98, q))
    rgb = _work_rgb(im, max_side)
    buf = io.BytesIO()
    rgb.save(buf, 'JPEG', quality=q)
    buf.seek(0)
    again = Image.open(buf).convert('RGB')
    mean, peak, diff = _mean_abs_diff(rgb, again)
    return {'quality': q, 'mean_error': round(mean, 3), 'max_error': int(peak), 'amplify': amplify, 'diff': diff}


def analyze_ghost_stats(im, max_side=256, qualities=None, quality=None):
    Image, _, _ = _load_pillow()
    rgb = _work_rgb(im, max_side)
    if qualities is None:
        qualities = list(range(50, 100, 5))
    scores = []
    best = None
    for q in qualities:
        buf = io.BytesIO()
        rgb.save(buf, 'JPEG', quality=q)
        buf.seek(0)
        again = Image.open(buf).convert('RGB')
        mean, peak, diff = _mean_abs_diff(rgb, again)
        item = {'quality': int(q), 'mean_error': round(mean, 3), 'max_error': int(peak)}
        scores.append(item)
        if best is None or mean < best[0]:
            best = (mean, int(q), peak, diff)
    if best is None:
        return {'best_quality': quality or 90, 'min_error': 0.0, 'scores': [], 'boundary': True}
    min_q = min(qualities)
    max_q = max(qualities)
    return {
        'best_quality': best[1],
        'min_error': round(best[0], 3),
        'max_error': int(best[2]),
        'scores': scores,
        'boundary': best[1] in (min_q, max_q),
        'diff': best[3],
    }


def _amplified_png(diff, out_path, amplify=20):
    Image, _, _ = _load_pillow()
    amp = diff.point(lambda p: min(255, int(p) * amplify))
    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    amp.save(out_path, 'PNG')
    return out_path


def _same_output_target(a, b):
    try:
        if os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b)):
            return True
        return os.path.exists(a) and os.path.exists(b) and os.path.samefile(a, b)
    except OSError:
        return False


def _choose_map_path(out_dir, name, source_path=None, overwrite=False):
    stem, ext = os.path.splitext(name)
    n = 0
    while True:
        cand = os.path.join(out_dir, name if n == 0 else f'{stem}_{n}{ext}')
        if source_path and _same_output_target(cand, source_path):
            raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
        if os.path.lexists(cand):
            if overwrite and os.path.isfile(cand) and not os.path.islink(cand):
                return cand
            n += 1
            continue
        return cand


def forensic_map_paths(out_dir, source_path=None, overwrite=False):
    ela_path = _choose_map_path(out_dir, 'ela.png', source_path, overwrite=overwrite)
    ghost_path = _choose_map_path(out_dir, 'jpeg_ghost.png', source_path, overwrite=overwrite)
    return ela_path, ghost_path


def render_forensic_maps(path_or_data, out_dir, kind=None, max_side=900, overwrite=False):
    Image, _, _ = _load_pillow()
    source_path = None
    if isinstance(path_or_data, (bytes, bytearray)):
        if len(path_or_data) > MAX_HEATMAP_BYTES:
            raise ValueError(tr('文件超过 400MB，无法生成线索图'))
        data = bytes(path_or_data)
    else:
        source_path = os.path.abspath(path_or_data)
        with open(path_or_data, 'rb') as f:
            data = f.read(MAX_HEATMAP_BYTES + 1)
        if len(data) > MAX_HEATMAP_BYTES:
            raise ValueError(tr('文件超过 400MB，无法生成线索图'))
    im = Image.open(io.BytesIO(data))
    if im.width * im.height > MAX_HEATMAP_PIXELS:
        raise ValueError(tr('图片像素过大，无法生成线索图'))
    im.load()
    if kind is None:
        fmt = (im.format or '').upper()
        kind = 'jpeg' if fmt in ('JPEG', 'JPG') else fmt.lower()
    ela_path, ghost_path = forensic_map_paths(out_dir, source_path, overwrite=overwrite)
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    ela_stats = analyze_ela_stats(im, data, kind=kind, max_side=max_side)
    _amplified_png(ela_stats.pop('diff'), ela_path, amplify=ela_stats.get('amplify', 20))
    ghost_stats = analyze_ghost_stats(im, max_side=max_side)
    _amplified_png(ghost_stats.pop('diff'), ghost_path, amplify=20)
    return {
        'ela': {'quality': ela_stats['quality'], 'mean_error': ela_stats['mean_error'], 'max_error': ela_stats['max_error'], 'path': os.path.abspath(ela_path)},
        'jpeg_ghost': {'best_quality': ghost_stats['best_quality'], 'min_error': ghost_stats['min_error'], 'boundary': ghost_stats['boundary'], 'path': os.path.abspath(ghost_path)},
        'ela_path': os.path.abspath(ela_path),
        'ghost_path': os.path.abspath(ghost_path),
    }
