from .i18n import get_language, tr

import hashlib
import html
import os
from .batch import collect_files
from .util import human_size, safe_display_text

STATUS_LABEL = {
    'same': tr('相同'),
    'modified': tr('内容已改'),
    'meta_only': tr('仅时间变化'),
    'only_a': tr('仅 A 有'),
    'only_b': tr('仅 B 有'),
}
STATUS_ORDER = ('modified', 'only_a', 'only_b', 'meta_only', 'same')


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, '/')


def _entry(rel, status, pa=None, pb=None, sa=None, sb=None, ha=None, hb=None, ma=None, mb=None, first_diff=None, diff_bytes=None):
    return {
        'rel': rel, 'status': status, 'path_a': pa, 'path_b': pb,
        'size_a': sa, 'size_b': sb, 'sha256_a': ha, 'sha256_b': hb,
        'mtime_a': ma, 'mtime_b': mb, 'first_diff': first_diff, 'diff_bytes': diff_bytes,
    }


def compare_trees(root_a, root_b, compute_diff=True):
    a = os.path.abspath(root_a)
    b = os.path.abspath(root_b)
    if not os.path.isdir(a):
        raise ValueError(tr('A 文件夹不存在: ') + a)
    if not os.path.isdir(b):
        raise ValueError(tr('B 文件夹不存在: ') + b)
    fa = {_rel(p, a): p for p in collect_files([a], recursive=True)}
    fb = {_rel(p, b): p for p in collect_files([b], recursive=True)}
    entries = []
    summary = {'same': 0, 'modified': 0, 'meta_only': 0, 'only_a': 0, 'only_b': 0}
    names = sorted(set(fa) | set(fb))
    for rel in names:
        disp_rel = safe_display_text(rel)
        pa = fa.get(rel)
        pb = fb.get(rel)
        if pa is not None and pb is None:
            st = os.stat(pa)
            entries.append(_entry(disp_rel, 'only_a', pa=safe_display_text(pa), sa=st.st_size, ha=_sha256(pa), ma=st.st_mtime))
            summary['only_a'] += 1
            continue
        if pb is not None and pa is None:
            st = os.stat(pb)
            entries.append(_entry(disp_rel, 'only_b', pb=safe_display_text(pb), sb=st.st_size, hb=_sha256(pb), mb=st.st_mtime))
            summary['only_b'] += 1
            continue
        sta = os.stat(pa)
        stb = os.stat(pb)
        ha = _sha256(pa)
        hb = _sha256(pb)
        if ha != hb:
            fd = None
            db = None
            if compute_diff:
                try:
                    from .engine import _diff_stats
                    fd, db = _diff_stats(pa, pb)
                except Exception:
                    pass
            entries.append(_entry(disp_rel, 'modified', pa=safe_display_text(pa), pb=safe_display_text(pb), sa=sta.st_size, sb=stb.st_size, ha=ha, hb=hb, ma=sta.st_mtime, mb=stb.st_mtime, first_diff=fd, diff_bytes=db))
            summary['modified'] += 1
        elif abs(float(sta.st_mtime) - float(stb.st_mtime)) > 1e-6:
            entries.append(_entry(disp_rel, 'meta_only', pa=safe_display_text(pa), pb=safe_display_text(pb), sa=sta.st_size, sb=stb.st_size, ha=ha, hb=hb, ma=sta.st_mtime, mb=stb.st_mtime))
            summary['meta_only'] += 1
        else:
            entries.append(_entry(disp_rel, 'same', pa=safe_display_text(pa), pb=safe_display_text(pb), sa=sta.st_size, sb=stb.st_size, ha=ha, hb=hb, ma=sta.st_mtime, mb=stb.st_mtime))
            summary['same'] += 1
    order = {k: i for i, k in enumerate(STATUS_ORDER)}
    entries.sort(key=lambda e: (order.get(e['status'], 9), e['rel']))
    return {'a': safe_display_text(a), 'b': safe_display_text(b), 'entries': entries, 'summary': summary}


def render_tree_compare(res):
    s = res['summary']
    lines = [
        tr('文件夹 A: ') + res['a'],
        tr('文件夹 B: ') + res['b'],
        tr('共 ') + f"{len(res['entries'])}" + tr(' 个文件：内容已改 ') + f"{s['modified']}" + tr('，仅 A 有 ') + f"{s['only_a']}" + tr('，仅 B 有 ') + f"{s['only_b']}" + tr('，仅时间变化 ') + f"{s['meta_only']}" + tr('，相同 ') + f"{s['same']}",
    ]
    for e in res['entries']:
        if e['status'] == 'same':
            continue
        label = STATUS_LABEL.get(e['status'], e['status'])
        extra = ''
        if e['status'] == 'modified':
            extra = tr('  ') + human_size(e['size_a'] or 0) + ' -> ' + human_size(e['size_b'] or 0)
            if e.get('first_diff') is not None:
                extra += tr('，首个差异偏移 ') + f"{e['first_diff']}"
        elif e['status'] == 'meta_only':
            extra = tr('  （内容一致，修改时间不同）')
        lines.append(f"[{label}] {e['rel']}{extra}")
    return '\n'.join(lines)


def export_tree_compare_html(res, out_path):
    lang = {'zh': 'zh-CN', 'ja': 'ja', 'en': 'en'}.get(get_language(), 'en')
    s = res['summary']
    rows = []
    for e in res['entries']:
        if e['status'] == 'same':
            continue
        label = html.escape(STATUS_LABEL.get(e['status'], e['status']))
        detail = ''
        if e['status'] == 'modified':
            detail = html.escape(human_size(e['size_a'] or 0) + ' -> ' + human_size(e['size_b'] or 0))
            if e.get('first_diff') is not None:
                detail += html.escape(tr('，首个差异偏移 ') + str(e['first_diff']))
            if e.get('diff_bytes') is not None:
                detail += html.escape(tr('，差异字节数 ') + str(e['diff_bytes']))
        elif e['status'] == 'meta_only':
            detail = html.escape(tr('内容一致，修改时间不同'))
        elif e['status'] == 'only_a':
            detail = html.escape(tr('只存在于 A，B 中缺失'))
        elif e['status'] == 'only_b':
            detail = html.escape(tr('B 中新增'))
        rows.append('<tr class="st-' + html.escape(e['status']) + '"><td>' + html.escape(e['rel']) + '</td><td>' + label + '</td><td>' + detail + '</td></tr>')
    if not rows:
        rows.append('<tr><td colspan="3">' + html.escape(tr('两个文件夹内容完全一致')) + '</td></tr>')
    title = html.escape(tr('FileTruth 文件夹对比报告'))
    doc = f'''<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:"Segoe UI","Microsoft YaHei","Hiragino Sans",sans-serif;background:#f4f6f9;color:#1e293b;margin:24px}}
h1{{font-size:20px;margin:0 0 6px}}
p.meta{{color:#64748b;font-size:13px;word-break:break-all}}
.sum{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}}
.sum span{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:8px 14px;font-size:13px}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:13px}}
th,td{{padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top;word-break:break-all}}
th{{background:#eef2f7}}
tr.st-modified td:nth-child(2){{color:#b45309;font-weight:600}}
tr.st-only_a td:nth-child(2){{color:#b91c1c;font-weight:600}}
tr.st-only_b td:nth-child(2){{color:#1d4ed8;font-weight:600}}
tr.st-meta_only td:nth-child(2){{color:#6b7280}}
</style></head><body>
<h1>{title}</h1>
<p class="meta">A: {html.escape(res['a'])}<br>B: {html.escape(res['b'])}</p>
<div class="sum">
<span>{html.escape(tr('共'))}: {len(res['entries'])}</span>
<span>{html.escape(tr('内容已改'))}: {s['modified']}</span>
<span>{html.escape(tr('仅 A 有'))}: {s['only_a']}</span>
<span>{html.escape(tr('仅 B 有'))}: {s['only_b']}</span>
<span>{html.escape(tr('仅时间变化'))}: {s['meta_only']}</span>
<span>{html.escape(tr('相同'))}: {s['same']}</span>
</div>
<table><thead><tr><th>{html.escape(tr('相对路径'))}</th><th>{html.escape(tr('状态'))}</th><th>{html.escape(tr('说明'))}</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>'''
    d = os.path.dirname(os.path.abspath(out_path))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(doc)
    return out_path