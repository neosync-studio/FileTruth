from .i18n import get_language, tr

import csv
import hashlib
import html
import io
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from .engine import analyze_file
from .model import Report
from .util import compute_hashes, human_size, safe_display_text
SKIP_DIRS = {'__pycache__', '.git', '.venv', '.venv310', 'node_modules', '.idea', '.pytest_cache'}
VERDICT_RANK = {'clean': 0, 'warn': 1, 'danger': 2}
VERDICT_LABEL = {'clean': tr('未见异常'), 'warn': tr('可疑'), 'danger': tr('高风险')}
LEVEL_LABEL = {'ok': tr('[正常]'), 'info': tr('[提示]'), 'warn': tr('[注意]'), 'danger': tr('[危险]')}

def _is_regular_file(path):
    try:
        return os.path.isfile(path)
    except OSError:
        return False


def collect_files(paths, recursive=True):
    out = []
    seen = set()
    for p in paths:
        p = os.path.abspath(p)
        if _is_regular_file(p):
            if p not in seen:
                seen.add(p)
                out.append(p)
        elif os.path.isdir(p):
            if recursive:
                for root, dirs, files in os.walk(p):
                    dirs[:] = sorted((d for d in dirs if d not in SKIP_DIRS))
                    for name in sorted(files):
                        fp = os.path.join(root, name)
                        if fp not in seen and _is_regular_file(fp):
                            seen.add(fp)
                            out.append(fp)
            else:
                for name in sorted(os.listdir(p)):
                    fp = os.path.join(p, name)
                    if _is_regular_file(fp) and fp not in seen:
                        seen.add(fp)
                        out.append(fp)
    return out


def output_conflicts_with_input_tree(out_path, roots):
    try:
        out_abs = os.path.abspath(out_path)
    except Exception:
        return False
    if not os.path.lexists(out_abs):
        return False
    out_real = os.path.normcase(os.path.realpath(out_abs))
    out_norm = os.path.normcase(out_abs)
    for root in roots or []:
        if not root:
            continue
        try:
            root_abs = os.path.abspath(root)
            if not os.path.isdir(root_abs):
                continue
            root_norm = os.path.normcase(root_abs)
            root_real = os.path.normcase(os.path.realpath(root_abs))
        except Exception:
            continue
        for cand in (out_norm, out_real):
            for base in (root_norm, root_real):
                try:
                    if os.path.commonpath([cand, base]) == base:
                        return True
                except (ValueError, OSError):
                    pass
    return False

def scan_paths(paths, recursive=True, workers=4, progress=None, files=None):
    if files is None:
        files = collect_files(paths, recursive)
    else:
        files = list(files)
    results = []

    def work(fp):
        try:
            return analyze_file(fp)
        except Exception as e:
            r = Report(path=safe_display_text(fp))
            try:
                r.size = os.path.getsize(fp)
            except Exception:
                r.size = 0
            r.kind_label = tr('分析失败')
            r.add('danger', tr('分析过程异常'), f'{type(e).__name__}: {e}')
            return r
    total = len(files)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for i, rep in enumerate(ex.map(work, files), 1):
            results.append(rep)
            if progress:
                try:
                    progress(i, total, rep)
                except Exception:
                    pass
    return results

def _read_manifest_text(path):
    with open(path, 'rb') as f:
        raw = f.read()
    if raw.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        text = raw.decode('utf-32', errors='replace')
    elif raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = raw.decode('utf-16', errors='replace')
    elif raw.startswith(b'\xef\xbb\xbf'):
        text = raw.decode('utf-8-sig', errors='surrogateescape')
    else:
        text = raw.decode('utf-8', errors='surrogateescape')
    return text.lstrip('\ufeff')

def _load_csv_manifest(text):
    entries = []
    bad = []
    try:
        reader = csv.DictReader(io.StringIO(text))
        fields = [f.strip().lower() for f in (reader.fieldnames or [])]
        if 'path' not in fields or not any(f in fields for f in ('sha256', 'sha1', 'md5')):
            return None
        hash_col = next((c for c in ('sha256', 'sha1', 'md5') if c in fields), None)
        hash_len = {'sha256': 64, 'sha1': 40, 'md5': 32}.get(hash_col, 0)
        for row in reader:
            norm = {}
            for k, v in row.items():
                kk = (k or '').strip().lower()
                val = v if isinstance(v, str) else ('' if v is None else str(v))
                norm[kk] = val if kk == 'path' else val.strip()
            if not any((val or '').strip() for val in norm.values()):
                continue
            name = norm.get('path', '')
            if len(name) >= 3 and name[0] == "'" and name[1] == "'" and name[2] in ('=', '+', '-', '@', '\t', '\r'):
                name = name[1:]
            elif len(name) >= 2 and name[0] == "'" and name[1] in ('=', '+', '-', '@', '\t', '\r'):
                name = name[1:]
            digest = norm.get(hash_col, '') if hash_col else ''
            if not name or not digest:
                bad.append(name if name else f'CSV row {reader.line_num}')
                continue
            if not re.fullmatch('[0-9a-fA-F]+', digest) or len(digest) != hash_len:
                bad.append(name)
                continue
            entries.append((digest.lower(), name))
        return entries, bad
    except Exception:
        return None


def _norm_abs_path(path):
    return os.path.normcase(os.path.abspath(path))


def _same_file_target(a, b):
    if _norm_abs_path(a) == _norm_abs_path(b):
        return True
    try:
        return os.path.exists(a) and os.path.exists(b) and os.path.samefile(a, b)
    except OSError:
        return False


def _is_previous_manifest(path):
    try:
        entries, bad = _parse_manifest(path)
        return bool(entries) and not bad
    except Exception:
        return False


def make_manifest(source, out_path, fmt='sha256sum', progress=None):
    source = os.path.abspath(source)
    out_path = os.path.abspath(out_path)
    if not os.path.exists(source):
        raise ValueError(tr('路径不存在: ') + source)
    if fmt not in ('sha256sum', 'csv'):
        raise ValueError(tr('不支持的清单格式: ') + str(fmt))
    if os.path.islink(out_path):
        raise ValueError(tr('输出路径不能是符号链接，请换一个文件名'))
    if os.path.isfile(source):
        base = os.path.dirname(source)
        files = [source]
    elif os.path.isdir(source):
        base = source
        files = collect_files([source], recursive=True)
    else:
        raise ValueError(tr('路径不存在: ') + source)
    out_norm = _norm_abs_path(out_path)
    out_exists = os.path.exists(out_path)
    matches = []
    for fp in files:
        if _norm_abs_path(fp) == out_norm or (out_exists and _same_file_target(fp, out_path)):
            matches.append(fp)
    if os.path.isfile(source):
        if matches:
            raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
    else:
        for fp in matches:
            if _norm_abs_path(fp) != out_norm:
                raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
        if out_exists and not any(_norm_abs_path(fp) == out_norm for fp in files):
            if output_conflicts_with_input_tree(out_path, [source]):
                raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
        if out_exists and any(_norm_abs_path(fp) == out_norm for fp in files):
            if not _is_previous_manifest(out_path):
                raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
        if out_exists:
            for walk_root, _dirs, walk_files in os.walk(source, followlinks=False):
                for wname in walk_files:
                    wfp = os.path.join(walk_root, wname)
                    if _norm_abs_path(wfp) != out_norm and _same_file_target(wfp, out_path):
                        raise ValueError(tr('输出路径不能与输入文件相同，请换一个文件名'))
    kept = []
    for fp in files:
        if _norm_abs_path(fp) == out_norm:
            continue
        rel = os.path.relpath(fp, base).replace(os.sep, '/')
        if '\n' in rel or '\r' in rel:
            raise ValueError(tr('文件名包含换行符，无法写入清单'))
        kept.append((fp, rel))
    if not kept:
        raise ValueError(tr('没有可写入清单的文件'))
    rows = []
    total = len(kept)
    for i, (fp, rel) in enumerate(kept, 1):
        rep = analyze_file(fp)
        rows.append((rel, rep))
        if progress:
            try:
                progress(i, total, rel)
            except Exception:
                pass
    out_dir = os.path.dirname(out_path)
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
    if fmt == 'sha256sum':
        with open(out_path, 'w', encoding='utf-8', errors='surrogateescape', newline='\n') as f:
            for rel, rep in rows:
                prefix = ''
                out_rel = rel
                if '\\' in rel:
                    prefix = '\\'
                    out_rel = rel.replace('\\', '\\\\')
                f.write(f"{prefix}{rep.hashes.get('sha256', '')}  {out_rel}\n")
    else:
        with open(out_path, 'w', encoding='utf-8-sig', errors='surrogateescape', newline='') as f:
            w = csv.writer(f)
            w.writerow(['path', 'size', 'md5', 'sha1', 'sha256', 'kind', 'verdict'])
            for rel, rep in rows:
                w.writerow([_csv_safe_cell(rel), rep.size, rep.hashes.get('md5', ''), rep.hashes.get('sha1', ''), rep.hashes.get('sha256', ''), _csv_safe_cell(rep.kind), rep.verdict])
    h = hashlib.sha256()
    with open(out_path, 'rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return {'path': out_path, 'format': fmt, 'count': len(rows), 'sha256': h.hexdigest()}


def _unescape_gnu_name(name):
    out = []
    i = 0
    while i < len(name):
        c = name[i]
        if c == '\\' and i + 1 < len(name):
            nxt = name[i + 1]
            if nxt == '\\':
                out.append('\\')
                i += 2
                continue
            if nxt == 'n':
                out.append('\n')
                i += 2
                continue
            if nxt == 'r':
                out.append('\r')
                i += 2
                continue
        out.append(c)
        i += 1
    return ''.join(out)

def load_manifest(path):
    entries, _bad = _parse_manifest(path)
    return entries


def _parse_manifest(path):
    entries = []
    bad = []
    text = _read_manifest_text(path)
    csv_parsed = _load_csv_manifest(text)
    if csv_parsed is not None:
        return csv_parsed
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i].lstrip('\ufeff')
        s = raw_line.strip()
        i += 1
        if not s or s.startswith('#'):
            continue
        if re.match(r'^Algorithm\s+Hash\s+Path\s*$', s, re.I) or re.fullmatch(r'[-\s]+', s):
            continue
        m = re.match(r'^\\?([0-9a-fA-F]{32,128}) ([ *])(.+)$', raw_line)
        if m:
            name = m.group(3)
            if raw_line.startswith('\\'):
                name = _unescape_gnu_name(name)
            entries.append((m.group(1).lower(), name))
            continue
        m = re.match(r'^\\?([0-9a-fA-F]{32,128})\s+(.+)$', s)
        if m:
            entries.append((m.group(1).lower(), m.group(2)))
            continue
        m = re.match('^(?:SHA256|SHA1|MD5)\\s*\\((.+)\\)\\s*=\\s*([0-9a-fA-F]+)\\s*$', s, re.I)
        if m:
            entries.append((m.group(2).lower(), m.group(1).strip()))
            continue
        if re.match('^Algorithm\\s*:\\s*(SHA256|SHA1|MD5)\\s*$', s, re.I):
            hash_val = None
            path_val = None
            while i < len(lines):
                t = lines[i].strip()
                if not t:
                    break
                if re.match('^Algorithm\\s*:', t, re.I):
                    break
                mh = re.match('^Hash\\s*:\\s*(.*)$', t, re.I)
                mp = re.match('^Path\\s*:\\s*(.*)$', t, re.I)
                if mh:
                    val = mh.group(1).strip()
                    if val:
                        hash_val = val.lower()
                elif mp:
                    val = mp.group(1).strip()
                    if val:
                        path_val = val
                i += 1
            if hash_val and path_val:
                entries.append((hash_val, path_val))
            else:
                bad.append(s[:200])
            continue
        m = re.match('^(SHA256|SHA1|MD5)\\s+([0-9a-fA-F]{32,128})\\s+(.+)$', s, re.I)
        if m:
            entries.append((m.group(2).lower(), m.group(3).strip()))
            continue
        bad.append(s[:200])
    return entries, bad


def _safe_display_text(value):
    if not isinstance(value, str):
        return value
    return value.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')


def verify_manifest(manifest_path, base_dir=None):
    entries, bad = _parse_manifest(manifest_path)
    if not entries:
        raise ValueError(tr('清单中没有可识别的哈希条目'))
    base = os.path.abspath(base_dir) if base_dir else os.path.dirname(os.path.abspath(manifest_path))
    results = []
    for digest, name in entries:
        fp = name if os.path.isabs(name) else os.path.normpath(os.path.join(base, name))
        algo = {32: 'md5', 40: 'sha1', 64: 'sha256'}.get(len(digest))
        item = {'name': _safe_display_text(name), 'path': _safe_display_text(fp), 'expected': digest, 'actual': '', 'status': 'ok'}
        if not algo or not re.fullmatch('[0-9a-f]+', digest):
            item['status'] = 'bad_format'
        elif not os.path.isfile(fp):
            item['status'] = 'missing'
        else:
            h = hashlib.new(algo)
            with open(fp, 'rb') as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            item['actual'] = h.hexdigest()
            item['status'] = 'ok' if item['actual'] == digest else 'mismatch'
        results.append(item)
    for raw in bad:
        results.append({'name': _safe_display_text(raw), 'path': '', 'expected': '', 'actual': '', 'status': 'bad_format'})
    summary = {'ok': 0, 'mismatch': 0, 'missing': 0, 'bad_format': 0}
    for it in results:
        summary[it['status']] = summary.get(it['status'], 0) + 1
    return {'manifest': safe_display_text(manifest_path), 'base': safe_display_text(base), 'entries': results, 'summary': summary}

def _sorted_reports(reports):
    return sorted(reports, key=lambda r: (-VERDICT_RANK.get(r.verdict, 0), os.path.basename(r.path).lower()))

def _csv_safe_cell(value):
    s = '' if value is None else str(value)
    if s[:1] in ('=', '+', '-', '@', '\t', '\r') or (len(s) >= 2 and s[0] == "'" and s[1] in ('=', '+', '-', '@', '\t', '\r')):
        return "'" + s
    return s

def export_csv(reports, out_path):
    reps = _sorted_reports(reports)
    with open(out_path, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow([tr('文件名'), tr('路径'), tr('大小(字节)'), tr('类型'), tr('结论'), tr('危险数'), tr('注意数'), tr('提示数'), 'SHA256'])
        for r in reps:
            w.writerow([_csv_safe_cell(os.path.basename(r.path)), _csv_safe_cell(r.path), r.size, _csv_safe_cell(r.kind_label), _csv_safe_cell(VERDICT_LABEL[r.verdict]), r.count('danger'), r.count('warn'), r.count('info'), r.hashes.get('sha256', '')])
    return out_path
CSS = '\n* { box-sizing: border-box; }\nbody { margin: 0; font-family: "Microsoft YaHei UI", "PingFang SC", "Segoe UI", sans-serif; background: #f3f4f6; color: #111827; }\nheader { background: #ffffff; padding: 22px 28px 14px; border-bottom: 1px solid #e5e7eb; }\nh1 { margin: 0 0 4px; font-size: 22px; }\n.meta { color: #6b7280; font-size: 13px; margin: 0 0 12px; }\n.chips span { display: inline-block; border-radius: 999px; padding: 3px 12px; font-size: 13px; margin-right: 8px; font-weight: 600; }\n.chip-all { background: #e5e7eb; color: #374151; }\n.chip-clean { background: #dcfce7; color: #166534; }\n.chip-warn { background: #fef3c7; color: #92400e; }\n.chip-danger { background: #fee2e2; color: #991b1b; }\nmain { padding: 18px 28px 40px; }\ndetails.item { background: #ffffff; border: 1px solid #e5e7eb; border-left: 5px solid #9ca3af; border-radius: 8px; margin-bottom: 10px; }\ndetails.item.clean { border-left-color: #16a34a; }\ndetails.item.warn { border-left-color: #d97706; }\ndetails.item.danger { border-left-color: #dc2626; }\ndetails.item summary { cursor: pointer; padding: 12px 16px; font-size: 14px; list-style: none; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }\ndetails.item summary::-webkit-details-marker { display: none; }\n.badge { display: inline-block; border-radius: 6px; padding: 2px 8px; font-size: 12px; font-weight: 700; color: #fff; }\n.clean .badge { background: #16a34a; }\n.warn .badge { background: #d97706; }\n.danger .badge { background: #dc2626; }\n.fname { font-weight: 700; }\n.fkind { color: #4b5563; font-size: 12px; }\n.fsize { color: #6b7280; font-size: 12px; margin-left: auto; }\n.body { border-top: 1px solid #f3f4f6; padding: 10px 16px 14px; }\ntable.facts { border-collapse: collapse; width: 100%; margin-bottom: 8px; font-size: 13px; }\ntable.facts td { padding: 3px 8px 3px 0; vertical-align: top; }\ntable.facts td.k { color: #6b7280; white-space: nowrap; width: 1%; padding-right: 14px; }\n.finding { font-size: 13px; margin: 5px 0; }\n.finding .lv { font-weight: 700; margin-right: 6px; }\n.finding.ok .lv { color: #15803d; }\n.finding.info .lv { color: #1d4ed8; }\n.finding.warn .lv { color: #b45309; }\n.finding.danger .lv { color: #b91c1c; }\n.finding .detail { color: #4b5563; font-size: 12px; margin: 2px 0 0 2px; white-space: pre-wrap; }\n.sha { font-family: Consolas, monospace; font-size: 11px; color: #6b7280; word-break: break-all; margin-top: 6px; }\nfooter { color: #9ca3af; font-size: 12px; text-align: center; padding: 10px 0 30px; }\n'

def render_html(reports):
    reps = _sorted_reports(reports)
    counts = {'clean': 0, 'warn': 0, 'danger': 0}
    for r in reps:
        counts[r.verdict] += 1
    created = time.strftime('%Y-%m-%d %H:%M:%S')
    html_lang = {'zh': 'zh-CN', 'ja': 'ja', 'en': 'en'}.get(get_language(), 'en')
    parts = [f'<!DOCTYPE html>\n<html lang="{html_lang}">\n<head>\n<meta charset="utf-8">\n', '<meta name="viewport" content="width=device-width, initial-scale=1">\n', tr('<title>FileTruth 扫描报告</title>\n<style>'), CSS, '</style>\n</head>\n<body>\n<header>\n', tr('<h1>FileTruth 扫描报告</h1>\n'), tr('<div class="meta">生成时间 ') + f'{created}' + tr(' · 共检测 ') + f'{len(reps)}' + tr(' 个文件</div>\n'), '<div class="chips">', tr('<span class="chip-all">全部 ') + f'{len(reps)}' + '</span>', tr('<span class="chip-danger">高风险 ') + f"{counts['danger']}" + '</span>', tr('<span class="chip-warn">可疑 ') + f"{counts['warn']}" + '</span>', tr('<span class="chip-clean">未见异常 ') + f"{counts['clean']}" + '</span>', '</div>\n</header>\n<main>\n']
    for r in reps:
        v = r.verdict
        open_attr = ' open' if v == 'danger' else ''
        parts.append(f'<details class="item {v}"{open_attr}>\n<summary>')
        parts.append(f'<span class="badge">{VERDICT_LABEL[v]}</span>')
        parts.append(f'<span class="fname">{html.escape(os.path.basename(r.path))}</span>')
        parts.append(f'<span class="fkind">{html.escape(r.kind_label)}</span>')
        parts.append(f'<span class="fsize">{html.escape(human_size(r.size))}</span>')
        parts.append('</summary>\n<div class="body">\n')
        if r.facts:
            parts.append('<table class="facts">\n')
            for k, val in r.facts:
                parts.append(f'<tr><td class="k">{html.escape(str(k))}</td><td>{html.escape(str(val))}</td></tr>\n')
            parts.append('</table>\n')
        tl = getattr(r, 'timeline', None) or {}
        if tl.get('events'):
            parts.append('<div class="timeline"><h4>' + html.escape(tr('文件时间线')) + '</h4>\n')
            for ev in tl.get('events', []):
                parts.append('<div class="tl-row">')
                parts.append('<span class="tl-time">' + html.escape(str(ev.get('time') or '')) + '</span>')
                parts.append('<span class="tl-label">' + html.escape(str(ev.get('label') or '')) + '</span>')
                parts.append('<span class="tl-src">' + html.escape(str(ev.get('source') or '')) + '</span>')
                parts.append('</div>\n')
            for an in tl.get('anomalies', []):
                lvl = 'info' if an.get('level') == 'info' else 'warn'
                parts.append('<div class="tl-anomaly ' + lvl + '">' + html.escape(str(an.get('title') or '')))
                if an.get('detail'):
                    parts.append(' — ' + html.escape(str(an.get('detail') or '')))
                parts.append('</div>\n')
            parts.append('</div>\n')
        for f in r.findings:
            parts.append(f'<div class="finding {f.level}"><span class="lv">{LEVEL_LABEL.get(f.level, f.level)}</span>')
            parts.append(html.escape(f.title))
            if f.detail:
                parts.append(f'<div class="detail">{html.escape(f.detail)}</div>')
            parts.append('</div>\n')
        if r.hashes.get('sha256'):
            parts.append('<div class="sha">SHA256: ' + f"{html.escape(r.hashes['sha256'])}" + tr('<br>路径: ') + f'{html.escape(r.path)}' + '</div>\n')
        parts.append('</div>\n</details>\n')
    parts.append(tr('</main>\n<footer>由 FileTruth 本地生成 · 结论基于结构痕迹分析，仅作参考</footer>\n</body>\n</html>\n'))
    return ''.join(parts)


def export_html(reports, out_path):
    content = render_html(reports)
    with open(out_path, 'w', encoding='utf-8') as f:
        f.write(content)
    return out_path
