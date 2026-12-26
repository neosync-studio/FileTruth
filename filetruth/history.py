from .i18n import config_dir, tr

import datetime
import hashlib
import json
import os
import sqlite3
from .batch import LEVEL_LABEL, VERDICT_LABEL, collect_files, scan_paths
from .engine import analyze_file
from .util import human_size, safe_display_text

STATUS_LABEL = {
    'added': tr('新增'),
    'deleted': tr('已删除'),
    'modified': tr('内容已改'),
    'meta_only': tr('仅时间变化'),
    'same': tr('未变化'),
}
STATUS_ORDER = ('modified', 'added', 'deleted', 'meta_only', 'same')


def default_db_path():
    return os.path.join(config_dir(), 'history.db')


def _root_key(root):
    return safe_display_text(os.path.normcase(os.path.abspath(root)))


def _meta_key(path):
    return safe_display_text(os.path.normcase(os.path.abspath(path)))


def _rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, '/')


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _connect(db_path=None):
    path = os.path.abspath(db_path or default_db_path())
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, root TEXT NOT NULL, root_key TEXT NOT NULL, file_count INTEGER NOT NULL DEFAULT 0)')
    conn.execute('CREATE TABLE IF NOT EXISTS entries (scan_id INTEGER NOT NULL, rel TEXT NOT NULL, path TEXT, size INTEGER, sha256 TEXT, mtime REAL, kind TEXT, kind_label TEXT, verdict TEXT, facts_json TEXT, findings_json TEXT, PRIMARY KEY (scan_id, rel))')
    cols = {r[1] for r in conn.execute('PRAGMA table_info(entries)').fetchall()}
    if 'findings_json' not in cols:
        conn.execute('ALTER TABLE entries ADD COLUMN findings_json TEXT')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_root_key ON scans(root_key, id)')
    conn.execute('CREATE TABLE IF NOT EXISTS meta_history (path_key TEXT PRIMARY KEY, path TEXT, revision INTEGER, updated_at TEXT)')
    return conn


def _findings_json(findings):
    data = [{'level': str(f.level), 'title': str(f.title), 'detail': str(f.detail)} for f in (findings or [])]
    return safe_display_text(json.dumps(data, ensure_ascii=False))


def _findings_items(raw):
    try:
        items = json.loads(raw or '[]')
        out = []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get('level') and item.get('title') is not None:
                    out.append((str(item.get('level', '')), str(item.get('title', '')), str(item.get('detail', ''))))
        return out
    except Exception:
        return []


def _save_meta_history(conn, fp, rep, revision, ts):
    try:
        rev = int(revision)
    except (TypeError, ValueError):
        return
    key = _meta_key(fp)
    row = conn.execute('SELECT revision FROM meta_history WHERE path_key = ?', (key,)).fetchone()
    if row is not None and row[0] is not None:
        try:
            if rev < int(row[0]):
                return
        except (TypeError, ValueError):
            pass
    conn.execute('INSERT OR REPLACE INTO meta_history (path_key, path, revision, updated_at) VALUES (?, ?, ?, ?)', (key, safe_display_text(rep.path), rev, ts))


def record_scan(root, db_path=None, workers=4, progress=None):
    a = os.path.abspath(root)
    if not os.path.isdir(a):
        raise ValueError(tr('文件夹不存在: ') + a)
    files = collect_files([a], recursive=True)
    reports = scan_paths([a], recursive=True, workers=workers, progress=progress, files=files)
    if len(files) != len(reports):
        raise RuntimeError(tr('历史快照文件列表与分析结果数量不一致'))
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    conn = _connect(db_path)
    try:
        cur = conn.execute('INSERT INTO scans (ts, root, root_key, file_count) VALUES (?, ?, ?, ?)', (ts, safe_display_text(a), _root_key(a), len(reports)))
        scan_id = cur.lastrowid
        rows = []
        pairs = []
        for fp, rep in zip(files, reports):
            pairs.append((fp, rep))
            rel = safe_display_text(_rel(fp, a))
            facts_json = safe_display_text(json.dumps(rep.facts, ensure_ascii=False))
            findings_json = _findings_json(rep.findings)
            rows.append((scan_id, rel, safe_display_text(rep.path), int(rep.size or 0), rep.hashes.get('sha256', ''), _safe_mtime(fp), rep.kind, rep.kind_label, rep.verdict, facts_json, findings_json))
        conn.executemany('INSERT OR REPLACE INTO entries (scan_id, rel, path, size, sha256, mtime, kind, kind_label, verdict, facts_json, findings_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', rows)
        conn.commit()
        for fp, rep in pairs:
            rev = None
            try:
                rev = (rep.timeline or {}).get('revision')
            except Exception:
                rev = None
            if rev is not None:
                _save_meta_history(conn, fp, rep, rev, ts)
        conn.commit()
        return {'id': scan_id, 'ts': ts, 'root': safe_display_text(a), 'file_count': len(reports)}
    finally:
        conn.close()


def _safe_mtime(path):
    try:
        return os.stat(path).st_mtime
    except Exception:
        return 0.0


def list_scans(db_path=None, root=None, limit=200):
    conn = _connect(db_path)
    try:
        if root is not None:
            rows = conn.execute('SELECT id, ts, root, root_key, file_count FROM scans WHERE root_key = ? ORDER BY id DESC LIMIT ?', (_root_key(root), limit)).fetchall()
        else:
            rows = conn.execute('SELECT id, ts, root, root_key, file_count FROM scans ORDER BY id DESC LIMIT ?', (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def latest_scan(root, db_path=None):
    scans = list_scans(db_path=db_path, root=root, limit=1)
    return scans[0] if scans else None


def _facts_items(raw):
    try:
        items = json.loads(raw or '[]')
        out = []
        if isinstance(items, list):
            for pair in items:
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    out.append((str(pair[0]), str(pair[1])))
        return out
    except Exception:
        return []


def _facts_to_dict(raw):
    return dict(_facts_items(raw))


def _fact_changes(old_raw, new_facts):
    old_items = _facts_items(old_raw)
    new_items = [(str(k), str(v)) for k, v in (new_facts or [])]
    old = dict(old_items)
    new = dict(new_items)
    changed = {}
    if old and new and set(old).isdisjoint(set(new)):
        for i in range(max(len(old_items), len(new_items))):
            ok = old_items[i][1] if i < len(old_items) else None
            label = new_items[i][0] if i < len(new_items) else (old_items[i][0] if i < len(old_items) else '?')
            nv = new_items[i][1] if i < len(new_items) else None
            if ok != nv:
                changed[label] = [ok, nv]
        return changed
    for k in sorted(set(old) | set(new)):
        if old.get(k) != new.get(k):
            changed[k] = [old.get(k), new.get(k)]
    return changed


def _change_detail(entry):
    parts = []
    ch = entry.get('changes') or {}
    if 'size' in ch:
        parts.append(tr('大小 ') + f"{human_size(ch['size'][0] or 0)} -> {human_size(ch['size'][1] or 0)}")
    if 'kind' in ch:
        parts.append(tr('格式 ') + f"{ch['kind'][0]} -> {ch['kind'][1]}")
    if 'verdict' in ch:
        parts.append(tr('结论 ') + f"{ch['verdict'][0]} -> {ch['verdict'][1]}")
    if ch.get('sha_changed'):
        parts.append(tr('SHA256 已变化'))
    facts = ch.get('facts') or {}
    if facts:
        names = list(facts.keys())[:6]
        more = '' if len(facts) <= 6 else tr(' 等 ') + f'{len(facts)}' + tr(' 项')
        parts.append(tr('变化字段: ') + tr('、').join(names) + more)
    alerts = ch.get('findings') or []
    if alerts:
        desc = []
        for item in alerts[:4]:
            level = LEVEL_LABEL.get(item.get('level', ''), item.get('level', ''))
            text = str(item.get('title', ''))
            detail = str(item.get('detail', '') or '')
            if detail:
                text += tr('：') + detail
            desc.append((level + ' ' + text).strip())
        more = '' if len(alerts) <= 4 else tr(' 等 ') + f'{len(alerts)}' + tr(' 项')
        parts.append(tr('新增告警: ') + tr('；').join(desc) + more)
    return tr('；').join(parts)


def diff_latest(root, db_path=None):
    a = os.path.abspath(root)
    if not os.path.isdir(a):
        raise ValueError(tr('文件夹不存在: ') + a)
    scan = latest_scan(a, db_path=db_path)
    if not scan:
        return None
    conn = _connect(db_path)
    try:
        old_rows = conn.execute('SELECT rel, path, size, sha256, mtime, kind, kind_label, verdict, facts_json, findings_json FROM entries WHERE scan_id = ?', (scan['id'],)).fetchall()
    finally:
        conn.close()
    old = {r['rel']: dict(r) for r in old_rows}
    fa = {safe_display_text(_rel(p, a)): p for p in collect_files([a], recursive=True)}
    summary = {'added': 0, 'deleted': 0, 'modified': 0, 'meta_only': 0, 'same': 0}
    entries = []
    for rel in sorted(set(old) | set(fa)):
        pa = fa.get(rel)
        o = old.get(rel)
        if pa is not None and o is None:
            try:
                st = os.stat(pa)
                sha = _sha256(pa)
            except OSError:
                continue
            entries.append({'rel': rel, 'path': safe_display_text(pa), 'status': 'added', 'size_old': None, 'size_new': st.st_size, 'sha_old': None, 'sha_new': sha, 'mtime_old': None, 'mtime_new': st.st_mtime, 'changes': None})
            summary['added'] += 1
            continue
        if pa is None and o is not None:
            entries.append({'rel': rel, 'path': o.get('path'), 'status': 'deleted', 'size_old': o.get('size'), 'size_new': None, 'sha_old': o.get('sha256'), 'sha_new': None, 'mtime_old': o.get('mtime'), 'mtime_new': None, 'changes': None})
            summary['deleted'] += 1
            continue
        if pa is not None:
            try:
                st = os.stat(pa)
                sha = _sha256(pa)
            except OSError:
                pa = None
                entries.append({'rel': rel, 'path': o.get('path'), 'status': 'deleted', 'size_old': o.get('size'), 'size_new': None, 'sha_old': o.get('sha256'), 'sha_new': None, 'mtime_old': o.get('mtime'), 'mtime_new': None, 'changes': None})
                summary['deleted'] += 1
                continue
        if sha != (o.get('sha256') or ''):
            changes = {'sha_changed': True}
            if int(st.st_size) != int(o.get('size') or 0):
                changes['size'] = [o.get('size'), st.st_size]
            try:
                rep = analyze_file(pa)
                if rep.kind_label != (o.get('kind_label') or ''):
                    changes['kind'] = [o.get('kind_label') or '', rep.kind_label]
                old_code = o.get('verdict') or ''
                if rep.verdict != old_code:
                    changes['verdict'] = [VERDICT_LABEL.get(old_code, old_code), rep.verdict_text]
                fc = _fact_changes(o.get('facts_json'), rep.facts)
                if fc:
                    changes['facts'] = fc
                if o.get('findings_json') is not None:
                    old_findings = _findings_items(o.get('findings_json'))
                    new_findings = []
                    for f in rep.findings:
                        item = (str(f.level), str(f.title), str(f.detail))
                        if item in old_findings:
                            continue
                        if item not in new_findings:
                            new_findings.append(item)
                    alerts = [{'level': lv, 'title': t, 'detail': d} for lv, t, d in new_findings if lv in ('warn', 'danger')]
                    if alerts:
                        changes['findings'] = alerts
            except Exception:
                pass
            entries.append({'rel': rel, 'path': safe_display_text(pa), 'status': 'modified', 'size_old': o.get('size'), 'size_new': st.st_size, 'sha_old': o.get('sha256'), 'sha_new': sha, 'mtime_old': o.get('mtime'), 'mtime_new': st.st_mtime, 'changes': changes})
            summary['modified'] += 1
        elif abs(float(st.st_mtime) - float(o.get('mtime') or 0)) > 1e-6:
            entries.append({'rel': rel, 'path': safe_display_text(pa), 'status': 'meta_only', 'size_old': o.get('size'), 'size_new': st.st_size, 'sha_old': o.get('sha256'), 'sha_new': sha, 'mtime_old': o.get('mtime'), 'mtime_new': st.st_mtime, 'changes': None})
            summary['meta_only'] += 1
        else:
            entries.append({'rel': rel, 'path': safe_display_text(pa), 'status': 'same', 'size_old': o.get('size'), 'size_new': st.st_size, 'sha_old': o.get('sha256'), 'sha_new': sha, 'mtime_old': o.get('mtime'), 'mtime_new': st.st_mtime, 'changes': None})
            summary['same'] += 1
    order = {k: i for i, k in enumerate(STATUS_ORDER)}
    entries.sort(key=lambda e: (order.get(e['status'], 9), e['rel']))
    return {'root': safe_display_text(a), 'scan': scan, 'entries': entries, 'summary': summary}


def render_diff(res):
    s = res['summary']
    lines = [
        tr('对比基准快照: ') + f"{res['scan']['ts']}" + tr('（快照编号 ') + f"{res['scan']['id']}" + tr('，共 ') + f"{res['scan']['file_count']}" + tr(' 个文件）'),
        tr('当前文件夹: ') + res['root'],
        tr('变化：内容已改 ') + f"{s['modified']}" + tr('，新增 ') + f"{s['added']}" + tr('，删除 ') + f"{s['deleted']}" + tr('，仅时间变化 ') + f"{s['meta_only']}" + tr('，未变化 ') + f"{s['same']}",
    ]
    for e in res['entries']:
        if e['status'] == 'same':
            continue
        label = STATUS_LABEL.get(e['status'], e['status'])
        line = f"[{label}] {e['rel']}"
        detail = _change_detail(e)
        if detail:
            line += '  ' + detail
        lines.append(line)
    return '\n'.join(lines)


def render_scans(scans):
    if not scans:
        return tr('台账中还没有扫描记录')
    lines = []
    for s in scans:
        lines.append(f"#{s['id']}  {s['ts']}  {s['root']}  ({s['file_count']} " + tr('个文件') + ')')
    return '\n'.join(lines)

def get_previous_revision(path, db_path=None):
    db = os.path.abspath(db_path or default_db_path())
    if not os.path.isfile(db):
        return None
    try:
        conn = sqlite3.connect(db)
        try:
            row = conn.execute('SELECT revision FROM meta_history WHERE path_key = ?', (_meta_key(path),)).fetchone()
            return int(row[0]) if row and row[0] is not None else None
        finally:
            conn.close()
    except Exception:
        return None
