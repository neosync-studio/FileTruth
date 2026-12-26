from .i18n import tr

import re
from .model import Report
INFO_KEYS = (b'Title', b'Author', b'Creator', b'Producer', b'CreationDate', b'ModDate', b'Subject', b'Keywords')
PDF_MAX_SCAN_BYTES = 16 * 1024 * 1024


def _pdf_scan_window(visible):
    if len(visible) <= PDF_MAX_SCAN_BYTES:
        return visible
    half = PDF_MAX_SCAN_BYTES // 2
    return visible[:half] + b'\n' + visible[-half:]

def _pdf_literal(data, start, max_len=65536):
    depth = 0
    out = bytearray()
    i = start
    n = min(len(data), start + max_len)
    esc = {ord('n'): 10, ord('r'): 13, ord('t'): 9, ord('b'): 8, ord('f'): 12, ord('('): 40, ord(')'): 41, ord('\\'): 92}
    while i < n:
        c = data[i]
        if c == 92:
            i += 1
            if i >= n:
                break
            nxt = data[i]
            if nxt in esc:
                out.append(esc[nxt])
                i += 1
            elif 48 <= nxt <= 55:
                oct_digits = bytes([nxt])
                i += 1
                for _ in range(2):
                    if i < n and 48 <= data[i] <= 55:
                        oct_digits += bytes([data[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits, 8) & 255)
            elif nxt in (10, 13):
                i += 1
                if nxt == 13 and i < n and (data[i] == 10):
                    i += 1
            else:
                out.append(nxt)
                i += 1
            continue
        if c == 40:
            depth += 1
            if depth > 1:
                out.append(c)
            i += 1
        elif c == 41:
            depth -= 1
            if depth == 0:
                return (bytes(out), i + 1)
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return (bytes(out), i)

def _decode_pdf_text(b):
    if b[:2] == b'\xfe\xff':
        return b[2:].decode('utf-16-be', 'replace')
    if b[:2] == b'\xff\xfe':
        return b[2:].decode('utf-16-le', 'replace')
    try:
        return b.decode('utf-8')
    except Exception:
        return b.decode('latin-1', 'replace')

_PDF_COMMENT_RUN_RE = re.compile(rb'[^%(<]+')
_PDF_SCAN_RUN_RE = re.compile(rb'[^%(</]+')
_PDF_WS_RUN_RE = re.compile(rb'[\x00\t\n\x0c\r ]+')
_PDF_WORD_RUN_RE = re.compile(rb'[^\x00\t\n\x0c\r ()<>\[\]{}/%]+')


def _strip_pdf_comments(data):
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        m = _PDF_COMMENT_RUN_RE.match(data, i)
        if m:
            out += m.group()
            i = m.end()
            continue
        b = data[i]
        if b == 37:
            j = i
            while j < n and data[j] not in (10, 13):
                j += 1
            out += b' ' * (j - i)
            i = j
            continue
        if b == 40:
            j = _skip_pdf_literal(data, i)
            out += data[i:j]
            i = j
            continue
        if b == 60:
            if data[i:i + 2] == b'<<':
                out += b'<<'
                i += 2
                continue
            j = _skip_pdf_hex(data, i)
            out += data[i:j]
            i = j
            continue
        out.append(b)
        i += 1
    return bytes(out)


def _pdf_name_boundary(name):
    return re.escape(name) + b'(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%]|$)'


def _has_pdf_name(scan, name):
    if name not in scan:
        return False
    return re.search(_pdf_name_boundary(name), scan) is not None


def _count_pdf_name(scan, name):
    if name not in scan:
        return 0
    return len(re.findall(_pdf_name_boundary(name), scan))


def _pdf_dict_end(scan, start):
    if scan[start:start + 2] != b'<<':
        return -1
    depth = 0
    i = start
    n = len(scan)
    while i < n:
        c = scan[i:i + 1]
        if c == b'%':
            nl = scan.find(b'\n', i)
            cr = scan.find(b'\r', i)
            ends = [x for x in (nl, cr) if x >= 0]
            i = (min(ends) + 1) if ends else n
            continue
        if c == b'(':
            pdepth = 1
            i += 1
            while i < n and pdepth > 0:
                ch = scan[i:i + 1]
                if ch == b'\\':
                    i += 2
                    continue
                if ch == b'(':
                    pdepth += 1
                elif ch == b')':
                    pdepth -= 1
                i += 1
            continue
        if scan[i:i + 2] == b'<<':
            depth += 1
            i += 2
            continue
        if scan[i:i + 2] == b'>>':
            depth -= 1
            i += 2
            if depth == 0:
                return i
            continue
        i += 1
    return -1


def _parse_info_dict(clean_dict):
    scan_dict = _pdf_scan_view(clean_dict)
    info = {}
    key_alt = b'|'.join(INFO_KEYS)
    pat = re.compile(b'/(' + key_alt + b')(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%])\\s*(?=([(<]))')
    for m in pat.finditer(scan_dict):
        keyname = m.group(1).decode('ascii')
        if keyname in info:
            continue
        p = m.end()
        if clean_dict[p:p + 1] == b'(':
            raw, _ = _pdf_literal(clean_dict, p)
        else:
            if clean_dict[p:p + 2] == b'<<':
                continue
            e = clean_dict.find(b'>', p, min(len(clean_dict), p + 1 + 131072))
            if e == -1:
                continue
            hx = re.sub(b'\\s+', b'', clean_dict[p + 1:e])
            if len(hx) % 2:
                hx += b'0'
            try:
                raw = bytes.fromhex(hx.decode('ascii'))
            except Exception:
                continue
        val = _decode_pdf_text(raw).strip()
        if val:
            info[keyname] = val
    return info


def _find_object_dict(scan, num, gen):
    found = None
    n = len(scan)
    pos = 0
    while True:
        p = scan.find(num, pos)
        if p < 0:
            break
        pos = p + 1
        if p > 0 and 48 <= scan[p - 1] <= 57:
            continue
        k = p + len(num)
        while k < n and scan[k] in _PDF_WS:
            k += 1
        gstart = k
        while k < n and 48 <= scan[k] <= 57:
            k += 1
        if k == gstart or scan[gstart:k] != gen:
            continue
        ws2 = k
        while k < n and scan[k] in _PDF_WS:
            k += 1
        if k == ws2 or scan[k:k + 3] != b'obj':
            continue
        k += 3
        if k >= n or (scan[k] not in _PDF_WS and scan[k] not in _PDF_DELIMS):
            continue
        j = k
        while j < n and scan[j] in _PDF_WS:
            j += 1
        if scan[j:j + 2] == b'<<':
            end = _pdf_dict_end(scan, j)
            if end > 0:
                found = (j, end)
    return found


def _extract_info(visible):
    clean = _strip_pdf_comments(visible)
    scan = _pdf_scan_view(visible)
    refs = list(re.finditer(b'/Info(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%])\\s+(\\d+)\\s+(\\d+)\\s+R', scan))
    for ref in reversed(refs):
        loc = _find_object_dict(scan, ref.group(1), ref.group(2))
        if loc:
            info = _parse_info_dict(clean[loc[0]:loc[1]])
            if info:
                return info
    inline = list(re.finditer(b'/Info(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%])\\s*<<', scan))
    for m in reversed(inline):
        st = scan.find(b'<<', m.start())
        end = _pdf_dict_end(scan, st)
        if st >= 0 and end > 0:
            info = _parse_info_dict(clean[st:end])
            if info:
                return info
    keys_alt = b'|'.join(INFO_KEYS)
    has_key = re.compile(b'/(' + keys_alt + b')(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%])\\s*(?=[(<])')
    best = None
    i = 0
    while True:
        st = scan.find(b'<<', i)
        if st < 0:
            break
        end = _pdf_dict_end(scan, st)
        if end < 0:
            break
        if has_key.search(scan[st:end]):
            info = _parse_info_dict(clean[st:end])
            if info:
                best = info
        i = st + 2
    return best or {}


def _pdf_date(s):
    m = re.match('D?:?(\\d{4})(\\d{2})?(\\d{2})?(\\d{2})?(\\d{2})?(\\d{2})?', s or '')
    if not m:
        return None
    parts = [p or '00' for p in m.groups()]
    return '{}-{}-{} {}:{}:{}'.format(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])

_PDF_WS = b'\x00\t\n\x0c\r '
_PDF_DELIMS = b'()<>[]{}/%'


def _skip_pdf_literal(data, start):
    n = len(data)
    depth = 0
    j = start
    while j < n:
        c = data[j]
        if c == 92:
            j += 2
            continue
        if c == 40:
            depth += 1
            j += 1
            continue
        if c == 41:
            depth -= 1
            j += 1
            if depth <= 0:
                return j
            continue
        j += 1
    return n


def _skip_pdf_hex(data, start):
    end = data.find(b'>', start + 1)
    return end + 1 if end >= 0 else len(data)


def _find_endstream(data, start):
    first = data.find(b'endstream', start)
    if first < 0:
        return -1
    n = len(data)
    pos = first
    while True:
        end = data.find(b'endstream', pos)
        if end < 0:
            return first
        before_ok = end == start or data[end - 1] in _PDF_WS or data[end - 1] in _PDF_DELIMS
        after = data[end + 9] if end + 9 < n else None
        after_ok = after is None or after in _PDF_WS or after in _PDF_DELIMS
        if before_ok and after_ok:
            return end
        pos = end + 1


_PDF_BLANK_TABLE = bytes(10 if i == 10 else 13 if i == 13 else 32 for i in range(256))


def _blank_bytes(seg):
    return seg.translate(_PDF_BLANK_TABLE)


def _strip_streams(data, preserve_offsets=False):
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 37:
            j = i
            while j < n and data[j] not in (10, 13):
                j += 1
            out += data[i:j]
            i = j
            continue
        if b == 40:
            j = _skip_pdf_literal(data, i)
            out += data[i:j]
            i = j
            continue
        if b == 60:
            if data[i:i + 2] == b'<<':
                out += b'<<'
                i += 2
                continue
            j = _skip_pdf_hex(data, i)
            out += data[i:j]
            i = j
            continue
        if b == 62 and data[i:i + 2] == b'>>':
            out += b'>>'
            i += 2
            continue
        if b == 47:
            j = i + 1
            while j < n and data[j] not in _PDF_WS and data[j] not in _PDF_DELIMS:
                j += 1
            out += data[i:j]
            i = j
            continue
        if b in _PDF_WS:
            m = _PDF_WS_RUN_RE.match(data, i)
            j = m.end() if m else i + 1
            out += data[i:j]
            i = j
            continue
        if b in b'[]{}':
            out.append(b)
            i += 1
            continue
        m = _PDF_WORD_RUN_RE.match(data, i)
        j = m.end() if m else i
        if j == i:
            out.append(b)
            i += 1
            continue
        word = data[i:j]
        if word == b'stream':
            k = j
            while k < n and data[k] in b' \t':
                k += 1
            start = -1
            if data[k:k + 2] == b'\r\n':
                start = k + 2
            elif data[k:k + 1] in (b'\n', b'\r'):
                start = k + 1
            if start >= 0:
                end = _find_endstream(data, start)
                if end < 0:
                    out += data[i:j]
                    if preserve_offsets:
                        out += _blank_bytes(data[j:])
                    else:
                        out.append(32)
                    break
                if preserve_offsets:
                    out += data[i:start]
                    out += _blank_bytes(data[start:end])
                    out += b'endstream'
                else:
                    out.append(32)
                i = end + 9
                continue
        out += word
        i = j
    return bytes(out)


def _decode_pdf_name(seg):
    out = bytearray()
    i = 0
    n = len(seg)
    while i < n:
        b = seg[i]
        if b == 35 and i + 2 < n:
            try:
                val = int(seg[i + 1:i + 3].decode('ascii'), 16)
            except Exception:
                out.append(b)
                i += 1
                continue
            if val == 0 or val in _PDF_WS or val in _PDF_DELIMS:
                out.append(ord('?'))
            else:
                out.append(val)
            i += 3
            continue
        out.append(b)
        i += 1
    return bytes(out)


def _pdf_scan_view(visible):
    out = bytearray()
    i = 0
    n = len(visible)
    while i < n:
        m = _PDF_SCAN_RUN_RE.match(visible, i)
        if m:
            out += m.group()
            i = m.end()
            continue
        b = visible[i]
        if b == 37:
            j = i
            while j < n and visible[j] not in (10, 13):
                j += 1
            seg = visible[i:j]
            if seg.startswith(b'%%EOF'):
                out += seg
            else:
                out += _blank_bytes(seg)
            i = j
            continue
        if b == 40:
            j = _skip_pdf_literal(visible, i)
            seg = visible[i:j]
            if len(seg) >= 2 and seg[-1:] == b')':
                out += b'(' + _blank_bytes(seg[1:-1]) + b')'
            else:
                out += b'(' + _blank_bytes(seg[1:])
            i = j
            continue
        if b == 60:
            if visible[i:i + 2] == b'<<':
                out += b'<<'
                i += 2
                continue
            j = _skip_pdf_hex(visible, i)
            seg = visible[i:j]
            if len(seg) >= 2 and seg[-1:] == b'>':
                out += b'<' + _blank_bytes(seg[1:-1]) + b'>'
            else:
                out += b'<' + _blank_bytes(seg[1:])
            i = j
            continue
        if b == 47:
            j = i + 1
            while j < n and visible[j] not in _PDF_WS and visible[j] not in _PDF_DELIMS:
                j += 1
            raw_name = visible[i:j]
            dec_name = _decode_pdf_name(raw_name)
            if len(dec_name) < len(raw_name):
                dec_name += b' ' * (len(raw_name) - len(dec_name))
            out += dec_name
            i = j
            continue
        out.append(b)
        i += 1
    return bytes(out)


_LINEARIZED_KEYS = (b'/L', b'/H', b'/O', b'/E', b'/N', b'/T')


def _linearized_dict_status(scan, file_size):
    m = re.search(_pdf_name_boundary(b'/Linearized'), scan[:4096])
    if not m:
        return (False, False)
    first_eof = scan.find(b'%%EOF')
    if first_eof >= 0 and m.start() > first_eof:
        return (False, False)
    left = scan.rfind(b'<<', max(0, m.start() - 2048), m.start())
    if left < 0:
        return (True, False)
    end = _pdf_dict_end(scan, left)
    if end < 0 or end <= m.start() or end - left > 16384:
        return (True, False)
    win = scan[left:end]
    if not all(_has_pdf_name(win, k) for k in _LINEARIZED_KEYS):
        return (True, False)
    lm = re.search(_pdf_name_boundary(b'/L') + rb'\s+(\d+)', win)
    if not lm:
        return (True, False)
    try:
        lval = int(lm.group(1))
    except Exception:
        return (True, False)
    return (True, lval == int(file_size))


def analyze_pdf(report, data):
    m = re.match(b'%PDF-(\\d\\.\\d)', data[:1024])
    if m:
        report.fact(tr('PDF 版本'), m.group(1).decode('ascii', 'replace'))
    else:
        report.add('warn', tr('文件头缺少 %PDF- 标识'), tr('不符合标准 PDF 开头，可能是改后缀得到的文件'))
    visible = _strip_streams(data)
    partial = len(visible) > PDF_MAX_SCAN_BYTES
    half = PDF_MAX_SCAN_BYTES // 2
    if partial:
        scan_visible = _pdf_scan_window(visible)
        report.add('info', tr('PDF 去除流数据后仍超过 ') + f'{PDF_MAX_SCAN_BYTES // (1024 * 1024)}' + tr(' MB，仅抽样扫描首尾部分'), tr('完整文件仍参与哈希计算；超大的非流数据部分未逐字节扫描'))
    else:
        scan_visible = visible
    scan = _pdf_scan_view(scan_visible)
    tail_view = data
    tail_pos = -1
    if partial:
        pos = scan.rfind(b'%%EOF')
        if pos >= 0:
            if pos < half:
                tail_view = visible
                tail_pos = pos
            elif pos > half:
                tail_view = visible
                tail_pos = len(visible) - half + (pos - (half + 1))
    else:
        visible_off = _strip_streams(data, preserve_offsets=True)
        scan_off = _pdf_scan_view(visible_off)
        pos = scan_off.rfind(b'%%EOF')
        tail_pos = pos
    eof_count = scan.count(b'%%EOF')
    xref_count = len(re.findall(rb'(?m)(?:^|[\r\n])xref[\s\r\n]', scan)) + _count_pdf_name(scan, b'/XRef')
    has_prev = _has_pdf_name(scan, b'/Prev')
    is_linearized, linearized_valid = _linearized_dict_status(scan, len(data))
    trailer_count = len(re.findall(rb'trailer\s*<<', scan)) if b'trailer' in scan else 0
    linearized_std = is_linearized and linearized_valid and eof_count <= 2 and trailer_count <= 2
    multi_save = eof_count > 1 or has_prev or trailer_count > 1
    if multi_save and not linearized_std:
        detail = tr('发现 ') + f'{eof_count}' + tr(' 个 %%EOF、') + f'{trailer_count}' + tr(' 个 trailer')
        if has_prev:
            detail += tr('、存在 /Prev 增量引用')
        detail += tr('。说明文件经过多次保存或增量修改，电子合同、票据被二次改动的常见特征；也可能只是阅读器重新保存过')
        report.add('warn', tr('PDF 存在多次保存 / 增量更新痕迹'), detail)
    elif eof_count == 1 or linearized_std:
        report.add('ok', tr('PDF 只有一次完整的保存结构（无增量更新）'))
    elif pos < 0:
        report.add('warn', tr('未找到 PDF 结束标记 %%EOF'), tr('文件可能损坏或被截断'))
    if is_linearized and (linearized_std or not multi_save):
        report.add('info', tr('PDF 经过线性化优化（适合网页快速打开）'))
    info = _extract_info(scan_visible)
    labels = {'Title': tr('标题'), 'Author': tr('作者'), 'Creator': tr('创建软件'), 'Producer': tr('生成器'), 'CreationDate': tr('创建时间'), 'ModDate': tr('修改时间'), 'Subject': tr('主题'), 'Keywords': tr('关键词')}
    for k, label in labels.items():
        v = info.get(k)
        if not v:
            continue
        if k in ('CreationDate', 'ModDate'):
            d = _pdf_date(v)
            if d:
                report.fact(label, f'{d}  ({v})')
                continue
        report.fact(label, v[:200])
    cd = _pdf_date(info.get('CreationDate', ''))
    md = _pdf_date(info.get('ModDate', ''))
    if cd and md and (md > cd):
        report.add('info', tr('PDF 修改时间晚于创建时间'), tr('创建 ') + f'{cd}' + tr(' → 修改 ') + f'{md}')
    for k in ('Creator', 'Producer'):
        v = (info.get(k) or '').lower()
        for kw in ('photoshop', '暴走', '迅捷', 'pdf编辑', 'pdf editor', 'wps', 'foxit', 'acrobat'):
            if kw in v:
                report.add('info', tr('PDF 由 ') + f'{info.get(k)}' + tr(' 生成/编辑'), tr('不同软件生成的文档结构特征不同，可与来源核对'))
                break
    js = _count_pdf_name(scan, b'/JavaScript') + _count_pdf_name(scan, b'/JS')
    if js:
        report.add('warn', tr('PDF 内含 ') + f'{js}' + tr(' 处 JavaScript 脚本'), tr('/JavaScript 或 /JS 可执行脚本，可能用于弹窗、跳转或钓鱼'))
    if _has_pdf_name(scan, b'/OpenAction'):
        report.add('warn', tr('PDF 包含打开时自动执行的动作 (OpenAction)'), tr('打开文件就会触发，正规文档少见'))
    if _has_pdf_name(scan, b'/Launch'):
        report.add('danger', tr('PDF 包含启动外部程序的指令 (/Launch)'), tr('打开后可能尝试运行本机程序，属高危动作'))
    if _has_pdf_name(scan, b'/EmbeddedFiles'):
        report.add('warn', tr('PDF 内嵌了附件 (/EmbeddedFiles)'), tr('文件里还藏着别的文件，常被用来夹带程序'))
    if _has_pdf_name(scan, b'/SubmitForm') or _has_pdf_name(scan, b'/ImportData'):
        report.add('warn', tr('PDF 包含自动提交表单 / 导入数据的动作'), tr('可能把内容发往外部地址'))
    uris = _count_pdf_name(scan, b'/URI')
    if uris:
        report.add('info', tr('PDF 内含 ') + f'{uris}' + tr(' 个超链接'))
    annots = _count_pdf_name(scan, b'/Annots')
    if annots:
        report.add('info', tr('PDF 包含注释 / 批注记录'), tr('注释可能被用来加隐藏文字或标记'))
    if _has_pdf_name(scan, b'/AcroForm'):
        report.add('info', tr('PDF 包含可填写表单 (AcroForm)'))
    if _has_pdf_name(scan, b'/XFA'):
        report.add('info', tr('PDF 包含 XFA 动态表单'))
    if _has_pdf_name(scan, b'/Encrypt'):
        report.add('info', tr('PDF 已加密'))
    sig = len(re.findall(rb'/Type\s*/Sig(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%]|$)', scan))
    if sig:
        report.add('ok', tr('PDF 包含 ') + f'{sig}' + tr(' 个数字签名'), tr('可在 PDF 阅读器里查看签名详情和有效性'))
    pages = len(re.findall(rb'/Type\s*/Page(?=[\x00\t\n\x0c\r ()<>\\[\\]{}/%]|$)', scan))
    if pages:
        report.fact(tr('页面数'), pages)
    if tail_pos != -1:
        tail_raw = tail_view[tail_pos + 5:].strip()
        if len(tail_raw) > 32:
            report.add('warn', tr('PDF 结尾标记之后还有 ') + f'{len(tail_raw)}' + tr(' 字节多余内容'), tr('可能在正常文档后面追加了数据'))
