from .i18n import tr

import re
from .model import Report
INFO_KEYS = (b'Title', b'Author', b'Creator', b'Producer', b'CreationDate', b'ModDate', b'Subject', b'Keywords')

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

def _extract_info(visible):
    info = {}
    for key in INFO_KEYS:
        pat = re.compile(b'/' + key + b'\\s*([\\(<])')
        for m in pat.finditer(visible):
            p = m.start(1)
            raw = b''
            if visible[p:p + 1] == b'(':
                raw, _ = _pdf_literal(visible, p)
            else:
                e = visible.find(b'>', p, min(len(visible), p + 1 + 131072))
                if e == -1:
                    continue
                hx = re.sub(b'\\s+', b'', visible[p + 1:e])
                if len(hx) % 2:
                    hx += b'0'
                try:
                    raw = bytes.fromhex(hx.decode('ascii'))
                except Exception:
                    continue
            val = _decode_pdf_text(raw).strip()
            keyname = key.decode('ascii')
            if val and keyname not in info:
                info[keyname] = val
                break
    return info

def _pdf_date(s):
    m = re.match('D?:?(\\d{4})(\\d{2})?(\\d{2})?(\\d{2})?(\\d{2})?(\\d{2})?', s or '')
    if not m:
        return None
    parts = [p or '00' for p in m.groups()]
    return '{}-{}-{} {}:{}:{}'.format(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])

def _strip_streams(data):
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        j = data.find(b'stream', i)
        if j < 0:
            out += data[i:]
            break
        k = j + 6
        if data[k:k + 2] == b'\r\n':
            start = k + 2
        elif data[k:k + 1] == b'\n':
            start = k + 1
        else:
            out += data[i:k]
            i = k
            continue
        end = data.find(b'endstream', start)
        if end < 0:
            out += data[i:]
            break
        out += data[i:j]
        out.append(32)
        i = end + 9
    return bytes(out)


def analyze_pdf(report, data):
    m = re.match(b'%PDF-(\\d\\.\\d)', data[:1024])
    if m:
        report.fact(tr('PDF 版本'), m.group(1).decode('ascii', 'replace'))
    else:
        report.add('warn', tr('文件头缺少 %PDF- 标识'), tr('不符合标准 PDF 开头，可能是改后缀得到的文件'))
    visible = _strip_streams(data)
    eof_count = len(re.findall(b'%%EOF', visible))
    xref_count = len(re.findall(b'(?m)(?:^|[\\r\\n])xref[\\s\\r\\n]', visible)) + len(re.findall(b'/Type\\s*/XRef', visible))
    has_prev = b'/Prev' in visible
    trailer_count = len(re.findall(b'trailer\\s*<<', visible))
    if eof_count > 1 or has_prev or trailer_count > 1:
        detail = tr('发现 ') + f'{eof_count}' + tr(' 个 %%EOF、') + f'{trailer_count}' + tr(' 个 trailer')
        if has_prev:
            detail += tr('、存在 /Prev 增量引用')
        detail += tr('。说明文件经过多次保存或增量修改，电子合同、票据被二次改动的常见特征；也可能只是阅读器重新保存过')
        report.add('warn', tr('PDF 存在多次保存 / 增量更新痕迹'), detail)
    elif eof_count == 1:
        report.add('ok', tr('PDF 只有一次完整的保存结构（无增量更新）'))
    else:
        report.add('warn', tr('未找到 PDF 结束标记 %%EOF'), tr('文件可能损坏或被截断'))
    if b'/Linearized' in visible:
        report.add('info', tr('PDF 经过线性化优化（适合网页快速打开）'))
    info = _extract_info(visible)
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
    js = len(re.findall(b'/JavaScript', visible)) + len(re.findall(b'/JS\\s*[\\(<]', visible))
    if js:
        report.add('warn', tr('PDF 内含 ') + f'{js}' + tr(' 处 JavaScript 脚本'), tr('/JavaScript 或 /JS 可执行脚本，可能用于弹窗、跳转或钓鱼'))
    if re.search(b'/OpenAction', visible):
        report.add('warn', tr('PDF 包含打开时自动执行的动作 (OpenAction)'), tr('打开文件就会触发，正规文档少见'))
    if b'/Launch' in visible:
        report.add('danger', tr('PDF 包含启动外部程序的指令 (/Launch)'), tr('打开后可能尝试运行本机程序，属高危动作'))
    if b'/EmbeddedFiles' in visible:
        report.add('warn', tr('PDF 内嵌了附件 (/EmbeddedFiles)'), tr('文件里还藏着别的文件，常被用来夹带程序'))
    if re.search(b'/SubmitForm\\s*\\(|/SubmitForm\\s*/', visible) or b'/ImportData' in visible:
        report.add('warn', tr('PDF 包含自动提交表单 / 导入数据的动作'), tr('可能把内容发往外部地址'))
    uris = len(re.findall(b'/URI\\b', visible))
    if uris:
        report.add('info', tr('PDF 内含 ') + f'{uris}' + tr(' 个超链接'))
    annots = len(re.findall(b'/Annots\\s', visible))
    if annots:
        report.add('info', tr('PDF 包含注释 / 批注记录'), tr('注释可能被用来加隐藏文字或标记'))
    if b'/AcroForm' in visible:
        report.add('info', tr('PDF 包含可填写表单 (AcroForm)'))
    if b'/XFA' in visible:
        report.add('info', tr('PDF 包含 XFA 动态表单'))
    if b'/Encrypt' in visible:
        report.add('info', tr('PDF 已加密'))
    sig = len(re.findall(b'/Type\\s*/Sig\\b', visible))
    if sig:
        report.add('ok', tr('PDF 包含 ') + f'{sig}' + tr(' 个数字签名'), tr('可在 PDF 阅读器里查看签名详情和有效性'))
    pages = len(re.findall(b'/Type\\s*/Page\\b', visible))
    if pages:
        report.fact(tr('页面数'), pages)
    pos = visible.rfind(b'%%EOF')
    if pos != -1:
        tail = visible[pos + 5:].strip()
        if len(tail) > 32:
            report.add('warn', tr('PDF 结尾标记之后还有 ') + f'{len(tail)}' + tr(' 字节多余内容'), tr('可能在正常文档后面追加了数据'))
