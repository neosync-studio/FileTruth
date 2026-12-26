from .i18n import tr

import html
import ntpath
import os
import re
import struct
from urllib.parse import urljoin, urlsplit

_LNK_CLSID = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
_HIGH_RISK_PROXIES = {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'conhost.exe', 'certutil.exe', 'bitsadmin.exe'}
_SCRIPT_EXTS = ('.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.scr')
_SHORTENERS = ('bit.ly', 't.cn', 'tinyurl.com', 'goo.gl', 'is.gd', 'ow.ly', 'rb.gy', 'cutt.ly', 's.id', 'v.gd')


def _decode_text(data):
    raw = bytes(data or b'')
    if raw.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        return raw.decode('utf-32', 'replace')
    if raw.startswith(b'\xff\xfe'):
        return raw[2:].decode('utf-16-le', 'replace')
    if raw.startswith(b'\xfe\xff'):
        return raw[2:].decode('utf-16-be', 'replace')
    if raw.startswith(b'\xef\xbb\xbf'):
        return raw[3:].decode('utf-8', 'replace')
    sample = raw[:200]
    if len(sample) >= 8 and b'\x00' in sample:
        even = sample[0::2]
        odd = sample[1::2]
        ne = max(1, len(even))
        no = max(1, len(odd))
        if odd.count(0) > no * 0.35 and even.count(0) < ne * 0.15:
            return raw.decode('utf-16-le', 'replace')
        if even.count(0) > ne * 0.35 and odd.count(0) < no * 0.15:
            return raw.decode('utf-16-be', 'replace')
    try:
        return raw.decode('utf-8')
    except Exception:
        pass
    return raw.decode('latin-1', 'replace')


def _u32(data, off):
    if off < 0 or off + 4 > len(data):
        return 0
    return struct.unpack('<I', data[off:off + 4])[0]


def _cstr(data, off, limit=4096):
    if off < 0 or off >= len(data):
        return ''
    end = data.find(b'\x00', off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode('utf-8', 'replace').strip()


def _uncstr(data, off, limit=2048):
    if off < 0 or off >= len(data):
        return ''
    end = off
    n = min(len(data), off + limit)
    while end + 1 < n and data[end:end + 2] != b'\x00\x00':
        end += 2
    return data[off:end].decode('utf-16-le', 'replace').strip('\x00 ')


def _parse_lnk(data):
    out = {'target': '', 'args': '', 'working_dir': '', 'network': '', 'icon': '', 'show': 0}
    if len(data) < 76 or data[:4] != b'\x4c\x00\x00\x00' or data[4:20] != _LNK_CLSID:
        return out
    flags = _u32(data, 20)
    out['show'] = _u32(data, 60)
    pos = 76
    try:
        if flags & 0x1:
            size = struct.unpack('<H', data[pos:pos + 2])[0]
            pos += 2 + size
        local = ''
        suffix = ''
        if flags & 0x2 and pos + 8 <= len(data):
            li = pos
            li_size = _u32(data, li)
            if li_size >= 8 and li + li_size <= len(data):
                li_header = _u32(data, li + 4)
                li_flags = _u32(data, li + 8)
                vol_off = _u32(data, li + 12)
                lb_off = _u32(data, li + 16)
                net_off = _u32(data, li + 20)
                suffix_off = _u32(data, li + 24)
                if li_header >= 0x24:
                    lb_u = _u32(data, li + 28)
                    suffix_u = _u32(data, li + 32)
                    if lb_u and li + lb_u < len(data):
                        local = _uncstr(data, li + lb_u)
                    if suffix_u and li + suffix_u < len(data):
                        suffix = _uncstr(data, li + suffix_u)
                if not local and lb_off:
                    local = _cstr(data, li + lb_off)
                if not suffix and suffix_off:
                    suffix = _cstr(data, li + suffix_off)
                if net_off and li_header >= 0x1c and li + net_off + 20 <= len(data):
                    cn = li + net_off
                    net_name_off = _u32(data, cn + 8)
                    if net_name_off and cn + net_name_off < len(data):
                        out['network'] = _cstr(data, cn + net_name_off)
            pos += li_size
        strings = []
        if pos + 2 <= len(data):
            for _ in range(5):
                if pos + 2 > len(data):
                    break
                cnt = struct.unpack('<H', data[pos:pos + 2])[0]
                pos += 2
                if flags & 0x80:
                    byte_len = cnt * 2
                    if pos + byte_len > len(data):
                        break
                    val = data[pos:pos + byte_len].decode('utf-16-le', 'replace').strip('\x00 ')
                    pos += byte_len
                else:
                    val = data[pos:pos + cnt].decode('latin-1', 'replace').strip('\x00 ')
                    pos += cnt
                strings.append(val)
        idx = 0
        if flags & 0x4:
            idx += 1
        if flags & 0x8 and idx < len(strings):
            out['target'] = strings[idx]
            idx += 1
        if flags & 0x10 and idx < len(strings):
            out['working_dir'] = strings[idx]
            idx += 1
        if flags & 0x20 and idx < len(strings):
            out['args'] = strings[idx]
            idx += 1
        if flags & 0x40 and idx < len(strings):
            out['icon'] = strings[idx]
        base = local + (('\\' + suffix.lstrip('\\')) if suffix else '')
        if base:
            out['target'] = base
        elif not out['target']:
            out['target'] = out['network']
        if out['target'].startswith('\\\\'):
            out['network'] = out['network'] or out['target']
    except Exception:
        pass
    return out


def analyze_lnk(report, data, path):
    info = _parse_lnk(data)
    target = info['target']
    args = info['args']
    net = info['network']
    if target:
        report.fact(tr('快捷方式目标'), target[:500])
    if args:
        report.fact(tr('快捷方式参数'), args[:500])
    if info['working_dir']:
        report.fact(tr('快捷方式工作目录'), info['working_dir'][:300])
    if net:
        report.fact(tr('网络路径'), net[:500])
    if not target and not net:
        report.add('warn', tr('快捷方式未解析出明确目标'), tr('可能是损坏的 .lnk、仅含 IDList 的特殊快捷方式，或结构被刻意混淆'))
        return
    low_t = target.lower()
    low_a = args.lower()
    base = ntpath.basename(low_t.replace('/', '\\').strip('"\''))
    danger_reasons = []
    warn_reasons = []
    if base in _HIGH_RISK_PROXIES:
        danger_reasons.append(tr('目标是命令解释器/脚本宿主/系统代理程序: ') + target)
    risky_exts = ('.exe', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.scr', '.msi', '.lnk')
    if low_a:
        if re.search(r'(-enc|encodedcommand|frombase64string|-w\s+hidden|windowstyle\s+hidden)', low_a):
            danger_reasons.append(tr('参数包含隐藏窗口或编码命令特征'))
        if re.search(r'(https?://|ftp://|\\\\[^\\\s]+)', low_a):
            warn_reasons.append(tr('参数包含网络地址'))
        if re.search(r'(powershell|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|javascript:|vbscript:)', low_a):
            danger_reasons.append(tr('参数调用高风险脚本/代理'))
    if low_t.startswith('\\\\') or net:
        warn_reasons.append(tr('目标位于网络共享路径 (UNC)'))
    if re.search(r'(\\appdata\\|\\temp\\|\\users\\public\\|/tmp/|%temp%|%appdata%)', low_t + ' ' + low_a):
        warn_reasons.append(tr('目标位于临时/用户公共目录，常被恶意快捷方式利用'))
    if any(low_t.endswith(e) for e in risky_exts) and base not in _HIGH_RISK_PROXIES:
        report.add('info', tr('快捷方式指向可执行文件'), target[:300])
    if danger_reasons:
        report.add('danger', tr('快捷方式指向高风险命令或脚本'), tr('；').join(danger_reasons))
    elif warn_reasons:
        report.add('warn', tr('快捷方式存在可疑特征'), tr('；').join(warn_reasons))
    else:
        report.add('info', tr('快捷方式目标结构正常'), tr('如非本人创建，点击前请核对目标程序是否为可信软件'))


def _strip_matching_quotes(v):
    v = (v or '').strip()
    while len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        v = v[1:-1].strip()
    return v


def analyze_url(report, data, path):
    text = _decode_text(data)
    vals = {}
    section = ''
    for line in text.splitlines()[:200]:
        s = line.strip()
        if not s or s.startswith(';') or s.startswith('#'):
            continue
        if s.startswith('[') and s.endswith(']'):
            section = s.lower()
            continue
        if section == '[internetshortcut]' and '=' in s:
            k, v = s.split('=', 1)
            vals[k.strip().lower()] = v.strip()
    for k in list(vals.keys()):
        vals[k] = _strip_matching_quotes(vals[k])
    url = vals.get('url', '')
    if not url:
        report.add('warn', tr('Internet 快捷方式缺少 URL 字段'), tr('可能是伪造或损坏的 .url 文件'))
        return
    report.fact(tr('快捷方式 URL'), url[:500])
    if vals.get('iconfile'):
        report.fact(tr('图标文件'), vals['iconfile'][:300])
        if vals['iconfile'].lower().startswith(('http://', 'https://', '\\\\')):
            report.add('warn', tr('快捷方式图标指向远程地址'), vals['iconfile'][:200])
    low = url.lower()
    danger = []
    warn = []
    if re.match(r'^(javascript|vbscript|ms-msdt|search-ms|mshta|shell|cmd|powershell):', low):
        danger.append(tr('使用了会执行本地脚本或系统协议的危险协议'))
    if low.startswith('file:'):
        warn.append(tr('指向本地文件路径'))
    if re.match(r'^[a-z]+://', low) and not (low.startswith('http://') or low.startswith('https://')):
        if not any(x in low for x in ('javascript:', 'vbscript:', 'ms-msdt:', 'search-ms:', 'mshta:', 'shell:', 'cmd:', 'powershell:', 'file:')):
            warn.append(tr('非常规 URL 协议'))
    if low.startswith(('http://', 'https://')):
        try:
            from urllib.parse import urlparse
            p = urlparse(url)
            host = (p.hostname or '').lower()
            if '@' in p.netloc:
                warn.append(tr('URL 使用 @ 隐藏真实主机'))
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
                warn.append(tr('URL 直接使用 IP 地址而非域名'))
            if 'xn--' in host:
                warn.append(tr('URL 含 Punycode 域名，可能是仿冒域名'))
            if any(host == d or host.endswith('.' + d) for d in _SHORTENERS):
                warn.append(tr('URL 使用短链接，真实去向被隐藏'))
            if re.search(r'\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|msi|lnk)(?:$|[?#])', p.path.lower()):
                danger.append(tr('下载地址指向可执行文件或脚本'))
            if re.search(r'\.(zip|rar|7z|iso|img)(?:$|[?#])', p.path.lower()):
                warn.append(tr('下载地址指向压缩包或镜像文件'))
        except Exception:
            pass
    if danger:
        report.add('danger', tr('快捷方式 URL 指向高风险地址'), tr('；').join(danger) + '  ' + url[:200])
    elif warn:
        report.add('warn', tr('快捷方式 URL 存在可疑特征'), tr('；').join(warn) + '  ' + url[:200])
    else:
        report.add('info', tr('普通外部网页快捷方式'), tr('点击前请确认域名可信；.url 快捷方式可能被用于钓鱼或下载'))


def analyze_reg(report, data, path):
    text = _decode_text(data)
    head = text.lstrip()[:80]
    if not (head.startswith('Windows Registry Editor Version 5.00') or head.startswith('REGEDIT4') or '[' in head):
        report.add('warn', tr('.reg 文件头不规范'), tr('不是常见的 Windows 注册表导入格式'))
    low = text.lower()
    danger = []
    warn = []
    if re.search(r'\\(run|runonce|runservices|runservicesonce)(\\|\])', low):
        if re.search(r'(powershell|cmd(\.exe)?|wscript|mshta|rundll32|regsvr32|javascript|vbscript|https?://)', low):
            danger.append(tr('在自启动注册表项中写入命令或外链'))
        else:
            warn.append(tr('写入 Run/RunOnce 自启动项'))
    if re.search(r'(disableantispyware|disablerealtimemonitoring|disablebehaviormonitoring|enablelua\s*=\s*dword:00000000|disableregistrytools|consentpromptbehavioradmin\s*=\s*dword:00000000)', low):
        danger.append(tr('包含关闭安全防护/UAC 的注册表项'))
    if re.search(r'(powershell.{0,60}(-enc|hidden|bypass)|mshta\s|regsvr32.{0,40}scrobj|javascript:|vbscript:)', low):
        danger.append(tr('包含无文件脚本执行或隐藏执行特征'))
    if re.search(r'https?://', low):
        warn.append(tr('包含外部链接'))
    if re.search(r'[a-z0-9+/]{100,}={0,2}', text):
        warn.append(tr('包含较长 Base64 编码串'))
    if '[' in text:
        report.fact(tr('注册表项数量'), len(re.findall(r'^\[[^\]]+\]', text, re.M)))
    if danger:
        report.add('danger', tr('注册表脚本包含高风险修改'), tr('；').join(danger) + tr('。导入 .reg 会直接修改系统设置，除非完全确认来源，否则不要双击或导入'))
    elif warn:
        report.add('warn', tr('注册表脚本存在可疑项'), tr('；').join(warn) + tr('。导入前请用文本编辑器核对'))
    else:
        report.add('info', tr('注册表脚本结构可识别'), tr('未发现明显自启动或关闭防护项，但导入 .reg 仍会修改系统设置'))


def _script_findings(text, ext):
    low = text.lower()
    info = {'urls': [], 'base64_max': 0, 'features': []}
    urls = re.findall(r'https?://[^\s\'"<>)]+', text, re.I)
    seen = []
    for u in urls:
        if u not in seen:
            seen.append(u)
    info['urls'] = seen[:8]
    blobs = re.findall(r'[A-Za-z0-9+/]{80,}={0,2}', text)
    if blobs:
        info['base64_max'] = max(len(b) for b in blobs)
    feats = []
    patterns = (
        (r'(-encodedcommand|-enc\b|frombase64string|base64)', '编码命令/Base64 解码'),
        (r'(invoke-expression|\biex\b|eval\s*\(|execute\s*\()', '动态执行表达式 (eval/iex)'),
        (r'(wscript\.shell|activexobject|shell\.application)', '调用系统 Shell/ActiveX 对象'),
        (r'(downloadstring|downloadfile|invoke-webrequest|start-bitstransfer|curl\s|wget\s)', '下载远程内容'),
        (r'(mshta|regsvr32|certutil|bitsadmin|rundll32)', '滥用系统代理程序'),
        (r'(-w(indowstyle)?\s+hidden|hidden\s+-|bypass)', '隐藏窗口/绕过执行策略'),
        (r'(chr\s*\(|unescape\s*\(|string\.fromcharcode|%comspec%|cmd(\.exe)?\s*/c)', '字符串混淆或命令拼接'),
        (r'(\\\\[a-z0-9_.-]+\\[a-z0-9_$.-]+)', 'UNC 网络路径'),
    )
    for pat, name in patterns:
        if re.search(pat, low):
            feats.append(name)
    info['features'] = feats
    return info


def analyze_script(report, data, path, is_hta=False):
    text = _decode_text(data)
    ext = report.ext
    info = _script_findings(text, ext)
    if info['urls']:
        report.fact(tr('脚本外链数量'), len(info['urls']))
        report.fact(tr('脚本外链示例'), '  '.join(info['urls'][:3]))
    if info['base64_max']:
        report.fact(tr('最长 Base64 串长度'), info['base64_max'])
    if info['features']:
        report.fact(tr('脚本敏感特征'), tr('、').join(tr(x) for x in info['features'][:8]))
    if is_hta:
        report.add('warn', tr('HTML 应用程序 (.hta) 可执行脚本'), tr('.hta 通过 mshta 运行，拥有比普通网页更高的本机权限，常被钓鱼附件利用'))
    danger = []
    warn = []
    exec_like = any(k in info['features'] for k in ('编码命令/Base64 解码', '动态执行表达式 (eval/iex)', '调用系统 Shell/ActiveX 对象', '下载远程内容', '滥用系统代理程序'))
    if ('编码命令/Base64 解码' in info['features'] or '动态执行表达式 (eval/iex)' in info['features']) and (exec_like and (info['urls'] or info['base64_max'] >= 80 or '下载远程内容' in info['features'])):
        danger.append(tr('脚本同时具备混淆/编码与动态执行或下载特征'))
    if info['urls']:
        warn.append(tr('脚本包含外部链接'))
    if info['base64_max'] >= 80:
        warn.append(tr('脚本包含较长 Base64 串'))
    if info['features']:
        warn.append(tr('敏感调用: ') + tr('、').join(tr(x) for x in info['features'][:6]))
    if ext in ('.scr',):
        warn.append(tr('.scr 是可执行屏幕保护程序后缀'))
    if danger:
        report.add('danger', tr('脚本疑似具备恶意下载/执行特征'), tr('；').join(danger) + tr('。不要直接双击运行，先用文本编辑器核对内容'))
    elif warn:
        report.add('warn', tr('脚本文件需要谨慎打开'), tr('；').join(warn) + tr('。这类文件会被 Windows 脚本宿主直接执行，切勿运行来源不明的脚本'))
    else:
        report.add('warn', tr('可执行脚本文件'), tr('扩展名 ') + f'{ext}' + tr(' 会被系统脚本宿主执行；即使内容看起来简单，也应确认来源后再打开'))


_HTML_ATTR_RE = re.compile(r'([A-Za-z_:][-A-Za-z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'<>`]+)))?')


def _html_parse_tag(text, start):
    n = len(text)
    i = start + 1
    j = i
    while j < n and (text[j].isalnum() or text[j] in ':-_'):
        j += 1
    name = text[i:j].lower()
    attrs = {}
    k = j
    while k < n:
        while k < n and text[k] in ' \t\r\n\f/':
            k += 1
        if k >= n or text[k] == '>':
            break
        m = _HTML_ATTR_RE.match(text, k)
        if not m:
            k += 1
            continue
        aname = m.group(1).lower()
        if m.group(2) is not None:
            aval = m.group(2)
        elif m.group(3) is not None:
            aval = m.group(3)
        elif m.group(4) is not None:
            aval = m.group(4)
        else:
            aval = None
        if aname not in attrs:
            attrs[aname] = aval
        k = m.end()
        if m.start() == m.end():
            k += 1
    end = text.find('>', k)
    if end < 0:
        end = n
    return name, attrs, end + 1


def _html_is_external_url(val, base_href=''):
    raw = html.unescape(val or '').strip()
    v = re.sub(r'[\x00-\x20]+', '', raw).lower()
    if not v or v.startswith('#'):
        return False
    if v.startswith('http://') or v.startswith('https://') or v.startswith('//'):
        return True
    if re.match(r'^[a-z][a-z0-9+.-]*:', v):
        return False
    base = re.sub(r'[\x00-\x20]+', '', html.unescape(base_href or '').strip())
    if not base:
        return False
    if base.lower().startswith('//'):
        base = 'https:' + base
    if not re.match(r'^https?://', base, re.I):
        return False
    try:
        resolved = urlsplit(urljoin(base, raw))
        return resolved.scheme.lower() in ('http', 'https') and bool(resolved.netloc)
    except Exception:
        return False


def _html_is_script_scheme(val):
    v = html.unescape(val or '')
    v = re.sub(r'[\x00-\x20]+', '', v).lower()
    return v.startswith('javascript:') or v.startswith('vbscript:')


_HTML_RAW_TEXT_TAGS = {'script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'plaintext'}


def _html_tag_end(text, start):
    quote = ''
    i = start + 1
    n = len(text)
    while i < n:
        c = text[i]
        if quote:
            if c == quote:
                quote = ''
        elif c in ('"', "'"):
            quote = c
        elif c == '>':
            return i + 1
        i += 1
    return n


def _html_raw_text_close(text, start, name):
    pattern = re.compile(r'</' + re.escape(name) + r'(?=[\s/>])', re.I)
    m = pattern.search(text, start)
    if not m:
        return -1, len(text)
    return m.start(), _html_tag_end(text, m.start())


def _html_comment_end(text, start):
    n = len(text)
    if start < n and text[start] == '>':
        return start + 1
    if text.startswith('->', start):
        return start + 2
    regular = text.find('-->', start)
    bang = text.find('--!>', start)
    if regular < 0 and bang < 0:
        return -1
    if bang < 0 or (regular >= 0 and regular < bang):
        return regular + 3
    return bang + 4


def _strip_html_comments(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        lt = text.find('<', i)
        if lt < 0:
            out.append(text[i:])
            break
        if lt > i:
            out.append(text[i:lt])
        if text.startswith('<!--', lt):
            out.append(' ')
            end = _html_comment_end(text, lt + 4)
            if end < 0:
                break
            i = end
            continue
        end = _html_tag_end(text, lt)
        chunk = text[lt:end]
        out.append(chunk)
        m = re.match(r'<([A-Za-z][A-Za-z0-9:_-]*)', chunk)
        if m and not chunk.startswith('</'):
            name = m.group(1).lower()
            if name in _HTML_RAW_TEXT_TAGS:
                if name == 'plaintext':
                    out.append(text[end:])
                    break
                close_start, close_end = _html_raw_text_close(text, end, name)
                if close_start >= 0:
                    out.append(text[end:close_end])
                    i = close_end
                else:
                    out.append(text[end:])
                    break
                continue
        i = end
    return ''.join(out)


def _html_first_base_href(text):
    n = len(text)
    i = 0
    while i < n:
        lt = text.find('<', i)
        if lt < 0:
            return ''
        if lt + 1 < n and text[lt + 1].isalpha():
            name, attrs, tag_end = _html_parse_tag(text, lt)
            if name == 'base' and attrs.get('href'):
                return attrs.get('href') or ''
            if name in _HTML_RAW_TEXT_TAGS:
                if name == 'plaintext':
                    return ''
                close_start, close_end = _html_raw_text_close(text, tag_end, name)
                if close_start < 0:
                    return ''
                i = close_end
                continue
        i = lt + 1
    return ''


def _html_scan_flags(clean, depth=0, base_href=''):
    flags = {'has_script': False, 'has_event': False, 'has_iframe': False,
             'external_form': False, 'meta_refresh': False, 'dynamic': False,
             'script_scheme': False}
    i = 0
    n = len(clean)
    while i < n:
        lt = clean.find('<', i)
        if lt < 0:
            break
        if not lt + 1 < n:
            break
        nxt = clean[lt + 1]
        if nxt in ('!', '?') or clean.startswith('</', lt):
            gt = clean.find('>', lt + 1)
            i = n if gt < 0 else gt + 1
            continue
        if not nxt.isalpha():
            i = lt + 1
            continue
        name, attrs, tag_end = _html_parse_tag(clean, lt)
        if name == 'script':
            flags['has_script'] = True
            close_start, close_end = _html_raw_text_close(clean, tag_end, name)
            if close_start < 0:
                close_start = n
            script_body = clean[tag_end:close_start].lower()
            if re.search(r'(eval\s*\(|atob\s*\(|unescape\s*\(|document\.write\s*\()', script_body):
                flags['dynamic'] = True
            i = close_end
            continue
        if name == 'style':
            _, close_end = _html_raw_text_close(clean, tag_end, name)
            i = close_end
            continue
        if name == 'iframe':
            flags['has_iframe'] = True
        if name == 'meta':
            he = (attrs.get('http-equiv') or '').strip().lower()
            if he == 'refresh':
                flags['meta_refresh'] = True
        for aname, aval in attrs.items():
            if aname.startswith('on') and len(aname) > 2 and aval is not None:
                flags['has_event'] = True
                if re.search(r'(eval\s*\(|atob\s*\(|unescape\s*\(|document\.write\s*\()', (aval or '').lower()):
                    flags['dynamic'] = True
            if aname in ('href', 'src', 'action', 'formaction', 'xlink:href', 'data') and aval is not None:
                if _html_is_script_scheme(aval):
                    flags['script_scheme'] = True
            if aname in ('action', 'formaction') and aval is not None:
                if _html_is_external_url(aval, base_href):
                    flags['external_form'] = True
            if aname == 'srcdoc' and aval and depth < 3:
                sub_clean = _strip_html_comments(html.unescape(aval))
                sub = _html_scan_flags(sub_clean, depth + 1, _html_first_base_href(sub_clean))
                for key, val in sub.items():
                    if val:
                        flags[key] = True
        if name in _HTML_RAW_TEXT_TAGS:
            if name == 'plaintext':
                break
            _, close_end = _html_raw_text_close(clean, tag_end, name)
            i = close_end
            continue
        i = tag_end
    return flags


def analyze_html(report, data, path):
    text = _decode_text(data)
    clean = _strip_html_comments(text)
    low = clean.lower()
    issues = []
    danger = []
    flags = _html_scan_flags(clean, base_href=_html_first_base_href(clean))
    has_script = flags['has_script']
    has_event = flags['has_event']
    has_iframe = flags['has_iframe']
    external_form = flags['external_form']
    meta_refresh = flags['meta_refresh']
    dynamic = flags['dynamic']
    script_scheme = flags['script_scheme']
    if has_script:
        issues.append(tr('包含 <script> 脚本'))
    if has_event:
        issues.append(tr('包含内联事件处理器 (on...=)'))
    if has_iframe:
        issues.append(tr('包含 iframe 嵌入框架'))
    if dynamic:
        issues.append(tr('包含动态解码/写入脚本'))
    if external_form:
        danger.append(tr('表单把内容提交到外部地址'))
    if script_scheme:
        danger.append(tr('链接或表单动作使用 javascript:/vbscript: 伪协议'))
    if meta_refresh:
        issues.append(tr('包含自动跳转 (meta refresh)'))
    urls = re.findall(r'https?://[^\s\'"<>]+', clean, re.I)
    if urls:
        report.fact(tr('网页外链数量'), len(set(urls)))
        report.fact(tr('网页外链示例'), '  '.join(list(dict.fromkeys(urls))[:3]))
    if danger:
        report.add('danger', tr('网页文件包含高风险表单提交'), tr('；').join(danger) + tr('。可能伪装成登录页收集账号密码'))
    elif issues:
        report.add('warn', tr('网页文件包含脚本或跳转特征'), tr('；').join(issues[:6]) + tr('。若是陌生人发来的“订单/发票/通知.html”，请勿在其中输入账号密码或授权'))
    else:
        report.add('info', tr('网页文件结构简单'), tr('未发现脚本、表单外发或自动跳转；但仍需确认来源'))

def _iso_parse(data, max_entries=300):
    names = []
    if len(data) < 32768 + 2048 or data[32769:32774] != b'CD001':
        return None
    pvd = data[32768:32768 + 2048]
    if len(pvd) < 190 or pvd[0] != 1:
        return names
    root = pvd[156:156 + 34]
    if len(root) < 34 or root[0] < 34:
        return names

    def extent_len(rec):
        lba = struct.unpack('<I', rec[2:6])[0]
        length = struct.unpack('<I', rec[10:14])[0]
        return lba * 2048, length

    seen_dirs = set()
    queue = [(root, 0)]
    visited = 0
    while queue and visited < max_entries:
        rec0, depth = queue.pop(0)
        start, length = extent_len(rec0)
        if depth > 4 or start + length > len(data) or length > 4 * 1024 * 1024:
            continue
        if (start, length) in seen_dirs:
            continue
        seen_dirs.add((start, length))
        pos = start
        end = min(len(data), start + length)
        while pos + 34 <= end and visited < max_entries:
            rl = data[pos]
            if rl == 0:
                pos = ((pos // 2048) + 1) * 2048
                continue
            if rl < 34 or pos + rl > end:
                break
            rec = data[pos:pos + rl]
            nlen = rec[32]
            flags = rec[25]
            name_raw = rec[33:33 + nlen]
            visited += 1
            if nlen == 1 and name_raw in (b'\x00', b'\x01'):
                name = '.' if name_raw == b'\x00' else '..'
            else:
                name = name_raw.decode('latin-1', 'replace').split(';')[0]
            if name not in ('.', '..'):
                names.append(name)
                if flags & 0x02 and depth < 4:
                    queue.append((rec, depth + 1))
            pos += rl
    return names


def _ext_in_name(name):
    base = os.path.basename(name).lower()
    return os.path.splitext(base)[1]


def analyze_diskimage(report, data, path, ext):
    names = None
    try:
        names = _iso_parse(data, max_entries=300)
    except Exception:
        names = None
    if names is not None:
        report.fact(tr('光盘映像标准'), 'ISO 9660')
        report.fact(tr('镜像内文件数'), len(names))
        risky = [n for n in names if _ext_in_name(n) in _SCRIPT_EXTS + ('.exe', '.com', '.pif', '.cpl', '.msi', '.lnk', '.url', '.reg', '.iso', '.img')]
        if risky:
            report.fact(tr('镜像内可执行/脚本文件'), '、'.join(risky[:10]) + (tr(' 等') if len(risky) > 10 else ''))
            report.add('warn', tr('光盘镜像内含可执行或脚本文件'), tr('共 ') + f'{len(risky)}' + tr(' 个：') + '、'.join(risky[:8]) + tr('。镜像文件常被用来绕过“此文件来自网络”的下载标记，打开后仍会自动获得较高信任'))
        else:
            report.add('warn', tr('光盘镜像文件可能绕过下载安全标记'), tr('ISO/IMG 容器本身通常不带 Zone.Identifier 下载标记，里面的文件可能被系统当作本地文件；请确认来源'))
    else:
        report.add('warn', tr('磁盘/镜像文件类型'), tr('扩展名 ') + f'{ext}' + tr(' 属于容器类文件，可能内含可执行程序或脚本，且可能绕过下载安全标记'))
        mz = data[:2048].find(b'MZ')
        if mz != -1:
            report.add('info', tr('镜像开头附近发现 MZ 可执行特征'), tr('偏移 ') + str(mz) + tr(' 字节'))
