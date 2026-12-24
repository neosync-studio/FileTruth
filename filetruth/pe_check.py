from .i18n import tr

import array
import base64
import datetime
import json
import os
import struct
import subprocess
from collections import Counter
from .model import Report
MACHINE = {332: tr('x86 (32 位)'), 34404: tr('x64 (64 位)'), 43620: 'ARM64', 448: 'ARM', 452: 'ARMv7', 512: 'IA64'}
SUBSYSTEM = {1: tr('驱动 (Native)'), 2: tr('Windows GUI 程序'), 3: tr('Windows 控制台程序'), 7: tr('POSIX 控制台'), 9: 'Windows CE', 10: tr('EFI 应用'), 11: tr('EFI 启动驱动'), 12: tr('EFI 运行时驱动'), 16: tr('Windows 启动应用')}
SUSPECT_SECTIONS = {'upx0', 'upx1', 'upx2', 'upx!', '.upx0', '.upx1', 'themida', '.themida', 'vmp0', 'vmp1', 'vmp2', '.vmp0', '.vmp1', '.vmp2', '.aspack', 'aspack', '.adata', 'petite', 'pec2', '.packed', 'nsp0', 'nsp1', 'enigma1', 'enigma2', '.mpress1', '.mpress2', '.y0da', '.ccg', 'mpress1', 'mpress2'}

def _entropy(b):
    if not b:
        return 0.0
    cnt = Counter(b)
    n = len(b)
    e = 0.0
    import math
    for c in cnt.values():
        p = c / n
        e -= p * math.log2(p)
    return e

def _cstr(data, off, limit=260):
    if off <= 0 or off >= len(data):
        return ''
    end = data.find(b'\x00', off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode('utf-8', 'replace')

def _pe_checksum(data, ck_off):
    total = 0
    n = len(data)
    i = 0
    while i + 1 < n:
        if i == ck_off or i == ck_off + 2:
            i += 2
            continue
        total += data[i] | (data[i + 1] << 8)
        i += 2
    if i < n:
        total += data[i]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF

def _authenticode(path):
    script = '\n[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n$ErrorActionPreference = \'SilentlyContinue\'\n$p = $env:FT_TARGET\n$s = Get-AuthenticodeSignature -LiteralPath $p\nif ($null -eq $s) { Write-Output \'{"status":"Unavailable"}\'; exit 0 }\n$c = $s.SignerCertificate\n$t = $s.TimeStamperCertificate\n$subj = \'\'; $iss = \'\'; $nb = \'\'; $na = \'\'; $tp = \'\'\nif ($c) {\n  $subj = [string]$c.Subject\n  $iss = [string]$c.Issuer\n  $nb = $c.NotBefore.ToString(\'yyyy-MM-dd\')\n  $na = $c.NotAfter.ToString(\'yyyy-MM-dd\')\n  $tp = [string]$c.Thumbprint\n}\n$o = [ordered]@{\n  status = [string]$s.Status\n  message = [string]$s.StatusMessage\n  subject = $subj\n  issuer = $iss\n  not_before = $nb\n  not_after = $na\n  thumbprint = $tp\n  timestamped = [bool]$t\n}\n$o | ConvertTo-Json -Compress\n'
    enc = base64.b64encode(script.encode('utf-16le')).decode('ascii')
    env = os.environ.copy()
    env['FT_TARGET'] = path
    for exe in ('pwsh.exe', 'powershell.exe'):
        try:
            cp = subprocess.run([exe, '-NoProfile', '-NonInteractive', '-EncodedCommand', enc], capture_output=True, timeout=30, env=env)
        except Exception:
            continue
        out = cp.stdout.decode('utf-8', 'replace').strip()
        if not out:
            continue
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith('{'):
                try:
                    data = json.loads(line)
                except Exception:
                    continue
                if data.get('status') and data.get('status') != 'Unavailable':
                    return data
    return None

def _report_signature(report, path):
    sig = _authenticode(path)
    if sig is None:
        report.add('info', tr('未能获取数字签名信息'), tr('系统签名检查接口不可用'))
        return
    status = sig.get('status') or ''
    subject = sig.get('subject') or ''
    issuer = sig.get('issuer') or ''
    nb = sig.get('not_before') or ''
    na = sig.get('not_after') or ''
    if status == 'NotSigned':
        report.add('info', tr('文件没有数字签名'), tr('无法验证发布者；个人工具、绿色版软件常见，但不代表一定有害'))
        return
    if status == 'Valid':
        report.add('ok', tr('数字签名有效（文件自签名后未被改动）'), tr('签名者: ') + f'{subject}' + tr('\n颁发机构: ') + f'{issuer}' + tr('\n证书有效期: ') + f'{nb}' + ' ~ ' + f'{na}' + tr('\n时间戳: ') + f"{(tr('有') if sig.get('timestamped') else tr('无'))}")
        report.fact(tr('数字签名'), tr('有效'))
        report.fact(tr('签名者'), subject)
        report.fact(tr('颁发机构'), issuer)
    elif status == 'HashMismatch':
        report.add('danger', tr('数字签名与文件内容不匹配（签名后被修改过）'), tr('签名证书: ') + f"{subject or tr('未知')}" + tr('；文件内容已不是签名时的内容'))
    elif status == 'NotTrusted':
        report.add('warn', tr('文件有数字签名，但证书不受系统信任'), tr('证书: ') + f'{subject}' + tr('；签发者: ') + f'{issuer}')
    elif status == 'NotSupportedFileFormat':
        pass
    elif status in ('UnknownError', 'NotSignedError'):
        report.add('warn', tr('数字签名校验失败'), sig.get('message') or status)
    else:
        report.add('info', tr('数字签名状态: ') + f'{status}', sig.get('message') or '')

def analyze_pe(report, data, path):
    if len(data) < 64 or data[:2] != b'MZ':
        report.add('danger', tr('缺少 MZ 文件头，不是有效的 Windows 可执行文件'))
        return
    e_lfanew = struct.unpack_from('<I', data, 60)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        report.add('danger', tr('PE 头缺失或损坏'), tr('e_lfanew 指向 0x') + f'{e_lfanew:X}' + tr('，未找到 PE 签名'))
        return
    coff = e_lfanew + 4
    machine, nsec, tstamp, sym_ptr, nsym, opt_size, chars = struct.unpack_from('<HHIIIHH', data, coff)
    opt = coff + 20
    if opt + 2 > len(data):
        report.add('danger', tr('PE 头缺失或损坏'), tr('可选头缺失，文件可能被截断或损坏'))
        return
    magic = struct.unpack_from('<H', data, opt)[0]
    is64 = magic == 523
    if magic not in (267, 523):
        report.add('danger', tr('PE 可选头魔数异常'), f'0x{magic:X}')
        return
    min_opt = 112 if is64 else 96
    if opt_size < min_opt or opt + min_opt > len(data):
        report.add('danger', tr('PE 头缺失或损坏'), tr('可选头被截断：声明 ') + f'{opt_size}' + tr(' 字节，实际可用 ') + f'{len(data) - opt}' + tr(' 字节'))
        return
    entry = struct.unpack_from('<I', data, opt + 16)[0]
    image_base = struct.unpack_from('<Q' if is64 else '<I', data, opt + (24 if is64 else 28))[0]
    size_of_image, size_of_headers = struct.unpack_from('<II', data, opt + 56)
    checksum_stored = struct.unpack_from('<I', data, opt + 64)[0]
    subsystem, dllchars = struct.unpack_from('<HH', data, opt + 68)
    nrva = struct.unpack_from('<I', data, opt + (108 if is64 else 92))[0]
    dd = opt + (112 if is64 else 96)
    nrva = min(nrva, 16)
    if dd + nrva * 8 > len(data):
        nrva = max(0, (len(data) - dd) // 8)

    def dir_entry(i):
        if i < nrva:
            return struct.unpack_from('<II', data, dd + i * 8)
        return (0, 0)
    report.fact(tr('架构'), MACHINE.get(machine, tr('未知 (0x') + f'{machine:X}' + ')'))
    report.fact(tr('类型'), tr('DLL 动态库') if chars & 8192 else tr('EXE 可执行程序'))
    if chars & 2:
        report.fact(tr('文件特性'), tr('可执行镜像'))
    if tstamp:
        try:
            ts = datetime.datetime.fromtimestamp(tstamp, datetime.timezone.utc)
            report.fact(tr('编译时间戳'), ts.strftime('%Y-%m-%d %H:%M:%S UTC'))
            now = datetime.datetime.now(datetime.timezone.utc)
            if ts > now + datetime.timedelta(days=1):
                report.add('info', tr('PE 编译时间戳位于未来'), f"{ts.strftime('%Y-%m-%d %H:%M:%S UTC')}" + tr('，部分新版编译器用哈希值代替时间戳（确定性构建），属正常；也可能是时间戳被改写'))
        except Exception:
            pass
    else:
        report.add('info', tr('PE 编译时间戳为 0'), tr('可能被刻意抹掉，或为确定性构建'))
    report.fact(tr('子系统'), SUBSYSTEM.get(subsystem, str(subsystem)))
    report.fact(tr('入口点 RVA'), f'0x{entry:X}')
    report.fact(tr('镜像基址'), f'0x{image_base:X}')
    sec_off = opt + opt_size
    sections = []
    for i in range(min(nsec, 96)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].split(b'\x00')[0]
        name = raw_name.decode('latin-1', 'replace')
        vsize, vaddr, rsize, rptr = struct.unpack_from('<IIII', data, off + 8)
        schars = struct.unpack_from('<I', data, off + 36)[0]
        sections.append({'name': name, 'vsize': vsize, 'vaddr': vaddr, 'rsize': rsize, 'rptr': rptr, 'chars': schars})
    if not sections:
        report.add('warn', tr('PE 文件没有任何节区'), tr('文件结构异常'))

    def rva_to_off(rva):
        for s in sections:
            sz = max(s['vsize'], s['rsize'])
            if s['vaddr'] <= rva < s['vaddr'] + sz:
                delta = rva - s['vaddr']
                if delta < s['rsize']:
                    return s['rptr'] + delta
        if rva < size_of_headers:
            return rva
        return None
    in_section = False
    for s in sections:
        if s['vaddr'] <= entry < s['vaddr'] + max(s['vsize'], s['rsize']):
            in_section = True
            break
    if sections and (not in_section):
        report.add('warn', tr('入口点不在任何节区内'), tr('入口点 RVA 0x') + f'{entry:X}' + tr('，疑似加壳或畸形文件'))
    cert_off, cert_size = dir_entry(4)
    max_raw_end = 0
    data_partial = int(getattr(report, 'size', len(data)) or len(data)) > len(data)
    for s in sections:
        start = s['rptr']
        end = start + s['rsize']
        nm_trunc = s['name'] or tr('(无名)')
        if not data_partial and s['rsize'] > 0 and end > len(data) and (start >= len(data) or end - len(data) > 8):
            avail = max(0, len(data) - start) if start < len(data) else 0
            report.add('warn', tr('PE 节区 ') + f'{nm_trunc}' + tr(' 数据被截断'),
                       tr('声明大小 ') + f"{s['rsize']:,}" + tr('，实际可用 ') + f'{avail:,}' + tr(' 字节，文件可能被截断或节区表被篡改'))
        if 0 < start < len(data):
            chunk = data[start:min(end, len(data))]
            ent = _entropy(chunk) if len(chunk) >= 512 else 0.0
            flags = []
            if s['chars'] & 536870912:
                flags.append(tr('可执行'))
            if s['chars'] & 2147483648:
                flags.append(tr('可写'))
            if s['chars'] & 1073741824:
                flags.append(tr('可读'))
            if s['chars'] & 64:
                flags.append(tr('已初始化数据'))
            if s['chars'] & 128:
                flags.append(tr('未初始化数据'))
            nm = s['name'] or tr('(无名)')
            report.fact(tr('节区 ') + f'{nm}', tr('大小 ') + f"{s['rsize']:,}" + tr('  熵 ') + f'{ent:.2f}' + tr('  权限 ') + f"{'/'.join(flags) or tr('无')}")
            if s['chars'] & 2147483648 and s['chars'] & 536870912:
                report.add('warn', tr('节区 ') + f'{nm}' + tr(' 同时可写且可执行'), tr('正常程序很少这样配置，常见于加壳或注入型程序'))
            if ent > 7.2 and s['rsize'] > 4096:
                report.add('warn', tr('节区 ') + f'{nm}' + tr(' 熵值高达 ') + f'{ent:.2f}', tr('内容接近随机，疑似加壳 / 加密 / 压缩'))
            lname = s['name'].lower().strip()
            if lname in SUSPECT_SECTIONS or 'upx' in lname:
                report.add('warn', tr('节区名 ') + f"{s['name']}" + tr(' 疑似加壳工具特征'), tr('UPX / Themida / VMProtect 等壳常见的节区命名'))
            max_raw_end = max(max_raw_end, end)
        else:
            max_raw_end = max(max_raw_end, s['rptr'] + s['rsize'])
    cert_end = None
    if cert_off and cert_size and cert_off + cert_size <= len(data):
        cert_end = cert_off + cert_size
    overlay_limit = cert_off if (cert_end is not None and max_raw_end <= cert_off) else len(data)
    if max_raw_end and max_raw_end < overlay_limit:
        overlay = data[max_raw_end:overlay_limit]
        if overlay.strip(b'\x00'):
            head = overlay[:4]
            if head[:2] == b'MZ' or head[:4] == b'PK\x03\x04':
                report.add('warn', tr('文件末尾附加了 ') + f'{len(overlay):,}' + tr(' 字节的独立数据（疑似安装包封装或捆绑文件）'), tr('附加内容本身是一个可执行程序 / 压缩包，常见于 NSIS 安装包，也可能是捆绑'))
            else:
                report.add('info', tr('文件末尾有 ') + f'{len(overlay):,}' + tr(' 字节附加数据'), tr('安装包或自解压程序常见，但也可用于藏数据'))
            report.fact(tr('附加数据大小'), f'{len(overlay):,}' + tr(' 字节'))
    if cert_end is not None and cert_end < len(data):
        after_cert = data[cert_end:]
        if after_cert.strip(b'\x00'):
            report.add('info', tr('文件末尾有 ') + f'{len(after_cert):,}' + tr(' 字节附加数据'), tr('位于数字证书表之后，可能是在签名后追加的数据'))
    imp_rva, imp_size = dir_entry(1)
    dlls = []
    if imp_rva:
        off = rva_to_off(imp_rva)
        if off is not None:
            for _ in range(512):
                if off + 20 > len(data):
                    break
                oft, ts, fc, name_rva, ft = struct.unpack_from('<IIIII', data, off)
                if not (oft or ts or fc or name_rva or ft):
                    break
                noff = rva_to_off(name_rva)
                if noff is not None:
                    nm = _cstr(data, noff, 128)
                    if nm:
                        dlls.append(nm)
                off += 20
    if dlls:
        report.fact(tr('导入的 DLL'), tr('、').join(dlls[:14]) + (tr(' 等') if len(dlls) > 14 else ''))
        if len(dlls) <= 2:
            report.add('info', tr('导入表很小（只有 ') + f'{len(dlls)}' + tr(' 个 DLL）'), tr('可能为加壳程序或功能单一的小工具'))
    else:
        report.add('info', tr('未解析到导入表'), tr('可能被加壳、为资源 DLL，或文件被裁剪'))
    com_rva, com_size = dir_entry(14)
    if com_rva:
        report.add('info', tr('这是一个 .NET 程序集'), tr('.NET 程序可用 ILSpy / dnSpy 等工具反编译查看逻辑'))
        report.fact(tr('程序类型'), tr('.NET 程序集'))
    if cert_off and cert_size and (cert_off + cert_size <= len(data)):
        report.fact(tr('数字证书表'), tr('偏移 0x') + f'{cert_off:X}' + tr('，大小 ') + f'{cert_size:,}' + tr(' 字节'))
    if checksum_stored == 0:
        report.add('info', tr('PE 头部校验和为 0（未写入）'), tr('很多第三方程序不写校验和，属于常见情况'))
    elif len(data) == int(getattr(report, 'size', len(data)) or 0) and len(data) <= 600 * 1024 * 1024:
        calc = _pe_checksum(data, opt + 64)
        if calc is not None:
            if calc == checksum_stored:
                report.add('ok', tr('PE 头部校验和与文件内容一致'))
            else:
                report.add('warn', tr('PE 头部校验和与文件内容不一致'), tr('头部记录 0x') + f'{checksum_stored:08X}' + tr('，实际计算 0x') + f'{calc:08X}' + tr('；文件可能被修改过，或写入后未更新校验和'))
    _report_signature(report, path)
