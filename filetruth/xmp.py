import struct
import zlib

MAX_XMP_PACKET = 2 * 1024 * 1024
MAX_XMP_PACKETS = 8


def _decompress_limited(raw, limit=MAX_XMP_PACKET):
    try:
        dec = zlib.decompressobj()
        out = dec.decompress(raw, limit + 1)
        if len(out) > limit or dec.unconsumed_tail:
            return None
        return out
    except Exception:
        return None


def _jpeg_packets(data):
    out = []
    n = len(data)
    i = 2
    while i + 4 <= n and len(out) < MAX_XMP_PACKETS:
        if data[i] != 0xFF:
            break
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker in (0xD9, 0xDA):
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if i + 2 > n:
            break
        ln = struct.unpack('>H', data[i:i + 2])[0]
        if ln < 2 or i + ln > n:
            break
        payload = data[i + 2:i + ln]
        if marker == 0xE1:
            sig = b'http://ns.adobe.com/xap/1.0/'
            if payload.startswith(sig):
                body = payload[len(sig):]
                if body.startswith(b'\x00'):
                    body = body[1:]
                if body and len(body) <= MAX_XMP_PACKET:
                    out.append(body)
            else:
                ext = b'http://ns.adobe.com/xmp/extension/\x00'
                if payload.startswith(ext):
                    header_len = len(ext) + 32 + 4 + 4
                    if header_len < len(payload) and len(payload) - header_len <= MAX_XMP_PACKET:
                        out.append(payload[header_len:])
        i += ln
    return out


def _png_packets(data):
    out = []
    if not data.startswith(b'\x89PNG\r\n\x1a\n'):
        return out
    n = len(data)
    i = 8
    seen = 0
    while i + 12 <= n and seen < 100000 and len(out) < MAX_XMP_PACKETS:
        seen += 1
        ln = struct.unpack('>I', data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        start = i + 8
        end = start + ln
        if end + 4 > n:
            break
        if typ == b'IEND':
            break
        if typ in (b'iTXt', b'tEXt', b'zTXt') and ln <= MAX_XMP_PACKET:
            payload = data[start:end]
            nul = payload.find(b'\x00')
            if nul > 0:
                key = payload[:nul].lower()
                if key == b'xml:com.adobe.xmp':
                    rest = payload[nul + 1:]
                    body = None
                    if typ == b'tEXt':
                        body = rest
                    elif typ == b'iTXt':
                        if len(rest) >= 2:
                            comp_flag, comp_method = rest[0], rest[1]
                            rem = rest[2:]
                            lang_end = rem.find(b'\x00')
                            if lang_end >= 0:
                                trans_end = rem.find(b'\x00', lang_end + 1)
                                if trans_end >= 0:
                                    text_raw = rem[trans_end + 1:]
                                    if comp_flag == 0:
                                        body = text_raw
                                    elif comp_flag == 1 and comp_method == 0:
                                        body = _decompress_limited(text_raw)
                    else:
                        if len(rest) >= 1 and rest[0] == 0:
                            body = _decompress_limited(rest[1:])
                    if body and len(body) <= MAX_XMP_PACKET:
                        out.append(body)
        i = end + 4
    return out


def _webp_packets(data):
    out = []
    if len(data) < 12 or data[:4] != b'RIFF' or data[8:12] != b'WEBP':
        return out
    declared = struct.unpack('<I', data[4:8])[0] + 8
    limit = min(len(data), declared) if declared >= 12 else len(data)
    pos = 12
    while pos + 8 <= limit and len(out) < MAX_XMP_PACKETS:
        typ = data[pos:pos + 4]
        size = struct.unpack('<I', data[pos + 4:pos + 8])[0]
        start = pos + 8
        end = start + size
        if end > limit:
            break
        if typ == b'XMP ' and size <= MAX_XMP_PACKET:
            out.append(data[start:end])
        pos = end + (size & 1)
    return out


def _tiff_packets(data):
    out = []
    n = len(data)
    if n < 8:
        return out
    if data[:4] == b'II*\x00':
        endian, big = '<', False
    elif data[:4] == b'MM\x00*':
        endian, big = '>', False
    elif data[:4] == b'II+\x00':
        endian, big = '<', True
    elif data[:4] == b'MM\x00+':
        endian, big = '>', True
    else:
        return out
    if big:
        if n < 16:
            return out
        off_size, reserved = struct.unpack(endian + 'HH', data[4:8])
        if off_size != 8:
            return out
        ifd = struct.unpack(endian + 'Q', data[8:16])[0]
    else:
        ifd = struct.unpack(endian + 'I', data[4:8])[0]
    seen = set()
    count_size = 8 if big else 2
    entry_size = 20 if big else 12
    inline = 8 if big else 4
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
    while 0 < ifd < n - count_size and ifd not in seen and len(seen) < 32 and len(out) < MAX_XMP_PACKETS:
        seen.add(ifd)
        if ifd + count_size > n:
            break
        if big:
            count = struct.unpack(endian + 'Q', data[ifd:ifd + 8])[0]
        else:
            count = struct.unpack(endian + 'H', data[ifd:ifd + 2])[0]
        if count > 4096 or ifd + count_size + count * entry_size > n:
            break
        for idx in range(count):
            pos = ifd + count_size + idx * entry_size
            tag, typ = struct.unpack(endian + 'HH', data[pos:pos + 4])
            if tag != 700:
                continue
            if big:
                cnt = struct.unpack(endian + 'Q', data[pos + 4:pos + 12])[0]
                val_pos = pos + 12
            else:
                cnt = struct.unpack(endian + 'I', data[pos + 4:pos + 8])[0]
                val_pos = pos + 8
            item_size = sizes.get(typ)
            if item_size is None:
                continue
            total = cnt * item_size
            if total <= 0 or total > MAX_XMP_PACKET:
                continue
            if total <= inline:
                raw = data[val_pos:val_pos + total]
            else:
                if big:
                    off = struct.unpack(endian + 'Q', data[val_pos:val_pos + 8])[0]
                else:
                    off = struct.unpack(endian + 'I', data[val_pos:val_pos + 4])[0]
                if off >= n:
                    continue
                raw = data[off:off + total]
            if len(raw) == total:
                out.append(raw)
        next_pos = ifd + count_size + count * entry_size
        if big:
            if next_pos + 8 > n:
                break
            ifd = struct.unpack(endian + 'Q', data[next_pos:next_pos + 8])[0]
        else:
            if next_pos + 4 > n:
                break
            ifd = struct.unpack(endian + 'I', data[next_pos:next_pos + 4])[0]
    return out


def _gif_skip_subblocks(data, pos):
    n = len(data)
    while pos < n:
        sz = data[pos]
        pos += 1
        if sz == 0:
            return pos
        if pos + sz > n:
            return None
        pos += sz
    return None


def _gif_packets(data):
    out = []
    n = len(data)
    if n < 13 or data[:6] not in (b'GIF87a', b'GIF89a'):
        return out
    packed = data[10]
    pos = 13
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 7) + 1))
    while pos < n and len(out) < MAX_XMP_PACKETS:
        introducer = data[pos]
        pos += 1
        if introducer == 0x3B:
            break
        if introducer == 0x21:
            if pos >= n:
                break
            label = data[pos]
            pos += 1
            if label == 0xFF:
                if pos >= n:
                    break
                hdr_sz = data[pos]
                pos += 1
                if pos + hdr_sz > n:
                    break
                hdr = data[pos:pos + hdr_sz]
                pos += hdr_sz
                if hdr_sz == 11 and hdr.startswith(b'XMP DataXMP'):
                    chunks = []
                    total = 0
                    while pos < n:
                        sz = data[pos]
                        pos += 1
                        if sz == 0:
                            break
                        if pos + sz > n:
                            break
                        if total + sz <= MAX_XMP_PACKET:
                            chunks.append(data[pos:pos + sz])
                            total += sz
                        pos += sz
                    if chunks:
                        out.append(b''.join(chunks))
                else:
                    nxt = _gif_skip_subblocks(data, pos)
                    if nxt is None:
                        break
                    pos = nxt
            else:
                nxt = _gif_skip_subblocks(data, pos)
                if nxt is None:
                    break
                pos = nxt
        elif introducer == 0x2C:
            if pos + 9 > n:
                break
            ipacked = data[pos + 8]
            pos += 9
            if ipacked & 0x80:
                pos += 3 * (1 << ((ipacked & 7) + 1))
            if pos >= n:
                break
            pos += 1
            nxt = _gif_skip_subblocks(data, pos)
            if nxt is None:
                break
            pos = nxt
        else:
            break
    return out


def extract_xmp_packets(data):
    if not data:
        return []
    if data[:2] == b'\xff\xd8':
        return _jpeg_packets(data)
    if data[:8] == b'\x89PNG\r\n\x1a\n':
        return _png_packets(data)
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return _webp_packets(data)
    if data[:4] in (b'II*\x00', b'MM\x00*', b'II+\x00', b'MM\x00+'):
        return _tiff_packets(data)
    if data[:6] in (b'GIF87a', b'GIF89a'):
        return _gif_packets(data)
    return []