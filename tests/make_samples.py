import array
import hashlib
import io
import os
import shutil
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
sys.path.insert(0, ROOT)

from PIL import Image, ImageDraw, PngImagePlugin  # noqa: E402


def _img(color=(70, 130, 180)):
    im = Image.new("RGB", (96, 96), color)
    d = ImageDraw.Draw(im)
    d.rectangle([16, 16, 80, 80], outline=(255, 255, 255), width=4)
    d.ellipse([32, 32, 64, 64], fill=(250, 220, 60))
    return im


def build_pdf(extra_objects=None, title="Sample"):
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        ("<< /Title (" + title + ") /Creator (TestGen) /Producer (TestGen 1.0) "
         "/CreationDate (D:20240101100000) /ModDate (D:20240101100000) >>").encode(),
    ]
    if extra_objects:
        objs.extend(extra_objects)
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    return bytes(out), xref_pos


def incremental_update(base, xref_pos):
    out = bytearray(base)
    new_info_off = len(out)
    out += (b"4 0 obj\n<< /Title (Sample) /Creator (TestGen) /Producer (PdfEdit 2.0) "
            b"/CreationDate (D:20240101100000) /ModDate (D:20240601120000) >>\nendobj\n")
    js_off = len(out)
    out += b"5 0 obj\n<< /Type /Action /S /JavaScript /JS (app.alert\\(1\\);) >>\nendobj\n"
    xref2 = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n4 2\n"
    out += f"{new_info_off:010d} 00000 n \n{js_off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size 6 /Root 1 0 R /Info 4 0 R /Prev {xref_pos} >>\nstartxref\n{xref2}\n%%EOF\n".encode()
    return bytes(out)


CORE_TMPL = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>Test Doc</dc:title><dc:creator>{creator}</dc:creator><cp:lastModifiedBy>{last}</cp:lastModifiedBy><dcterms:created xsi:type="dcterms:W3CDTF">2024-01-01T08:00:00Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2024-06-01T09:30:00Z</dcterms:modified><cp:revision>3</cp:revision></cp:coreProperties>"""

APP_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><Company>Test Co</Company><Pages>1</Pages><Words>12</Words></Properties>"""

CT_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"""

RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"""

DOC_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello FileTruth test document.</w:t></w:r></w:p></w:body></w:document>"""


def build_docx(path, macro=False, creator="Alice", last="Bob"):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", CT_XML)
        z.writestr("_rels/.rels", RELS_XML)
        z.writestr("word/document.xml", DOC_XML)
        z.writestr("docProps/core.xml", CORE_TMPL.format(creator=creator, last=last))
        z.writestr("docProps/app.xml", APP_XML)
        if macro:
            z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 48)


def build_zip(path, trailing=b"", exe_bytes=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("readme.txt", "hello from FileTruth sample\n" * 5)
        z.writestr("data/info.txt", "some text data\n")
        if exe_bytes:
            z.writestr("tool.exe", exe_bytes)
    if trailing:
        with open(path, "ab") as f:
            f.write(trailing)


def _pe_checksum(data, ck_off):
    def s(buf):
        if len(buf) % 2:
            buf = buf + b"\x00"
        arr = array.array("H")
        arr.frombytes(buf)
        return sum(arr)

    total = s(data[:ck_off]) + s(data[ck_off + 4:])
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFF


def build_mini_pe(packed=False):
    e_lfanew = 0x80
    opt_size = 0xF0
    file_align = 0x200
    sec_align = 0x1000

    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    coff = struct.pack("<HHIIIHH", 0x8664, 2, 1609459200, 0, 0, opt_size, 0x0022)

    text_name = b"UPX0" if packed else b".text"
    text_chars = 0xE0000020 if packed else 0x60000020
    if packed:
        text_raw = bytes((i * 131 + 17) & 0xFF for i in range(0x200))
        text_raw = hashlib.sha512(b"seed").digest() * 16
        text_raw = text_raw[:0x200]
    else:
        text_raw = b"\x90" * 64 + b"\xc3" + b"\x00" * (0x200 - 65)

    rdata_raw = b"FileTruth synthetic PE\x00" + b"\x00" * (0x200 - 24)

    opt = bytearray(opt_size)
    struct.pack_into("<HBB", opt, 0, 0x20B, 14, 0)
    struct.pack_into("<III", opt, 4, 0x200, 0x200, 0)
    struct.pack_into("<II", opt, 16, 0x1000, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<II", opt, 32, sec_align, file_align)
    struct.pack_into("<HHHHHHI", opt, 40, 6, 0, 0, 0, 6, 0, 0)
    struct.pack_into("<II", opt, 56, 0x4000, 0x200)
    struct.pack_into("<I", opt, 64, 0)
    struct.pack_into("<HH", opt, 68, 3, 0x8160)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", opt, 104, 0, 16)

    sec_text = struct.pack("<8sIIIIIIHHI", text_name.ljust(8, b"\x00"), 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, text_chars)
    sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata".ljust(8, b"\x00"), 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)

    head = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec_text + sec_rdata
    head = head.ljust(0x200, b"\x00")

    body = bytearray(head + text_raw + rdata_raw)
    ck_off = e_lfanew + 4 + 20 + 64
    ck = _pe_checksum(bytes(body), ck_off)
    struct.pack_into("<I", body, ck_off, ck)
    return bytes(body)


def find_system_exe():
    for p in (r"C:\Windows\System32\where.exe", r"C:\Windows\System32\timeout.exe",
              r"C:\Windows\System32\cmd.exe"):
        if os.path.isfile(p) and os.path.getsize(p) < 900 * 1024:
            return p
    return None


def _app1_with_thumbnail(thumb_jpeg):
    hdr = b"II*\x00" + struct.pack("<I", 8)
    ifd0 = struct.pack("<H", 0) + struct.pack("<I", 14)
    data_off = 44
    ifd1 = struct.pack("<H", 2)
    ifd1 += struct.pack("<HHII", 0x0201, 4, 1, data_off)
    ifd1 += struct.pack("<HHII", 0x0202, 4, 1, len(thumb_jpeg))
    ifd1 += struct.pack("<I", 0)
    tiff = hdr + ifd0 + ifd1 + thumb_jpeg
    payload = b"Exif\x00\x00" + tiff
    return b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload


def add_thumbnail(jpeg_bytes, thumb_jpeg):
    return jpeg_bytes[:2] + _app1_with_thumbnail(thumb_jpeg) + jpeg_bytes[2:]


def _jpeg_bytes(img, quality):
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality)
    return buf.getvalue()


def _mp4_box(typ, payload):
    return struct.pack(">I4s", 8 + len(payload), typ) + payload


def _mp4_full(typ, ver, flags, payload):
    return _mp4_box(typ, bytes([ver]) + flags.to_bytes(3, "big") + payload)


def build_mp4(creation=0, modification=0, moov_first=True, edits=None, encoder="TestEncoder 1.0", gps=None):
    def ftyp():
        return _mp4_box(b"ftyp", b"isom" + struct.pack(">I", 512) + b"isomiso2avc1mp41")
    def mvhd():
        return _mp4_full(b"mvhd", 0, 0, struct.pack(">IIII", creation, modification, 1000, 1000) + b"\x00" * 80)
    def tkhd():
        return _mp4_full(b"tkhd", 0, 3, struct.pack(">IIIII", 0, 0, 1, 0, 0) + b"\x00" * 60 + struct.pack(">II", 640 << 16, 360 << 16))
    def hdlr(h):
        return _mp4_full(b"hdlr", 0, 0, struct.pack(">I4s", 0, h) + b"\x00" * 12 + b"VideoHandler\x00")
    def stsd():
        return _mp4_full(b"stsd", 0, 0, struct.pack(">I", 1) + struct.pack(">I4s", 16, b"avc1") + b"\x00" * 4)
    def trak():
        stbl = _mp4_box(b"stbl", stsd())
        mdia = _mp4_box(b"mdia", hdlr(b"vide") + _mp4_box(b"minf", stbl))
        inner = tkhd() + mdia
        if edits is not None:
            el = _mp4_full(b"elst", 0, 0, struct.pack(">I", len(edits)) + b"".join(struct.pack(">IiI", d, m, 0x10000) for d, m in edits))
            inner += _mp4_box(b"edts", el)
        return _mp4_box(b"trak", inner)
    def meta():
        items = _mp4_box(b"\xa9too", _mp4_box(b"data", struct.pack(">II", 1, 0) + encoder.encode()))
        if gps:
            items += _mp4_box(b"\xa9xyz", _mp4_box(b"data", struct.pack(">II", 1, 0) + gps.encode()))
        return _mp4_full(b"meta", 0, 0, hdlr(b"mdir") + _mp4_box(b"ilst", items))
    moov = _mp4_box(b"moov", mvhd() + trak() + _mp4_box(b"udta", meta()))
    mdat = _mp4_box(b"mdat", b"FAKEMP4DATA" * 40)
    if moov_first:
        return ftyp() + moov + mdat
    return ftyp() + mdat + moov


def _id3_frame(fid, text):
    body = b"\x03" + text.encode("utf-8")
    return fid + struct.pack(">I", len(body)) + b"\x00\x00" + body


def _synchsafe(n):
    return bytes([(n >> 21) & 127, (n >> 14) & 127, (n >> 7) & 127, n & 127])


def build_mp3():
    frames = _id3_frame(b"TSSE", "LAME 3.100") + _id3_frame(b"TIT2", "Test Song") + _id3_frame(b"TPE1", "Artist")
    tag = b"ID3\x03\x00\x00" + _synchsafe(len(frames)) + frames
    frame = b"\xff\xfb\x90\x64" + b"\x00" * 413
    id3v1 = b"TAG" + b"Title".ljust(30, b"\x00") + b"Artist".ljust(30, b"\x00") + b"Album".ljust(30, b"\x00") + b"2026" + b"\x00" * 30 + b"\x00"
    return tag + frame * 12 + id3v1


def build_splice_image():
    import random
    w, h = 640, 420
    im = Image.new("RGB", (w, h), (245, 246, 248))
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, w, 42), fill=(36, 99, 180))
    d.rectangle((0, h - 32, w, h), fill=(230, 232, 236))
    for i in range(8):
        d.rectangle((30, 70 + i * 32, 30 + random.Random(i).randint(100, 300), 88 + i * 32), fill=(120, 130, 145))
    rnd = random.Random(7)
    patch = Image.new("RGB", (190, 130))
    pp = patch.load()
    for y in range(130):
        for x in range(190):
            pp[x, y] = (rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(0, 255))
    buf = io.BytesIO()
    patch.save(buf, "JPEG", quality=22)
    buf.seek(0)
    im.paste(Image.open(buf).convert("RGB"), (350, 170))
    return im


def main():
    os.makedirs(SAMPLES, exist_ok=True)
    for old in os.listdir(SAMPLES):
        try:
            os.remove(os.path.join(SAMPLES, old))
        except Exception:
            pass

    im = _img()
    im.save(os.path.join(SAMPLES, "clean.png"))
    im.save(os.path.join(SAMPLES, "clean.jpg"), quality=90)

    png = os.path.join(SAMPLES, "ai.png")
    pinfo = PngImagePlugin.PngInfo()
    pinfo.add_text("parameters", "a cute cat, masterpiece\nSteps: 20, Sampler: Euler a, CFG scale: 7, Seed: 12345")
    pinfo.add_text("Software", "Stable Diffusion webui")
    im.save(png, pnginfo=pinfo)

    with open(os.path.join(SAMPLES, "clean.png"), "rb") as f:
        clean_png = f.read()
    with open(os.path.join(SAMPLES, "appended.png"), "wb") as f:
        f.write(clean_png + b"hidden payload: this is extra data appended behind the image pixel data")

    bad = bytearray(clean_png)
    idx = bad.find(b"IDAT")
    if idx != -1:
        bad[idx + 8] ^= 0xFF
    with open(os.path.join(SAMPLES, "badcrc.png"), "wb") as f:
        f.write(bytes(bad))

    exif = Image.Exif()
    exif[0x010F] = "Canon"
    exif[0x0110] = "EOS R6"
    exif[0x0131] = "Adobe Photoshop 24.0 (Windows)"
    exif[0x0132] = "2024:06:01 12:00:00"
    exif[0x013B] = "Alice"
    im.save(os.path.join(SAMPLES, "edited.jpg"), exif=exif, quality=90)

    main_img = _img((70, 130, 180))
    thumb_same = _jpeg_bytes(main_img.resize((48, 48)), 70)
    thumb_other = _jpeg_bytes(_img((250, 220, 60)), 70)
    main_bytes = _jpeg_bytes(main_img, 88)
    with open(os.path.join(SAMPLES, "thumb_ok.jpg"), "wb") as f:
        f.write(add_thumbnail(main_bytes, thumb_same))
    with open(os.path.join(SAMPLES, "thumb_bad.jpg"), "wb") as f:
        f.write(add_thumbnail(main_bytes, thumb_other))

    with open(os.path.join(SAMPLES, "clean.jpg"), "rb") as f:
        clean_jpg = f.read()
    with open(os.path.join(SAMPLES, "appended.jpg"), "wb") as f:
        f.write(clean_jpg + b"PK\x03\x04" + b"\x00" * 40)

    with open(os.path.join(SAMPLES, "truncated.jpg"), "wb") as f:
        f.write(clean_jpg[:len(clean_jpg) // 2])

    pdf, xref_pos = build_pdf()
    with open(os.path.join(SAMPLES, "clean.pdf"), "wb") as f:
        f.write(pdf)
    with open(os.path.join(SAMPLES, "updated.pdf"), "wb") as f:
        f.write(incremental_update(pdf, xref_pos))

    build_docx(os.path.join(SAMPLES, "normal.docx"), macro=False)
    build_docx(os.path.join(SAMPLES, "macro.docx"), macro=True)

    build_zip(os.path.join(SAMPLES, "archive.zip"))
    build_zip(os.path.join(SAMPLES, "archive_trailing.zip"), trailing=b"secret extra zip tail data")

    sys_exe = find_system_exe()
    if sys_exe:
        with open(sys_exe, "rb") as f:
            exe_bytes = f.read()
        shutil.copyfile(sys_exe, os.path.join(SAMPLES, "signed.exe"))
        with open(os.path.join(SAMPLES, "fake.jpg"), "wb") as f:
            f.write(exe_bytes)
        build_zip(os.path.join(SAMPLES, "archive_exe.zip"), exe_bytes=exe_bytes)
        tampered = bytearray(exe_bytes)
        mid = len(tampered) // 2
        for k in range(8):
            tampered[mid + k] ^= 0x5A
        with open(os.path.join(SAMPLES, "tampered.exe"), "wb") as f:
            f.write(bytes(tampered))
    else:
        mini = build_mini_pe()
        with open(os.path.join(SAMPLES, "mini.exe"), "wb") as f:
            f.write(mini)
        with open(os.path.join(SAMPLES, "fake.jpg"), "wb") as f:
            f.write(mini)
        build_zip(os.path.join(SAMPLES, "archive_exe.zip"), exe_bytes=mini)
        tampered = bytearray(mini)
        for k in range(8):
            tampered[0x200 + 16 + k] ^= 0x5A
        with open(os.path.join(SAMPLES, "tampered.exe"), "wb") as f:
            f.write(bytes(tampered))
        with open(os.path.join(SAMPLES, "packed.exe"), "wb") as f:
            f.write(build_mini_pe(packed=True))

    with open(os.path.join(SAMPLES, "notes.txt"), "w", encoding="utf-8") as f:
        f.write("plain text sample\n")

    splice = build_splice_image()
    splice.save(os.path.join(SAMPLES, "splice_screenshot.png"))
    splice.save(os.path.join(SAMPLES, "splice_screenshot.jpg"), quality=90)
    base = 3500000000
    mp4_ok = build_mp4(base, base + 3600)
    with open(os.path.join(SAMPLES, "video_ok.mp4"), "wb") as f:
        f.write(mp4_ok)
    mp4_edited = build_mp4(base + 3600, base, moov_first=False, edits=[(1000, 0), (500, -1)], encoder="SomeEditor 2.0", gps="+22.5431+114.0579/")
    with open(os.path.join(SAMPLES, "video_edited.mp4"), "wb") as f:
        f.write(mp4_edited + b"PK\x03\x04" + b"\x00" * 32)
    with open(os.path.join(SAMPLES, "video_truncated.mp4"), "wb") as f:
        f.write(mp4_ok[:-24])
    with open(os.path.join(SAMPLES, "audio_ok.mp3"), "wb") as f:
        f.write(build_mp3())
    with open(os.path.join(SAMPLES, "audio_bad.mp3"), "wb") as f:
        f.write(b"ID3\x03\x00\x00" + _synchsafe(5000) + b"\x00" * 40)
    print("samples written to", SAMPLES)
    print("system exe:", sys_exe or "NOT FOUND -> synthetic PE used")


if __name__ == "__main__":
    main()