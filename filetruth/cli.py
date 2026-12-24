from .i18n import tr

import argparse
import json
import os
import sys
from .batch import collect_files, export_csv, export_html, make_manifest, output_conflicts_with_input_tree, verify_manifest
from .case import CaseError, create_case, verify_case
from .engine import analyze_file, compare_files, compare_with_hash, report_to_dict
from .report_text import render_compare, render_text
from .history import diff_latest, list_scans, record_scan, render_diff, render_scans
from .tree_compare import compare_trees, export_tree_compare_html, render_tree_compare
from .util import safe_display_text
STATUS_LABEL = {'ok': tr('一致'), 'mismatch': tr('不一致'), 'missing': tr('缺失'), 'bad_format': tr('哈希格式错误')}


def _json_ready(value):
    if isinstance(value, str):
        return safe_display_text(value)
    if isinstance(value, list):
        return [_json_ready(v) for v in value]
    if isinstance(value, tuple):
        return [_json_ready(v) for v in value]
    if isinstance(value, dict):
        return {safe_display_text(k) if isinstance(k, str) else k: _json_ready(v) for k, v in value.items()}
    return value

def build_parser():
    p = argparse.ArgumentParser(prog='filetruth', description=tr('文件真伪检测：判断文件是否被篡改、伪装或二次编辑'))
    p.add_argument('files', nargs='*', help=tr('待检测的文件或文件夹（文件夹会递归扫描）'))
    p.add_argument('--json', action='store_true', help=tr('以 JSON 输出'))
    p.add_argument('--expect', metavar='HASH', help=tr('与期望的 MD5/SHA1/SHA256 比对（仅单文件时有效）'))
    p.add_argument('--compare', metavar='FILE', help=tr('与另一个文件逐字节比对（仅单文件时有效）'))
    p.add_argument('--html', metavar='FILE', help=tr('把本次结果导出为 HTML 报告'))
    p.add_argument('--csv', metavar='FILE', help=tr('把本次结果导出为 CSV 表格'))
    p.add_argument('--verify', metavar='MANIFEST', help=tr('按哈希清单批量核对（支持 sha256sum / Get-FileHash 格式）'))
    p.add_argument('--base', metavar='DIR', help=tr('--verify 时清单内相对路径的基准目录，默认清单所在目录'))
    p.add_argument('--context-menu', choices=['on', 'off', 'status'], help=tr('Windows 资源管理器右键菜单开关'))
    p.add_argument('--heatmap', metavar='OUT.png', help=tr('为单张图片生成可疑区域热力图 PNG'))
    p.add_argument('--compare-tree', nargs=2, metavar=('DIR_A', 'DIR_B'), help=tr('对比两个文件夹（新增/删除/内容变化/仅时间变化）'))
    p.add_argument('--tree-html', metavar='FILE', help=tr('--compare-tree 时把对比结果导出为 HTML'))
    p.add_argument('--history', choices=['record', 'list', 'diff'], help=tr('本地文件历史台账：record 记录快照 / list 列出快照 / diff 对比最新快照'))
    p.add_argument('--history-dir', metavar='DIR', help=tr('--history record 或 diff 使用的文件夹'))
    p.add_argument('--make-manifest', metavar='DIR', help=tr('为文件夹或单个文件生成校验清单（配合 -o 指定输出文件）'))
    p.add_argument('-o', '--output', metavar='FILE', help=tr('--make-manifest 或 --case-create 的输出文件'))
    p.add_argument('--manifest-format', choices=['sha256sum', 'csv'], default='sha256sum', help=tr('校验清单输出格式：sha256sum（默认）或 csv'))
    p.add_argument('--forensic-maps', metavar='DIR', help=tr('为单张图片生成热力图/ELA/JPEG Ghost 三张线索图到目录'))
    p.add_argument('--video-frames', metavar='DIR', help=tr('用 ffmpeg 导出单段视频的帧缩略图到目录（无 ffmpeg 时退回容器分析）'))
    p.add_argument('--case-create', metavar='FILE', help=tr('把单文件检测结果打包为 .ftcase 证据包（配合 -o 指定输出）'))
    p.add_argument('--case-verify', metavar='CASE', help=tr('复验 .ftcase 证据包并检查报告是否被改动'))
    p.add_argument('--original', metavar='FILE', help=tr('--case-verify 时与原文件核对哈希'))
    return p

def _do_context_menu(action):
    from . import shellmenu
    if not shellmenu.available():
        print(tr('资源管理器右键菜单仅支持 Windows'))
        return 0
    try:
        if action == 'status':
            print(tr('资源管理器右键菜单: 已开启') if shellmenu.is_installed() else tr('资源管理器右键菜单: 未开启'))
            return 0
        if action == 'on':
            print(shellmenu.install())
            return 0
        print(shellmenu.uninstall())
        return 0
    except Exception as e:
        print(tr('操作失败: ') + f'{e}', file=sys.stderr)
        return 3

def _do_verify(manifest, base, as_json=False):
    try:
        res = verify_manifest(manifest, base)
    except Exception as e:
        if as_json:
            print(json.dumps(_json_ready({'manifest': manifest, 'base': base or '', 'entries': [], 'summary': {'ok': 0, 'mismatch': 0, 'missing': 0, 'bad_format': 0}, 'error': str(e)}), ensure_ascii=False, indent=2))
        else:
            print(tr('读取哈希清单失败: ') + f'{e}', file=sys.stderr)
        return 3
    if as_json:
        print(json.dumps(_json_ready(res), ensure_ascii=False, indent=2))
    else:
        print(tr('哈希清单: ') + res['manifest'] + tr('  共 ') + f"{len(res['entries'])}" + tr(' 条'))
        for e in res['entries']:
            label = STATUS_LABEL.get(e['status'], e['status'])
            print(f"[{label}] {e['name']}")
            if e['status'] == 'mismatch':
                print(tr('        期望: ') + f"{e['expected']}")
                print(tr('        实际: ') + f"{e['actual']}")
        s = res['summary']
        print(tr('汇总: 一致 ') + f"{s['ok']}" + tr(' / 不一致 ') + f"{s['mismatch']}" + tr(' / 缺失 ') + f"{s['missing']}" + tr(' / 格式错误 ') + f"{s['bad_format']}")
    s = res['summary']
    return 0 if s['mismatch'] == 0 and s['missing'] == 0 and (s['bad_format'] == 0) else 2

def _norm_path(path):
    return os.path.normcase(os.path.realpath(path))

def _same_target(a, b):
    if _norm_path(a) == _norm_path(b):
        return True
    try:
        return os.path.exists(a) and os.path.exists(b) and os.path.samefile(a, b)
    except OSError:
        return False

def _do_compare_tree(args):
    try:
        res = compare_trees(args.compare_tree[0], args.compare_tree[1])
    except Exception as e:
        print(tr('文件夹对比失败: ') + f'{e}', file=sys.stderr)
        return 3
    if args.tree_html:
        for e in res['entries']:
            for key in ('path_a', 'path_b'):
                p = e.get(key)
                if p and _same_target(args.tree_html, p):
                    print(tr('输出路径不能与输入文件相同，请换一个文件名'), file=sys.stderr)
                    return 3
        if output_conflicts_with_input_tree(args.tree_html, [args.compare_tree[0], args.compare_tree[1]]):
            print(tr('输出路径不能与输入文件相同，请换一个文件名'), file=sys.stderr)
            return 3
        try:
            export_tree_compare_html(res, args.tree_html)
            print(tr('HTML 对比报告已导出: ') + f'{args.tree_html}', file=sys.stderr)
        except Exception as e:
            print(tr('导出文件夹对比报告失败: ') + f'{e}', file=sys.stderr)
            return 3
    if args.json:
        print(json.dumps(_json_ready(res), ensure_ascii=False, indent=2))
    else:
        print(render_tree_compare(res))
    return 0

def _do_history(args):
    try:
        if args.history == 'list':
            scans = list_scans()
            if args.json:
                print(json.dumps(_json_ready(scans), ensure_ascii=False, indent=2))
            else:
                print(render_scans(scans))
            return 0
        target = args.history_dir or (args.files[0] if args.files else '')
        if not target:
            print(tr('请用 --history-dir 指定文件夹'), file=sys.stderr)
            return 3
        if args.history == 'record':
            info = record_scan(target)
            if args.json:
                print(json.dumps(_json_ready(info), ensure_ascii=False, indent=2))
            else:
                print(tr('已记录快照 #') + f"{info['id']}" + tr('：') + info['root'] + tr('（') + f"{info['file_count']}" + tr(' 个文件，') + info['ts'] + tr('）'))
            return 0
        res = diff_latest(target)
        if res is None:
            print(tr('该文件夹还没有历史快照，请先运行 --history record'), file=sys.stderr)
            return 3
        if args.json:
            print(json.dumps(_json_ready(res), ensure_ascii=False, indent=2))
        else:
            print(render_diff(res))
        return 0
    except Exception as e:
        print(tr('历史台账操作失败: ') + f'{e}', file=sys.stderr)
        return 3


def _do_make_manifest(args):
    if not args.output:
        print(tr('请用 -o 指定清单输出文件'), file=sys.stderr)
        return 3
    try:
        info = make_manifest(args.make_manifest, args.output, args.manifest_format)
    except Exception as e:
        print(tr('生成校验清单失败: ') + f'{e}', file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(_json_ready(info), ensure_ascii=False, indent=2))
    else:
        print(tr('校验清单已生成: ') + safe_display_text(info['path']))
        print(tr('文件数量: ') + str(info['count']) + tr('；格式: ') + info['format'])
        print('SHA256: ' + info['sha256'])
    return 0


def _do_case_create(args):
    if not args.output:
        print(tr('请用 -o 指定证据包输出文件'), file=sys.stderr)
        return 3
    try:
        info = create_case(args.case_create, args.output)
    except Exception as e:
        print(tr('生成证据包失败: ') + f'{e}', file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(_json_ready(info), ensure_ascii=False, indent=2))
    else:
        print(tr('证据包已生成: ') + safe_display_text(info['case']))
        print(tr('整包 SHA256: ') + info['package_sha256'])
        print(tr('内容摘要 SHA256: ') + info['content_sha256'])
        print(tr('证据文件数量: ') + str(len(info['artifacts'])))
        for n in info.get('evidence_notes') or []:
            print(tr('提示: ') + safe_display_text(str(n)))
    return 0


def _do_case_verify(args):
    try:
        res = verify_case(args.case_verify, args.original)
    except CaseError as e:
        if args.json:
            print(json.dumps({'valid': False, 'errors': [_json_ready(str(e))]}, ensure_ascii=False, indent=2))
        else:
            print(tr('证据包复验失败: ') + f'{e}', file=sys.stderr)
        return 3
    except Exception as e:
        if args.json:
            print(json.dumps({'valid': False, 'errors': [_json_ready(str(e))]}, ensure_ascii=False, indent=2))
        else:
            print(tr('证据包复验失败: ') + f'{e}', file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(_json_ready(res), ensure_ascii=False, indent=2))
    else:
        if res['valid']:
            print(tr('证据包复验通过：清单、报告和证据文件均未被改动'))
        else:
            print(tr('证据包复验未通过：'))
            for e in res['errors']:
                print('  - ' + safe_display_text(e))
        print(tr('整包 SHA256: ') + res['package_sha256'])
        print(tr('内容摘要 SHA256: ') + str(res['content_sha256']))
        if res.get('target'):
            print(tr('原始文件: ') + safe_display_text(str(res['target'].get('name'))) + tr('（') + str(res['target'].get('size')) + tr(' 字节）'))
        if res.get('original_check'):
            print(tr('原文件核对: ') + (tr('哈希一致') if res['original_check'].get('match') else tr('哈希不一致')))
    return 0 if res['valid'] else 2


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.make_manifest:
        return _do_make_manifest(args)
    if args.case_create:
        return _do_case_create(args)
    if args.case_verify:
        return _do_case_verify(args)
    if args.context_menu:
        return _do_context_menu(args.context_menu)
    if args.verify:
        return _do_verify(args.verify, args.base, as_json=args.json)
    if args.compare_tree:
        return _do_compare_tree(args)
    if args.history:
        return _do_history(args)
    if not args.files:
        print(tr('用法: python -m filetruth <文件或文件夹> [--json] [--expect 哈希] [--compare 另一个文件]'))
        print(tr('      python -m filetruth <文件夹> --html report.html --csv report.csv'))
        print('      python -m filetruth --verify SHA256SUMS.txt')
        print('      python -m filetruth <图片> --heatmap heatmap.png')
        print('      python -m filetruth --compare-tree DIR_A DIR_B --tree-html tree.html')
        print('      python -m filetruth --history record --history-dir DIR')
        print('      python -m filetruth --make-manifest DIR -o SHA256SUMS.txt')
        print('      python -m filetruth --case-create FILE -o evidence.ftcase')
        print('      python -m filetruth --case-verify evidence.ftcase --original FILE')
        return 3
    targets = []
    code = 0
    for path in args.files:
        if os.path.isdir(path):
            got = collect_files([path], recursive=True)
            if not got:
                print(tr('文件夹里没有文件: ') + f'{path}', file=sys.stderr)
                code = 3
            targets.extend(got)
        elif os.path.isfile(path):
            targets.append(path)
        else:
            print(tr('路径不存在: ') + f'{path}', file=sys.stderr)
            code = 3
    if args.expect is not None and len(targets) != 1:
        print(tr('--expect 仅支持单个文件，请只指定一个目标文件'), file=sys.stderr)
        return 3
    if args.compare is not None and len(targets) != 1:
        print(tr('--compare 仅支持单个文件，请只指定一个目标文件'), file=sys.stderr)
        return 3
    input_paths = list(targets)
    if args.compare and os.path.isfile(args.compare):
        input_paths.append(args.compare)
    input_roots = [path for path in args.files if os.path.isdir(path)]
    for out_path in (args.html, args.csv, args.heatmap):
        if out_path and (any(_same_target(out_path, p) for p in input_paths) or output_conflicts_with_input_tree(out_path, input_roots)):
            print(tr('输出路径不能与输入文件相同，请换一个文件名'), file=sys.stderr)
            return 3
    planned_maps = []
    if args.forensic_maps and len(targets) == 1:
        try:
            from .screenshot_check import forensic_map_paths
            planned_maps = list(forensic_map_paths(args.forensic_maps, os.path.abspath(targets[0])))
        except ValueError:
            print(tr('输出路径不能与输入文件相同，请换一个文件名'), file=sys.stderr)
            return 3
        except Exception:
            planned_maps = [os.path.join(args.forensic_maps, 'ela.png'), os.path.join(args.forensic_maps, 'jpeg_ghost.png')]
    planned_outputs = []
    for out_path in (args.html, args.csv, args.heatmap):
        if out_path:
            planned_outputs.append(out_path)
    if len(targets) == 1:
        planned_outputs.extend(planned_maps)
    for i in range(len(planned_outputs)):
        for j in range(i + 1, len(planned_outputs)):
            if _same_target(planned_outputs[i], planned_outputs[j]):
                print(tr('输出路径之间存在冲突，请为每个输出指定不同的路径'), file=sys.stderr)
                return 3
    outputs = []
    heat_info = None
    if args.heatmap and len(targets) != 1:
        print(tr('热力图仅支持单张图片，请只指定一个文件'), file=sys.stderr)
        code = 3
    if args.forensic_maps and len(targets) != 1:
        print(tr('线索图仅支持单张图片，请只指定一个文件'), file=sys.stderr)
        code = 3
    if args.video_frames and len(targets) != 1:
        print(tr('视频帧导出仅支持单个视频文件'), file=sys.stderr)
        code = 3
    for d in (args.forensic_maps, args.video_frames):
        if d and os.path.exists(d) and not os.path.isdir(d):
            print(tr('输出目录路径被文件占用: ') + f'{d}', file=sys.stderr)
            return 3
    for path in targets:
        try:
            rep = analyze_file(path)
        except Exception as e:
            print(tr('分析失败 ') + f'{path}' + ': ' + f'{e}', file=sys.stderr)
            code = 3
            continue
        extra = {}
        if args.expect is not None and len(targets) == 1:
            lvl, title, detail = compare_with_hash(rep, args.expect)
            extra['expect'] = {'level': lvl, 'title': title, 'detail': detail}
            if lvl == 'danger':
                code = max(code, 2)
            elif lvl == 'warn':
                code = max(code, 3)
        if args.compare is not None and len(targets) == 1:
            other = args.compare
            if os.path.isfile(other):
                res = compare_files(path, other)
                extra['compare'] = res
                if not res['same']:
                    code = max(code, 2)
            else:
                print(tr('比对文件不存在: ') + f'{other}', file=sys.stderr)
                code = 3
        if args.heatmap and len(targets) == 1:
            if rep.kind not in ('jpeg', 'png', 'webp', 'bmp'):
                print(tr('热力图仅支持 JPEG/PNG/WebP/BMP 图片'), file=sys.stderr)
                code = 3
            else:
                try:
                    from .screenshot_check import render_heatmap
                    heat_info = render_heatmap(path, args.heatmap, kind=rep.kind)
                    extra['heatmap'] = heat_info
                    print(tr('热力图已保存: ') + f'{args.heatmap}', file=sys.stderr)
                except Exception as e:
                    print(tr('生成热力图失败: ') + f'{e}', file=sys.stderr)
                    code = 3
        if args.forensic_maps and len(targets) == 1:
            if rep.kind not in ('jpeg', 'png', 'webp', 'bmp'):
                print(tr('线索图仅支持 JPEG/PNG/WebP/BMP 图片'), file=sys.stderr)
                code = 3
            else:
                try:
                    from .screenshot_check import render_forensic_maps
                    maps = render_forensic_maps(path, args.forensic_maps, kind=rep.kind)
                    extra['forensic_maps'] = maps
                    print(tr('线索图已保存: ') + f'{args.forensic_maps}', file=sys.stderr)
                except Exception as e:
                    print(tr('生成线索图失败: ') + f'{e}', file=sys.stderr)
                    code = 3
        if args.video_frames and len(targets) == 1:
            if rep.kind != 'mp4':
                print(tr('视频帧缩略图仅支持 MP4/MOV 视频'), file=sys.stderr)
                code = 3
            else:
                try:
                    from .video_frames import export_video_thumbnails
                    times = None
                    vf = getattr(rep, 'video_frames', None) or {}
                    if vf.get('decoded') and vf.get('scenes'):
                        times = list(vf.get('scenes'))[:6]
                    reserved = [p for p in (args.html, args.csv, args.heatmap) if p]
                    frames = export_video_thumbnails(path, args.video_frames, times=times, max_frames=6, avoid_paths=reserved)
                    extra['video_thumbnails'] = frames
                    print(tr('视频帧缩略图已保存: ') + f'{args.video_frames}', file=sys.stderr)
                except Exception as e:
                    print(tr('导出视频帧失败: ') + f'{e}', file=sys.stderr)
                    code = 3
        if rep.verdict == 'danger':
            code = max(code, 2)
        elif rep.verdict == 'warn':
            code = max(code, 1)
        outputs.append((rep, extra))
    if not outputs and (args.html or args.csv):
        return code or 3
    if args.html:
        try:
            export_html([r for r, _ in outputs], args.html)
            print(tr('HTML 报告已导出: ') + f'{args.html}', file=sys.stderr)
        except Exception as e:
            print(tr('导出 HTML 失败: ') + f'{e}', file=sys.stderr)
            code = 3
    if args.csv:
        try:
            export_csv([r for r, _ in outputs], args.csv)
            print(tr('CSV 表格已导出: ') + f'{args.csv}', file=sys.stderr)
        except Exception as e:
            print(tr('导出 CSV 失败: ') + f'{e}', file=sys.stderr)
            code = 3
    if args.json:
        data = []
        for rep, extra in outputs:
            d = report_to_dict(rep)
            d.update(extra)
            data.append(d)
        print(json.dumps(_json_ready(data), ensure_ascii=False, indent=2))
    else:
        for rep, extra in outputs:
            print(render_text(rep))
            if 'expect' in extra:
                print(tr('—— 哈希核对 ——'))
                print(f"[{extra['expect']['title']}] {extra['expect']['detail']}")
            if 'compare' in extra:
                print(tr('—— 与 {} 比对 ——').format(safe_display_text(os.path.basename(args.compare))))
                print(render_compare(extra['compare']))
            print()
    return code
if __name__ == '__main__':
    sys.exit(main())