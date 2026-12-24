from .i18n import tr

import os
from .util import human_size
LEVEL_LABEL = {'ok': tr('正常'), 'info': tr('提示'), 'warn': tr('注意'), 'danger': tr('危险')}
VERDICT_MARK = {'clean': tr('通过'), 'warn': tr('可疑'), 'danger': tr('危险')}

def render_segments(rep, include_hashes=True):
    segs = []

    def add(text, tag='plain'):
        segs.append((text + '\n', tag))
    add(tr('文件: ') + os.path.basename(rep.path), 'h')
    add(tr('路径: ') + rep.path, 'dim')
    add(tr('大小: {} ({:,} 字节)').format(human_size(rep.size), rep.size))
    add(tr('识别类型: ') + rep.kind_label + (tr('   (扩展名 ') + f'{rep.ext}' + ')' if rep.ext else ''))
    add(tr('结论: ') + rep.verdict_text, 'v_' + rep.verdict)
    if rep.facts:
        add('')
        add(tr('—— 文件信息 ——'), 'h2')
        width = max((len(l) for l, _ in rep.facts))
        for label, value in rep.facts:
            add('  {}{}  {}'.format(label, ' ' * (width - len(label)), value))
    add('')
    add(tr('—— 检测结果 ——'), 'h2')
    for f in rep.findings:
        add(f'[{LEVEL_LABEL[f.level]}] {f.title}', f.level)
        if f.detail:
            for line in f.detail.splitlines():
                add('        ' + line, 'dim')
    if getattr(rep, 'timeline', None) and rep.timeline.get('events'):
        add('')
        add(tr('—— 文件时间线 ——'), 'h2')
        for ev in rep.timeline.get('events', []):
            add('  ' + str(ev.get('time') or '') + '  ' + str(ev.get('label') or '') + ' [' + str(ev.get('source') or '') + ']')
    if include_hashes and rep.hashes:
        add('')
        add(tr('—— 文件哈希 ——'), 'h2')
        add('  MD5:    ' + rep.hashes.get('md5', ''))
        add('  SHA1:   ' + rep.hashes.get('sha1', ''))
        add('  SHA256: ' + rep.hashes.get('sha256', ''))
    return segs

def render_text(rep, include_hashes=True):
    return ''.join((t for t, _ in render_segments(rep, include_hashes)))

def render_compare(res):
    lines = []
    if res['same']:
        lines.append(tr('两个文件内容完全一致（逐字节相同）'))
        lines.append(tr('  大小: {:,} 字节').format(res['size_a']))
    else:
        lines.append(tr('两个文件内容不一致'))
        lines.append(tr('  文件 A 大小: {:,} 字节').format(res['size_a']))
        lines.append(tr('  文件 B 大小: {:,} 字节').format(res['size_b']))
        if res['size_a'] != res['size_b']:
            lines.append(tr('  大小相差: {:,} 字节').format(abs(res['size_a'] - res['size_b'])))
        if res['first_diff'] is not None:
            lines.append(tr('  首个差异位置: 偏移 0x{:X} ({:,})').format(res['first_diff'], res['first_diff']))
        lines.append(tr('  不同字节数: {:,}').format(res['diff_bytes']))
    return '\n'.join(lines)
