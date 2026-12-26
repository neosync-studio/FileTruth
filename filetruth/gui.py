from .i18n import tr

import os
import queue
import shutil
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from . import shellmenu
from .batch import collect_files, export_csv, export_html, make_manifest, output_conflicts_with_input_tree, verify_manifest
from .case import CaseError, create_case, verify_case
from .engine import analyze_file, compare_files, compare_with_hash
from .report_text import render_compare, render_segments
from .util import human_size, safe_display_text
try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_DND = True
except Exception:
    HAS_DND = False
VERDICT_LABEL = {'clean': tr('未见异常'), 'warn': tr('可疑'), 'danger': tr('高风险')}
TEXT_COLOR = {'ok': '#18794e', 'info': '#1f5f99', 'warn': '#b45309', 'danger': '#c62828'}
VERDICT_COLOR = {'clean': '#18794e', 'warn': '#b45309', 'danger': '#c62828'}
BG = '#f3f4f6'
CARD = '#ffffff'
BORDER = '#d9dce1'
MANIFEST_LABEL = {'ok': tr('一致'), 'mismatch': tr('不一致'), 'missing': tr('缺失'), 'bad_format': tr('格式错误')}

def _norm_path(path):
    return os.path.normcase(os.path.realpath(path))

def _same_target(a, b):
    if _norm_path(a) == _norm_path(b):
        return True
    try:
        return os.path.exists(a) and os.path.exists(b) and os.path.samefile(a, b)
    except OSError:
        return False


def _preview_subsample_factor(width, height, max_w=390, max_h=520):
    try:
        w = float(width)
        h = float(height)
    except (TypeError, ValueError):
        return 1
    if w <= 0 or h <= 0:
        return 1
    return max(1, int(max(w / float(max_w), h / float(max_h)) + 0.999))


def _unique_save_path(dst_dir, name, blocked=()):
    stem, ext = os.path.splitext(name)
    n = 0
    while True:
        cand = os.path.join(dst_dir, name if n == 0 else f'{stem}_{n}{ext}')
        conflict = os.path.lexists(cand) or any(_same_target(cand, p) for p in blocked)
        if not conflict:
            return cand
        n += 1

class App:

    def __init__(self, root):
        self.root = root
        self.reports = {}
        self.errors = {}
        self.path_to_iid = {}
        self.iid_to_path = {}
        self.queue = queue.Queue()
        self.tasks = queue.Queue()
        self.counter = 0
        self._clip_temp_files = set()
        for _ in range(4):
            threading.Thread(target=self._worker_loop, daemon=True).start()
        self._build_ui()
        self.root.after(80, self._poll)

    def _build_ui(self):
        r = self.root
        r.title(tr('文件真伪检测 · FileTruth'))
        r.geometry('1160x780')
        r.minsize(980, 620)
        r.configure(bg=BG)
        header = tk.Frame(r, bg=CARD)
        header.pack(fill='x', side='top')
        tk.Label(header, text=tr('文件真伪检测'), font=('Microsoft YaHei UI', 18, 'bold'), bg=CARD, fg='#111827').pack(anchor='w', padx=18, pady=(14, 0))
        tk.Label(header, text=tr('纯本地分析，不上传任何文件。把文件或文件夹拖进窗口，或点击「选择文件 / 选择文件夹」。'), font=('Microsoft YaHei UI', 10), bg=CARD, fg='#6b7280').pack(anchor='w', padx=18, pady=(2, 12))
        bar = tk.Frame(r, bg=BG)
        bar.pack(fill='x', padx=14, pady=(10, 6))
        self.btn_open = tk.Button(bar, text=tr('选择文件…'), command=self._pick_files, font=('Microsoft YaHei UI', 10), bg='#2563eb', fg='white', activebackground='#1d4ed8', activeforeground='white', relief='flat', padx=14, pady=5, cursor='hand2')
        self.btn_open.pack(side='left')
        self.btn_folder = tk.Button(bar, text=tr('选择文件夹…'), command=self._pick_folder, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2')
        self.btn_folder.pack(side='left', padx=(8, 0))
        self.btn_manifest = tk.Button(bar, text=tr('校验哈希清单…'), command=self._verify_manifest_file, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2')
        self.btn_manifest.pack(side='left', padx=(8, 0))
        self.btn_export = tk.Button(bar, text=tr('导出报告…'), command=self._export_report, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2')
        self.btn_export.pack(side='left', padx=(8, 0))
        self.btn_cmp = tk.Button(bar, text=tr('与另一文件比对…'), command=self._pick_compare, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, highlightbackground=BORDER, cursor='hand2')
        self.btn_cmp.pack(side='left', padx=(8, 0))
        self.btn_copy = tk.Button(bar, text=tr('复制 SHA256'), command=self._copy_sha, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2')
        self.btn_copy.pack(side='left', padx=(8, 0))
        self.btn_clear = tk.Button(bar, text=tr('清空列表'), command=self._clear, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2')
        self.btn_clear.pack(side='left', padx=(8, 0))
        self.status = tk.Label(bar, text=tr('就绪'), font=('Microsoft YaHei UI', 9), bg=BG, fg='#6b7280')
        self.status.pack(side='right')
        bar2 = tk.Frame(r, bg=BG)
        bar2.pack(fill='x', padx=14, pady=(0, 6))
        self.btn_paste = tk.Button(bar2, text=tr('粘贴截图'), command=self._paste_screenshot, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_paste.pack(side='left')
        self.btn_heat = tk.Button(bar2, text=tr('截图热力图…'), command=self._show_heatmap, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_heat.pack(side='left', padx=(6, 0))
        self.btn_tree = tk.Button(bar2, text=tr('文件夹对比…'), command=self._compare_folders, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_tree.pack(side='left', padx=(6, 0))
        self.btn_history = tk.Button(bar2, text=tr('历史台账…'), command=self._open_history, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_history.pack(side='left', padx=(6, 0))
        bar3 = tk.Frame(r, bg=BG)
        bar3.pack(fill='x', padx=14, pady=(0, 6))
        self.btn_manifest_gen = tk.Button(bar3, text=tr('生成校验清单…'), command=self._make_manifest_file, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_manifest_gen.pack(side='left')
        self.btn_timeline = tk.Button(bar3, text=tr('文件时间线…'), command=self._show_timeline, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_timeline.pack(side='left', padx=(6, 0))
        self.btn_case_make = tk.Button(bar3, text=tr('生成证据包…'), command=self._make_case_file, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_case_make.pack(side='left', padx=(6, 0))
        self.btn_case_verify = tk.Button(bar3, text=tr('验证据包…'), command=self._verify_case_file, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_case_verify.pack(side='left', padx=(6, 0))
        self.btn_vframes = tk.Button(bar3, text=tr('视频帧…'), command=self._export_video_frames, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=11, pady=4, cursor='hand2')
        self.btn_vframes.pack(side='left', padx=(6, 0))
        body = tk.Frame(r, bg=BG)
        body.pack(fill='both', expand=True, padx=14, pady=(0, 10))
        left = tk.Frame(body, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        left.pack(side='left', fill='y')
        cols = ('name', 'kind', 'verdict', 'size')
        self.tree = ttk.Treeview(left, columns=cols, show='headings', selectmode='browse', height=20)
        self.tree.heading('name', text=tr('文件名'))
        self.tree.heading('kind', text=tr('类型'))
        self.tree.heading('verdict', text=tr('结论'))
        self.tree.heading('size', text=tr('大小'))
        self.tree.column('name', width=210, anchor='w')
        self.tree.column('kind', width=140, anchor='w')
        self.tree.column('verdict', width=110, anchor='w')
        self.tree.column('size', width=80, anchor='e')
        self.tree.tag_configure('clean', foreground=VERDICT_COLOR['clean'])
        self.tree.tag_configure('warn', foreground=VERDICT_COLOR['warn'])
        self.tree.tag_configure('danger', foreground=VERDICT_COLOR['danger'])
        self.tree.tag_configure('pending', foreground='#6b7280')
        vsb = ttk.Scrollbar(left, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side='left', fill='both', expand=True, padx=(6, 0), pady=6)
        vsb.pack(side='right', fill='y', pady=6, padx=(0, 4))
        self.tree.bind('<<TreeviewSelect>>', self._on_select)
        right = tk.Frame(body, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        right.pack(side='left', fill='both', expand=True, padx=(10, 0))
        self.detail = tk.Text(right, wrap='word', font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', relief='flat', padx=12, pady=10, state='disabled', cursor='arrow', spacing1=1, spacing3=2)
        dvsb = ttk.Scrollbar(right, orient='vertical', command=self.detail.yview)
        self.detail.configure(yscrollcommand=dvsb.set)
        self.detail.pack(side='left', fill='both', expand=True)
        dvsb.pack(side='right', fill='y')
        self.detail.tag_configure('h', font=('Microsoft YaHei UI', 13, 'bold'), foreground='#111827', spacing3=4)
        self.detail.tag_configure('h2', font=('Microsoft YaHei UI', 10, 'bold'), foreground='#374151')
        self.detail.tag_configure('plain', foreground='#111827')
        self.detail.tag_configure('dim', foreground='#6b7280')
        self.detail.tag_configure('ok', foreground=TEXT_COLOR['ok'])
        self.detail.tag_configure('info', foreground=TEXT_COLOR['info'])
        self.detail.tag_configure('warn', foreground=TEXT_COLOR['warn'])
        self.detail.tag_configure('danger', foreground=TEXT_COLOR['danger'])
        self.detail.tag_configure('v_clean', font=('Microsoft YaHei UI', 11, 'bold'), foreground=VERDICT_COLOR['clean'])
        self.detail.tag_configure('v_warn', font=('Microsoft YaHei UI', 11, 'bold'), foreground=VERDICT_COLOR['warn'])
        self.detail.tag_configure('v_danger', font=('Microsoft YaHei UI', 11, 'bold'), foreground=VERDICT_COLOR['danger'])
        bottom = tk.Frame(r, bg=BG)
        bottom.pack(fill='x', padx=14, pady=(0, 10))
        tk.Label(bottom, text=tr('期望哈希 (MD5 / SHA1 / SHA256):'), font=('Microsoft YaHei UI', 9), bg=BG, fg='#374151').pack(side='left')
        self.menu_var = tk.BooleanVar(value=False)
        self.menu_chk = tk.Checkbutton(bottom, text=tr('资源管理器右键菜单'), variable=self.menu_var, command=self._toggle_menu, font=('Microsoft YaHei UI', 9), bg=BG, fg='#374151', activebackground=BG, selectcolor=CARD, cursor='hand2')
        self.menu_chk.pack(side='right')
        tk.Button(bottom, text=tr('核对哈希'), command=self._check_hash, font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=4, cursor='hand2').pack(side='right', padx=(0, 8))
        self.hash_entry = tk.Entry(bottom, font=('Consolas', 10), relief='solid', bd=1)
        self.hash_entry.pack(side='left', fill='x', expand=True, padx=8, ipady=3)
        if not shellmenu.available():
            self.menu_chk.configure(state='disabled', text=tr('右键菜单（仅 Windows）'))
        else:
            try:
                self.menu_var.set(shellmenu.is_installed())
            except Exception:
                pass
        if HAS_DND and hasattr(r, 'drop_target_register'):
            for w in (r, self.tree, self.detail):
                try:
                    w.drop_target_register(DND_FILES)
                    w.dnd_bind('<<Drop>>', self._on_drop)
                except Exception:
                    pass

    def _show_text_window(self, title, heading, text, save_label=None, save_handler=None):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry('760x520')
        win.configure(bg=BG)
        tk.Label(win, text=heading, font=('Microsoft YaHei UI', 11, 'bold'), bg=BG, fg='#111827', anchor='w', justify='left').pack(fill='x', padx=14, pady=(12, 6))
        box = tk.Text(win, wrap='word', font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', relief='flat', padx=10, pady=8)
        sb = ttk.Scrollbar(win, orient='vertical', command=box.yview)
        box.configure(yscrollcommand=sb.set)
        box.insert('1.0', text)
        box.configure(state='disabled')
        box.pack(side='top', fill='both', expand=True, padx=14)
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', padx=14, pady=10)
        if save_label and save_handler:
            tk.Button(btns, text=save_label, command=save_handler, font=('Microsoft YaHei UI', 10), bg='#2563eb', fg='white', activebackground='#1d4ed8', activeforeground='white', relief='flat', padx=14, pady=5, cursor='hand2').pack(side='left')
        tk.Button(btns, text=tr('关闭'), command=win.destroy, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=14, pady=5, cursor='hand2').pack(side='right')
        return win

    def _paste_screenshot(self):
        try:
            from PIL import ImageGrab
        except Exception:
            messagebox.showinfo(tr('提示'), tr('未安装 Pillow，无法读取剪贴板图片'))
            return
        try:
            data = ImageGrab.grabclipboard()
        except Exception as e:
            messagebox.showinfo(tr('提示'), tr('当前系统或环境不支持读取剪贴板图片: ') + f'{e}')
            return
        if data is None:
            messagebox.showinfo(tr('提示'), tr('剪贴板里没有图片或图片文件'))
            return
        if isinstance(data, list):
            added = 0
            for p in data:
                if isinstance(p, str) and os.path.isfile(p):
                    self.add_file(p)
                    added += 1
            if not added:
                messagebox.showinfo(tr('提示'), tr('剪贴板里没有可用的图片文件'))
            return
        try:
            import tempfile
            import time
            tmpdir = os.path.join(tempfile.gettempdir(), 'filetruth_clip')
            os.makedirs(tmpdir, exist_ok=True)
            stamp = time.strftime('%Y%m%d_%H%M%S') + '_' + f'{int(time.time() * 1000) % 1000:03d}'
            out = os.path.join(tmpdir, 'clip_' + stamp + '.png')
            self._clip_temp_files.add(out)
            if getattr(data, 'mode', '') == 'RGBA':
                data.save(out, 'PNG')
            else:
                data.convert('RGB').save(out, 'PNG')
        except Exception as e:
            messagebox.showerror(tr('粘贴失败'), str(e))
            return
        self.add_file(out)
        self._set_status(tr('已从剪贴板粘贴截图并加入分析'))

    def _cleanup_clip_temps(self):
        for p in list(self._clip_temp_files):
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
            self._clip_temp_files.discard(p)
        try:
            import tempfile
            tmpdir = os.path.join(tempfile.gettempdir(), 'filetruth_clip')
            if os.path.isdir(tmpdir) and not os.listdir(tmpdir):
                os.rmdir(tmpdir)
        except Exception:
            pass

    def _on_close(self):
        self._cleanup_clip_temps()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _show_heatmap(self):
        path = self._current_path()
        if not path:
            messagebox.showinfo(tr('提示'), tr('请先在列表里选中一张图片'))
            return
        rep = self.reports.get(path)
        if rep is None:
            messagebox.showinfo(tr('提示'), tr('请等待分析完成后再查看热力图'))
            return
        if rep.kind not in ('jpeg', 'png', 'webp', 'bmp'):
            messagebox.showinfo(tr('提示'), tr('热力图仅支持 JPEG/PNG/WebP/BMP 图片'))
            return
        outdir = None
        try:
            import tempfile
            from .screenshot_check import render_heatmap, render_forensic_maps
            outdir = tempfile.mkdtemp(prefix='filetruth_heatmap_')
            stem = safe_display_text(os.path.splitext(os.path.basename(path))[0])
            out = os.path.join(outdir, stem + '_heatmap.png')
            stats = render_heatmap(path, out, kind=rep.kind)
            maps = None
            try:
                maps = render_forensic_maps(path, outdir, kind=rep.kind)
            except Exception:
                maps = None
        except Exception as e:
            if outdir:
                shutil.rmtree(outdir, ignore_errors=True)
            messagebox.showerror(tr('生成热力图失败'), str(e))
            return
        win = tk.Toplevel(self.root)
        win.title(tr('图片取证线索 · ') + safe_display_text(os.path.basename(path)))
        win.configure(bg=BG)
        win.geometry('1220x700')
        tip = tr('热力图暖色（黄/红）表示局部纹理或重压缩误差更异常。ELA 与 JPEG Ghost 仅为调查线索，可能导致误判，不能单独作为二次保存或篡改的绝对证据。')
        nreg = len(stats.get('regions') or [])
        tk.Label(win, text=tip + tr('  异常区域数: ') + str(nreg), font=('Microsoft YaHei UI', 10), bg=BG, fg='#374151', anchor='w', justify='left', wraplength=1180).pack(fill='x', padx=14, pady=(12, 6))
        row = tk.Frame(win, bg=BG)
        row.pack(fill='both', expand=True, padx=10, pady=4)
        panels = [(tr('可疑区域热力图'), out, stats.get('width', 1), stats.get('height', 1))]
        if maps:
            panels.append((tr('ELA 错误水平分析'), maps['ela_path'], stats.get('width', 1), stats.get('height', 1)))
            panels.append((tr('JPEG Ghost 双压缩估计'), maps['ghost_path'], stats.get('width', 1), stats.get('height', 1)))
        photos = []
        for title, png_path, w, h in panels:
            col = tk.Frame(row, bg=BG)
            col.pack(side='left', fill='both', expand=True, padx=4)
            tk.Label(col, text=title, font=('Microsoft YaHei UI', 10, 'bold'), bg=BG, fg='#111827').pack(pady=(0, 4))
            try:
                photo = tk.PhotoImage(file=png_path)
                max_w, max_h = 390, 520
                factor = _preview_subsample_factor(photo.width() or w, photo.height() or h, max_w, max_h)
                if factor > 1:
                    photo = photo.subsample(factor, factor)
                lbl = tk.Label(col, image=photo, bg='#111827')
                lbl.image = photo
                lbl.pack()
                photos.append(photo)
            except Exception as e:
                tk.Label(col, text=tr('预览加载失败，但线索图文件已生成: ') + png_path + ' (' + str(e) + ')', font=('Microsoft YaHei UI', 9), bg=BG, fg='#b45309', wraplength=360, justify='left').pack(padx=4, pady=6)
        win._photos = photos
        if maps:
            info_txt = tr('ELA 参考质量 Q≈') + str(maps['ela']['quality']) + tr('，平均误差 ') + str(maps['ela']['mean_error']) + tr('；JPEG Ghost 估计质量 Q≈') + str(maps['jpeg_ghost']['best_quality']) + tr('，最小误差 ') + str(maps['jpeg_ghost']['min_error'])
            tk.Label(win, text=info_txt, font=('Microsoft YaHei UI', 9), bg=BG, fg='#6b7280', anchor='w').pack(fill='x', padx=14, pady=(2, 0))
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', padx=14, pady=10)
        def _cleanup_heat():
            shutil.rmtree(outdir, ignore_errors=True)
        def close_heat():
            try:
                win.destroy()
            finally:
                _cleanup_heat()
        def save_heat():
            dst_dir = filedialog.askdirectory(title=tr('选择保存线索图的文件夹'))
            if not dst_dir:
                return
            try:
                targets = [(out, stem + '_heatmap.png')]
                if maps:
                    targets.append((maps['ela_path'], stem + '_ela.png'))
                    targets.append((maps['ghost_path'], stem + '_jpeg_ghost.png'))
                blocked = list(self.path_to_iid.keys()) + [path]
                planned = []
                for src, name in targets:
                    dst = _unique_save_path(dst_dir, name, blocked + planned)
                    planned.append(dst)
                for (src, name), dst in zip(targets, planned):
                    with open(src, 'rb') as fi, open(dst, 'wb') as fo:
                        fo.write(fi.read())
                self._set_status(tr('线索图已保存: ') + safe_display_text(dst_dir))
            except Exception as e:
                messagebox.showerror(tr('保存失败'), str(e))
        tk.Button(btns, text=tr('保存线索图…'), command=save_heat, font=('Microsoft YaHei UI', 10), bg='#2563eb', fg='white', activebackground='#1d4ed8', activeforeground='white', relief='flat', padx=14, pady=5, cursor='hand2').pack(side='left')
        tk.Button(btns, text=tr('关闭'), command=close_heat, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=14, pady=5, cursor='hand2').pack(side='right')
        win.protocol('WM_DELETE_WINDOW', close_heat)
        win.bind('<Destroy>', lambda e: _cleanup_heat() if str(e.widget) == str(win) else None, add='+')

    def _compare_folders(self):
        a = filedialog.askdirectory(title=tr('选择文件夹 A（旧版本或基准）'))
        if not a:
            return
        b = filedialog.askdirectory(title=tr('选择文件夹 B（新版本或待核对）'))
        if not b:
            return
        self._set_status(tr('正在对比文件夹…'))
        self.root.update_idletasks()
        try:
            from .tree_compare import compare_trees, export_tree_compare_html, render_tree_compare
            res = compare_trees(a, b)
        except Exception as e:
            self._set_status(tr('就绪'))
            messagebox.showerror(tr('文件夹对比失败'), str(e))
            return
        text = render_tree_compare(res)
        heading = tr('文件夹 A: ') + res['a'] + chr(10) + tr('文件夹 B: ') + res['b']
        def save_html():
            dst = filedialog.asksaveasfilename(title=tr('导出文件夹对比报告'), defaultextension='.html', filetypes=[(tr('HTML 报告'), '*.html')], initialfile='filetruth_tree_compare.html')
            if not dst:
                return
            try:
                blocked = any(_same_target(dst, e[k]) for e in res['entries'] for k in ('path_a', 'path_b') if e.get(k))
                if blocked or output_conflicts_with_input_tree(dst, [a, b]):
                    messagebox.showerror(tr('保存失败'), tr('输出路径不能与输入文件相同，请换一个文件名'))
                    return
                export_tree_compare_html(res, dst)
                messagebox.showinfo(tr('导出完成'), tr('已导出文件夹对比报告:') + chr(10) + dst)
            except Exception as e:
                messagebox.showerror(tr('导出失败'), str(e))
        self._show_text_window(tr('文件夹对比结果'), heading, text, tr('导出 HTML…'), save_html)
        self._set_status(tr('文件夹对比完成'))

    def _open_history(self):
        try:
            from .history import diff_latest, list_scans, record_scan, render_diff
        except Exception as e:
            messagebox.showerror(tr('历史台账'), str(e))
            return
        win = tk.Toplevel(self.root)
        win.title(tr('文件历史台账'))
        win.geometry('900x620')
        win.configure(bg=BG)
        tk.Label(win, text=tr('本地文件历史台账'), font=('Microsoft YaHei UI', 13, 'bold'), bg=BG, fg='#111827').pack(anchor='w', padx=14, pady=(12, 2))
        tk.Label(win, text=tr('记录文件夹快照（保存每个文件的 SHA256 与结构事实），之后可对比当前文件夹，查看某个文件何时变了什么。'), font=('Microsoft YaHei UI', 9), bg=BG, fg='#6b7280', wraplength=860, justify='left').pack(anchor='w', padx=14, pady=(0, 8))
        bar = tk.Frame(win, bg=BG)
        bar.pack(fill='x', padx=14, pady=(0, 8))
        cols = ('id', 'time', 'root', 'count')
        tree = ttk.Treeview(win, columns=cols, show='headings', height=9, selectmode='browse')
        tree.heading('id', text='#')
        tree.heading('time', text=tr('记录时间'))
        tree.heading('root', text=tr('文件夹'))
        tree.heading('count', text=tr('文件数'))
        tree.column('id', width=45, anchor='center')
        tree.column('time', width=145, anchor='w')
        tree.column('root', width=560, anchor='w')
        tree.column('count', width=65, anchor='e')
        tree.pack(fill='x', padx=14)
        out = tk.Text(win, wrap='word', font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', relief='flat', padx=10, pady=8)
        sb = ttk.Scrollbar(win, orient='vertical', command=out.yview)
        out.configure(yscrollcommand=sb.set)
        out.pack(fill='both', expand=True, padx=14, pady=8)
        def write_out(t):
            out.configure(state='normal')
            out.delete('1.0', 'end')
            out.insert('1.0', t)
            out.configure(state='disabled')
        def refresh():
            for iid in tree.get_children():
                tree.delete(iid)
            try:
                for sc in list_scans():
                    tree.insert('', 'end', values=(sc['id'], sc['ts'], sc['root'], sc['file_count']))
            except Exception as e:
                write_out(tr('读取台账失败: ') + str(e))
        def do_record():
            folder = filedialog.askdirectory(title=tr('选择要记录快照的文件夹'), parent=win)
            if not folder:
                return
            win.configure(cursor='watch')
            win.update_idletasks()
            try:
                info = record_scan(folder)
                refresh()
                write_out(tr('已记录快照 #') + f"{info['id']}" + tr('：') + info['root'] + tr('（') + f"{info['file_count']}" + tr(' 个文件，') + info['ts'] + tr('）'))
            except Exception as e:
                write_out(tr('记录快照失败: ') + str(e))
            finally:
                win.configure(cursor='')
        def do_diff():
            folder = filedialog.askdirectory(title=tr('选择要对比当前状态的文件夹'), parent=win)
            if not folder:
                return
            win.configure(cursor='watch')
            win.update_idletasks()
            try:
                res = diff_latest(folder)
                if res is None:
                    write_out(tr('该文件夹还没有历史快照，请先点击「记录快照」'))
                else:
                    write_out(render_diff(res))
            except Exception as e:
                write_out(tr('历史对比失败: ') + str(e))
            finally:
                win.configure(cursor='')
        tk.Button(bar, text=tr('记录快照…'), command=do_record, font=('Microsoft YaHei UI', 10), bg='#2563eb', fg='white', activebackground='#1d4ed8', activeforeground='white', relief='flat', padx=12, pady=5, cursor='hand2').pack(side='left')
        tk.Button(bar, text=tr('对比当前状态…'), command=do_diff, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2').pack(side='left', padx=(8, 0))
        tk.Button(bar, text=tr('刷新'), command=refresh, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2').pack(side='left', padx=(8, 0))
        tk.Button(bar, text=tr('关闭'), command=win.destroy, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', activebackground='#e5e7eb', relief='flat', padx=12, pady=5, cursor='hand2').pack(side='right')
        refresh()

    def _make_manifest_file(self):
        choice = messagebox.askyesnocancel(tr('生成校验清单'), tr('是否为整个文件夹生成校验清单？是：选择文件夹；否：选择单个文件'))
        if choice is None:
            return
        if choice:
            d = filedialog.askdirectory(title=tr('选择要生成校验清单的文件夹'))
        else:
            d = filedialog.askopenfilename(title=tr('选择要生成校验清单的单个文件'))
        if not d:
            return
        dst = filedialog.asksaveasfilename(title=tr('保存校验清单'), defaultextension='.txt', initialfile='SHA256SUMS.txt', filetypes=[(tr('SHA256SUMS 文本或 CSV'), '*.txt *.csv')])
        if not dst:
            return
        fmt = 'csv' if dst.lower().endswith('.csv') else 'sha256sum'
        try:
            info = make_manifest(d, dst, fmt)
            self._set_status(tr('校验清单已生成') + f" ({info['count']})")
            messagebox.showinfo(tr('校验清单已生成'), tr('文件数量: ') + str(info['count']) + '\n' + tr('格式: ') + info['format'] + '\n' + tr('清单 SHA256: ') + info['sha256'] + '\n' + tr('路径: ') + safe_display_text(info['path']))
        except Exception as e:
            messagebox.showerror(tr('生成校验清单失败'), str(e))

    def _show_timeline(self):
        path = self._current_path()
        if not path:
            messagebox.showinfo(tr('提示'), tr('请先在列表里选中一个文件'))
            return
        rep = self.reports.get(path)
        if rep is None:
            messagebox.showinfo(tr('提示'), tr('请等待分析完成后再查看时间线'))
            return
        tl = getattr(rep, 'timeline', None) or {}
        events = tl.get('events') or []
        if not events:
            messagebox.showinfo(tr('提示'), tr('该文件没有可用的时间线事件'))
            return
        win = tk.Toplevel(self.root)
        win.title(tr('文件时间线 · ') + safe_display_text(os.path.basename(path)))
        win.configure(bg=BG)
        win.geometry('940x620')
        tk.Label(win, text=tr('文档身份卡：把文件系统时间与内容元数据时间放在同一条时间轴上，自动标出矛盾点。'), font=('Microsoft YaHei UI', 10), bg=BG, fg='#374151', anchor='w').pack(fill='x', padx=14, pady=(12, 4))
        cv = tk.Canvas(win, bg=CARD, height=280, highlightbackground=BORDER, highlightthickness=1)
        cv.pack(fill='x', padx=14, pady=6)
        ts_vals = [e.get('ts') for e in events if isinstance(e.get('ts'), (int, float))]
        tmin = min(ts_vals) if ts_vals else 0
        tmax = max(ts_vals) if ts_vals else 1
        span = max(1.0, tmax - tmin)
        w = 900
        y_mid = 140
        cv.create_line(40, y_mid, w, y_mid, fill='#94a3b8', width=2)
        for i, ev in enumerate(events[:24]):
            ts = ev.get('ts')
            if isinstance(ts, (int, float)):
                x = 50 + int((ts - tmin) / span * (w - 100))
            else:
                x = 50 + int((i / float(max(1, len(events)))) * (w - 100))
            up = (i % 2 == 0)
            y = y_mid - 55 if up else y_mid + 55
            cv.create_line(x, y_mid, x, y, fill='#64748b', width=1)
            cv.create_oval(x - 5, y_mid - 5, x + 5, y_mid + 5, fill='#2563eb', outline='white')
            txt = (str(ev.get('time') or '') + '\n' + str(ev.get('label') or ''))[:70]
            cv.create_text(x, y, text=txt, width=150, font=('Microsoft YaHei UI', 8), fill='#1f2937', anchor='s' if up else 'n')
        box = tk.Text(win, wrap='word', font=('Microsoft YaHei UI', 9), bg=CARD, fg='#111827', relief='flat', padx=10, pady=8)
        sb = ttk.Scrollbar(win, orient='vertical', command=box.yview)
        box.configure(yscrollcommand=sb.set)
        lines = []
        anomalies = tl.get('anomalies') or []
        lines.append(tr('矛盾点 / 提示:') + ('  ' + str(len(anomalies)) if anomalies else '  ' + tr('未发现明显矛盾')))
        for an in anomalies:
            lines.append('  [' + str(an.get('level', 'info')) + '] ' + str(an.get('title', '')) + (' — ' + str(an.get('detail', '')) if an.get('detail') else ''))
        lines.append('')
        lines.append(tr('全部时间事件:'))
        for ev in events:
            lines.append('  ' + str(ev.get('time') or '') + '  ' + str(ev.get('label') or '') + '  [' + str(ev.get('source') or '') + ']')
        box.insert('1.0', '\n'.join(lines))
        box.configure(state='disabled')
        box.pack(side='left', fill='both', expand=True, padx=(14, 0), pady=(4, 12))
        sb.pack(side='right', fill='y', pady=(4, 12), padx=(0, 14))
        tk.Button(win, text=tr('关闭'), command=win.destroy, font=('Microsoft YaHei UI', 10), bg=CARD, fg='#111827', relief='flat', padx=14, pady=5, cursor='hand2').place(relx=0.93, rely=0.94)

    def _make_case_file(self):
        path = self._current_path()
        if not path:
            messagebox.showinfo(tr('提示'), tr('请先在列表里选中一个文件'))
            return
        dst = filedialog.asksaveasfilename(title=tr('保存证据包'), defaultextension='.ftcase', initialfile=safe_display_text(os.path.splitext(os.path.basename(path))[0]) + '.ftcase', filetypes=[(tr('FileTruth 证据包'), '*.ftcase')])
        if not dst:
            return
        if _same_target(dst, path) or any(_same_target(dst, p) for p in self.path_to_iid):
            messagebox.showerror(tr('保存失败'), tr('输出路径不能与输入文件相同，请换一个文件名'))
            return
        try:
            info = create_case(path, dst)
            self._set_status(tr('证据包已生成: ') + safe_display_text(os.path.basename(dst)))
            messagebox.showinfo(tr('证据包已生成'), tr('证据包: ') + info['case'] + '\n' + tr('整包 SHA256: ') + info['package_sha256'] + '\n' + tr('证据文件数: ') + str(len(info['artifacts'])))
        except Exception as e:
            messagebox.showerror(tr('生成证据包失败'), str(e))

    def _verify_case_file(self):
        src = filedialog.askopenfilename(title=tr('选择要复验的 .ftcase 证据包'), filetypes=[(tr('FileTruth 证据包'), '*.ftcase')])
        if not src:
            return
        try:
            res = verify_case(src)
        except Exception as e:
            messagebox.showerror(tr('证据包复验失败'), str(e))
            return
        if res['valid']:
            messagebox.showinfo(tr('证据包复验通过'), tr('清单、报告和证据文件均未被改动。') + '\n' + tr('整包 SHA256: ') + res['package_sha256'] + '\n' + tr('内容摘要 SHA256: ') + str(res['content_sha256']))
        else:
            messagebox.showwarning(tr('证据包复验未通过'), tr('发现以下问题:') + '\n- ' + '\n- '.join(safe_display_text(str(e)) for e in res['errors'][:10]))

    def _export_video_frames(self):
        path = self._current_path()
        if not path:
            messagebox.showinfo(tr('提示'), tr('请先在列表里选中一个视频文件'))
            return
        rep = self.reports.get(path)
        if rep is None:
            messagebox.showinfo(tr('提示'), tr('请等待分析完成后再导出视频帧'))
            return
        if rep.kind != 'mp4':
            messagebox.showinfo(tr('提示'), tr('视频帧缩略图仅支持 MP4/MOV 视频'))
            return
        d = filedialog.askdirectory(title=tr('选择保存视频帧缩略图的文件夹'))
        if not d:
            return
        try:
            from .video_frames import export_video_thumbnails
            vf = getattr(rep, 'video_frames', None) or {}
            times = list(vf.get('scenes') or [])[:6] if vf.get('decoded') and vf.get('scenes') else None
            frames = export_video_thumbnails(path, d, times=times, max_frames=6)
            self._set_status(tr('视频帧缩略图已保存: ') + safe_display_text(d))
            messagebox.showinfo(tr('视频帧缩略图已保存'), tr('已导出 ') + str(len(frames)) + tr(' 张缩略图到 ') + safe_display_text(d))
        except Exception as e:
            messagebox.showerror(tr('导出视频帧失败'), str(e))

    def _set_status(self, text):
        self.status.configure(text=text)

    def _pick_files(self):
        paths = filedialog.askopenfilenames(title=tr('选择要检测的文件'))
        for p in paths:
            self.add_file(p)

    def _pick_folder(self):
        folder = filedialog.askdirectory(title=tr('选择要扫描的文件夹（递归扫描）'))
        if folder:
            self.add_path(folder)

    def _on_drop(self, event):
        try:
            paths = self.root.tk.splitlist(event.data)
        except Exception:
            paths = str(event.data).split()
        for p in paths:
            p = p.strip('{}')
            self.add_path(p)
        return event.action if hasattr(event, 'action') else None

    def add_path(self, path):
        path = os.path.abspath(path)
        if os.path.isdir(path):
            try:
                files = collect_files([path], recursive=True)
            except Exception:
                files = []
            if not files:
                self._set_status(tr('文件夹里没有可扫描的文件'))
                return
            for fp in files:
                self.add_file(fp)
            self._set_status(tr('已加入文件夹 ') + safe_display_text(os.path.basename(path)) + tr('：') + f'{len(files)}' + tr(' 个文件'))
        elif os.path.isfile(path):
            self.add_file(path)

    def add_file(self, path):
        path = os.path.abspath(path)
        if path in self.path_to_iid:
            iid = self.path_to_iid[path]
            self.tree.selection_set(iid)
            self.tree.see(iid)
            return
        self.counter += 1
        iid = f'row{self.counter}'
        try:
            size = os.path.getsize(path)
            size_txt = human_size(size)
        except Exception:
            size_txt = '?'
        self.path_to_iid[path] = iid
        self.iid_to_path[iid] = path
        self.tree.insert('', 'end', iid=iid, values=(safe_display_text(os.path.basename(path)), tr('分析中…'), tr('…'), size_txt), tags=('pending',))
        self._set_status(tr('正在分析: ') + safe_display_text(os.path.basename(path)))
        self.tasks.put(path)

    def _worker_loop(self):
        while True:
            path = self.tasks.get()
            if path is None:
                return
            try:
                rep = analyze_file(path)
                self.queue.put(('done', path, rep))
            except Exception as e:
                self.queue.put(('error', path, f'{type(e).__name__}: {e}'))

    def _poll(self):
        changed = False
        try:
            while True:
                kind, path, payload = self.queue.get_nowait()
                iid = self.path_to_iid.get(path)
                if iid is None:
                    continue
                if kind == 'done':
                    rep = payload
                    self.errors.pop(path, None)
                    self.reports[path] = rep
                    self.tree.item(iid, values=(safe_display_text(os.path.basename(path)), rep.kind_label, VERDICT_LABEL[rep.verdict], human_size(rep.size)), tags=(rep.verdict,))
                    sel = self.tree.selection()
                    if not sel:
                        self.tree.selection_set(iid)
                        self._on_select(None)
                    elif iid in sel:
                        self._on_select(None)
                else:
                    self.reports.pop(path, None)
                    self.errors[path] = str(payload)
                    try:
                        size_txt = human_size(os.path.getsize(path)) if os.path.exists(path) else '?'
                    except Exception:
                        size_txt = '?'
                    self.tree.item(iid, values=(safe_display_text(os.path.basename(path)), tr('分析失败'), tr('错误'), size_txt), tags=('danger',))
                    self._set_status(tr('分析失败: ') + safe_display_text(os.path.basename(path)))
                    if iid in self.tree.selection():
                        self._on_select(None)
                changed = True
        except queue.Empty:
            pass
        if changed:
            self._set_status(tr('已分析 ') + f'{len(self.reports)}' + tr(' 个文件'))
        self.root.after(80, self._poll)

    def _current_path(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.iid_to_path.get(sel[0])

    def _on_select(self, event=None):
        path = self._current_path()
        if not path:
            return
        rep = self.reports.get(path)
        if rep is None:
            err = self.errors.get(path)
            if err:
                self._write_detail([(tr('分析失败') + '\n', 'danger'), (err + '\n', 'dim')])
            else:
                self._write_detail([(tr('正在分析，请稍候…\n'), 'dim')])
            return
        self._write_detail(render_segments(rep))

    def _write_detail(self, segs):
        self.detail.configure(state='normal')
        self.detail.delete('1.0', 'end')
        for text, tag in segs:
            self.detail.insert('end', text, tag)
        self.detail.configure(state='disabled')
        self.detail.yview_moveto(0)

    def _append_detail(self, segs):
        self.detail.configure(state='normal')
        self.detail.insert('end', '\n')
        for text, tag in segs:
            self.detail.insert('end', text, tag)
        self.detail.configure(state='disabled')
        self.detail.see('end')

    def _check_hash(self):
        path = self._current_path()
        rep = self.reports.get(path) if path else None
        if rep is None:
            messagebox.showinfo(tr('提示'), tr('请先选择一个已分析完成的文件'))
            return
        expected = self.hash_entry.get().strip()
        if not expected:
            messagebox.showinfo(tr('提示'), tr('请先把官方或原始文件的哈希值粘贴到输入框'))
            return
        lvl, title, detail = compare_with_hash(rep, expected)
        segs = [(tr('\n—— 哈希核对 ——\n'), 'h2'), (f'[{title}] {detail}\n', lvl)]
        self._append_detail(segs)
        self._set_status(title)

    def _copy_sha(self):
        path = self._current_path()
        rep = self.reports.get(path) if path else None
        if rep is None:
            messagebox.showinfo(tr('提示'), tr('请先选择文件'))
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(rep.hashes.get('sha256', ''))
        self._set_status(tr('SHA256 已复制到剪贴板'))

    def _pick_compare(self):
        path = self._current_path()
        if not path:
            messagebox.showinfo(tr('提示'), tr('请先在列表里选中一个文件'))
            return
        other = filedialog.askopenfilename(title=tr('选择用于比对的另一个文件'))
        if not other:
            return
        try:
            res = compare_files(path, other)
        except Exception as e:
            messagebox.showerror(tr('比对失败'), str(e))
            return
        text = render_compare(res)
        segs = [(tr('\n—— 与 {} 比对 ——\n').format(safe_display_text(os.path.basename(other))), 'h2'), (text + '\n', 'ok' if res['same'] else 'danger')]
        self._append_detail(segs)
        messagebox.showinfo(tr('比对结果'), text)

    def _export_report(self):
        if not self.reports:
            messagebox.showinfo(tr('提示'), tr('还没有分析完成的文件'))
            return
        out = filedialog.asksaveasfilename(title=tr('导出报告'), defaultextension='.html', filetypes=[(tr('HTML 报告'), '*.html'), (tr('CSV 表格'), '*.csv')], initialfile='filetruth_report.html')
        if not out:
            return
        try:
            loaded = set(self.reports.keys()) | set(self.errors.keys()) | set(self.path_to_iid.keys())
            if any(_same_target(out, p) for p in loaded):
                messagebox.showerror(tr('导出失败'), tr('输出路径不能与输入文件相同，请换一个文件名'))
                return
            if out.lower().endswith('.csv'):
                export_csv(list(self.reports.values()), out)
            else:
                export_html(list(self.reports.values()), out)
        except Exception as e:
            messagebox.showerror(tr('导出失败'), str(e))
            return
        messagebox.showinfo(tr('导出完成'), tr('已导出 ') + f'{len(self.reports)}' + tr(' 个文件的报告:\n') + safe_display_text(out))
        self._set_status(tr('报告已导出: ') + safe_display_text(os.path.basename(out)))

    def _verify_manifest_file(self):
        mf = filedialog.askopenfilename(title=tr('选择哈希清单（sha256sum / Get-FileHash 文本）'), filetypes=[(tr('哈希清单'), '*.txt *.sha256 *.md5 *.sha1 *.csv'), (tr('所有文件'), '*.*')])
        if not mf:
            return
        try:
            res = verify_manifest(mf)
        except Exception as e:
            messagebox.showerror(tr('核对失败'), str(e))
            return
        s = res['summary']
        segs = [(tr('\n—— 哈希清单核对: {} ——\n').format(safe_display_text(os.path.basename(mf))), 'h2'), (tr('共 ') + f"{len(res['entries'])}" + tr(' 条：一致 ') + f"{s['ok']}" + tr('，不一致 ') + f"{s['mismatch']}" + tr('，缺失 ') + f"{s['missing']}" + tr('，格式错误 ') + f"{s['bad_format']}" + '\n', 'dim')]
        for e in res['entries'][:300]:
            tag = 'ok' if e['status'] == 'ok' else 'danger' if e['status'] == 'mismatch' else 'warn'
            line = f"[{MANIFEST_LABEL.get(e['status'], e['status'])}] {e['name']}\n"
            if e['status'] == 'mismatch':
                line += tr('        期望 ') + f"{e['expected']}" + tr('\n        实际 ') + f"{e['actual']}" + '\n'
            segs.append((line, tag))
        self._append_detail(segs)
        self._set_status(tr('清单核对: 一致 ') + f"{s['ok']}" + tr(' / 不一致 ') + f"{s['mismatch']}" + tr(' / 缺失 ') + f"{s['missing']}")
        messagebox.showinfo(tr('核对结果'), tr('清单共 ') + f"{len(res['entries'])}" + tr(' 条\n一致 ') + f"{s['ok']}" + tr('，不一致 ') + f"{s['mismatch']}" + tr('，缺失 ') + f"{s['missing']}" + tr('，格式错误 ') + f"{s['bad_format']}")

    def _toggle_menu(self):
        want = bool(self.menu_var.get())
        try:
            if want:
                shellmenu.install()
            else:
                shellmenu.uninstall()
        except Exception as e:
            self.menu_var.set(not want)
            messagebox.showerror(tr('右键菜单'), str(e))
            return
        self._set_status(tr('右键菜单已开启') if want else tr('右键菜单已关闭'))

    def _clear(self):
        self._cleanup_clip_temps()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.reports.clear()
        self.errors.clear()
        self.path_to_iid.clear()
        self.iid_to_path.clear()
        self.counter = 0
        self._write_detail([])
        self._set_status(tr('就绪'))

def main(paths=None):
    if os.name == 'nt':
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = None
    if HAS_DND and sys.platform == 'win32':
        try:
            root = TkinterDnD.Tk()
        except Exception:
            root = None
    if root is None:
        root = tk.Tk()
    try:
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('Treeview', font=('Microsoft YaHei UI', 10), rowheight=28)
        style.configure('Treeview.Heading', font=('Microsoft YaHei UI', 9, 'bold'))
    except Exception:
        pass
    app = App(root)
    try:
        root.protocol('WM_DELETE_WINDOW', app._on_close)
    except Exception:
        pass
    for p in paths or []:
        app.add_path(p)
    try:
        root.mainloop()
    finally:
        app._cleanup_clip_temps()
    return 0
if __name__ == '__main__':
    main()
