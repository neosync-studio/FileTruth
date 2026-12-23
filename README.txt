FileTruth 文件真伪检测工具 0.3.4（预览版）
================================================
提示：英文说明见 README.md。

一、这是什么
纯本地运行的文件真伪检测工具，不上传任何文件、不联网。
拖入文件或点击选择，几秒内给出「未见明显篡改痕迹 / 存在可疑痕迹 / 高风险」的结论，
并列出每一项判断依据。支持批量拖入多个文件、扫描整个文件夹、核对哈希清单、导出报告。
0.3.0 新增：截图鉴伪线索与热力图、剪贴板粘贴截图、文件夹 A/B 对比、本地 SQLite 文件历史台账、
MP4/MOV/MP3 容器与标签取证。
0.3.1 修复哈希清单解析：支持 GNU --tag / BSD 括号前带空格的格式、UTF-8 BOM 清单、
Windows PowerShell 5.1 重定向生成的 UTF-16 LE 清单；清单解析到 0 条有效条目时明确报错并返回退出码 3，不再静默通过。
0.3.2 加强对抗输入与导出安全：修复 PE 文件内嵌 %PDF- 字符串被误判为 PDF 的问题；修复 MP4 前置 free box 导致检测被绕过的问题；将 PDF 流剥离改为线性耗时；限制 PNG zTXt、ZIP 成员、MP4 盒、JPEG 段与 ID3v2 帧的解压/内存放大；对 CSV 中以公式字符开头的单元格加单引号前缀；CLI 与 GUI 导出拒绝覆盖输入文件（包括通过符号链接指向输入文件）。
0.3.3 修复硬链接绕过：输出路径如果是指向输入文件的硬链接，CLI 与 GUI 导出同样拒绝写入。
0.3.4 修复两处解析回归：PNG 数据块超过 100000 上限提前停止解析时，不再误报全部数据块 CRC 校验通过，并继续检查 IEND 之后的附加数据（找不到 IEND 时给出警告）；MP4 检测不再受前 64 个 free box 限制，并支持识别以 styp 开头、包含 moof 的 DASH/fMP4 分片，不再误报缺少 moov 盒。

二、怎么用
界面语言支持 English（默认）、简体中文、日本語。
首次打开图形界面时会弹出语言选择框，三选一后写入配置文件并记住：
Windows 为 %USERPROFILE%\.filetruth\config.json，Linux / macOS 为 ~/.filetruth/config.json。
之后不会再弹窗。临时切换或修改默认语言：
  python -m filetruth --lang en|zh|ja 参数...   （仅本次生效）
  python -m filetruth --set-lang en|zh|ja       （保存为默认语言）
环境变量 FILETRUTH_LANG 可临时覆盖语言，FILETRUTH_CONFIG_DIR 可改配置目录。

1. 双击 run_gui.bat 打开图形界面。
2. 把文件或文件夹拖进窗口，或点「选择文件…」「选择文件夹…」。
3. 左侧点选文件，右侧查看详细报告。
4. 底部可以粘贴官方哈希（MD5 / SHA1 / SHA256）点「核对哈希」；
   也可以点「与另一文件比对…」做逐字节对比；
   点「复制 SHA256」可把当前文件的 SHA256 复制到剪贴板。
5. 点「校验哈希清单…」选择 SHA256SUMS.txt 之类的清单文件，逐个核对并显示一致 / 不一致 / 缺失。
6. 点「导出报告…」把当前结果导出为 HTML 报告或 CSV 表格。
7. 右下角「资源管理器右键菜单」复选框是右键菜单的开关（默认关闭），
   勾选即在当前用户注册表写入右键菜单项，取消勾选即删除，不需要管理员权限。
8. 第二排工具栏是新增功能：
   「粘贴截图」从系统剪贴板读取图片并加入分析列表；
   「截图热力图…」显示叠加热力图（暖色表示局部纹理或 JPEG 重压缩误差更异常，蓝/黑表示低差异），可保存为 PNG；
   「文件夹对比…」对两个文件夹逐文件计算 SHA256，列出新增 / 删除 / 内容已改 / 仅时间变化，并可导出 HTML；
   「历史台账…」把文件夹快照记录进 SQLite（默认 Windows 为 %USERPROFILE%\.filetruth\history.db，
   Linux / macOS 为 ~/.filetruth/history.db，可用 FILETRUTH_CONFIG_DIR 改目录），
   之后可对比当前文件夹，查看某个文件何时变了大小、结论或哪些结构事实字段。

命令行用法（run_cli.bat 或 .venv\Scripts\python.exe -m filetruth）：
  python -m filetruth 文件或文件夹路径
  python -m filetruth 文件 --json
  python -m filetruth 文件 --expect 官方SHA256
  python -m filetruth 文件 --compare 原始文件
  python -m filetruth 文件夹 --html report.html --csv report.csv
  python -m filetruth --verify SHA256SUMS.txt [--base 基准目录]
  python -m filetruth --context-menu status
  python -m filetruth 图片路径 --heatmap heatmap.png
  python -m filetruth --compare-tree 文件夹A 文件夹B [--tree-html tree.html]
  python -m filetruth --history record --history-dir 文件夹
  python -m filetruth --history list [--json]
  python -m filetruth --history diff --history-dir 文件夹

命令行退出码：
  0  未见明显篡改痕迹（或清单核对全部一致）
  1  存在可疑痕迹
  2  高风险（疑似篡改或伪装），或哈希不一致 / 比对不一致 / 清单有不一致或缺失
  3  用法错误或文件无法读取，或哈希清单没有可识别的条目

三、能检测什么
1. 图片（JPG / PNG / GIF / BMP / WebP / TIFF）
   · 是否被编辑软件处理过：EXIF Software、XMP CreatorTool、JPEG APP13（Photoshop 元数据段）
   · 是否经过二次保存：修改时间晚于拍摄时间、XMP 编辑历史
   · PNG 每个数据块的 CRC 校验，被改动过的块会直接报出来
   · 图片末尾是否追加了额外数据（可能藏了压缩包、程序、另一张图）
   · 是否带 GPS 定位、作者、版权信息
   · 是否带 AI 生成元数据（Stable Diffusion / ComfyUI 的 parameters、prompt 等）
   · 是否包含 C2PA 内容凭证
   · JPEG 是否缺少结束标记（被截断）
   · JPEG 量化表指纹：从 DQT 表估算原始压缩质量 Q，识别是否为标准 libjpeg 表，
     并给出亮度表指纹（不同软件/不同保存质量会留下不同指纹）
   · EXIF 缩略图取证：把内嵌缩略图与主图缩放后做灰度比对，判断缩略图是否还是原始画面
     （换图、大面积修图后常出现「主图变了、缩略图没变」）
   · 缩略图与主图的 JPEG 量化表对比：质量不同说明主图在生成缩略图后被重新压缩保存过

2. PDF 文档
   · 是否有多次保存 / 增量更新（多个 %%EOF、/Prev）：电子合同、票据被二次修改的典型痕迹
   · 修改时间是否晚于创建时间
   · 作者、标题、创建软件、生成器
   · 是否含 JavaScript、打开自动执行动作、外部程序启动指令
   · 是否内嵌附件、自动提交表单、注释、表单、加密、数字签名
   · 页数、PDF 版本

3. Windows 可执行文件（EXE / DLL / SYS 等 PE 文件）
   · 数字签名是否有效；签名后是否被改过（HashMismatch 直接判危险）
   · PE 头部校验和与文件内容是否一致
   · 扩展名与实际内容是否一致（比如 exe 改名成 jpg）
   · 是否加壳：节区熵值、可疑节区名、可写可执行节区、入口点异常
   · 编译时间戳、架构、子系统、导入的 DLL 列表、是否 .NET
   · 文件末尾是否附加了另一个程序或压缩包

4. Office 文档（docx / xlsx / pptx）与压缩包（zip / jar / apk）
   · 压缩包内文件 CRC 校验
   · 文档是否含 VBA 宏、嵌入对象
   · 创建者、最后修改者、创建时间、修改时间、修订次数、生成软件
   · 压缩包末尾是否追加了额外数据、是否含可执行文件、是否压缩炸弹

5. 旧版 Office（doc / xls / ppt）和 MSI（OLE 复合文档）
   · 是否疑似包含 VBA 宏工程

6. 通用能力（所有文件）
   · 文件类型识别（按文件头魔数，不轻信扩展名）
   · 扩展名与实际格式不符提醒、双扩展名伪装（如 invoice.pdf.exe）提醒
   · MD5 / SHA1 / SHA256
   · 与期望哈希比对、与另一个文件逐字节比对（首个差异位置和不同字节数）

7. 批量与清单
   · 递归扫描文件夹（自动跳过 .venv、.git、__pycache__、node_modules 等目录），
     用 4 个后台线程并行分析
   · 哈希清单核对：支持 sha256sum 格式（SHA256SUMS.txt，含二进制 * 标记）、
     GNU --tag / BSD 格式 SHA256 (文件名) = 哈希（算法与括号间空格可选）、PowerShell Get-FileHash 的表格与列表文本格式
   · 清单编码：UTF-8（带或不带 BOM）、带 BOM 的 UTF-16 LE / BE（含 Windows PowerShell 5.1 用 > 重定向生成的清单）、带 BOM 的 UTF-32
   · 清单中解析不到任何有效条目时明确报错（退出码 3），不再静默通过
   · 报告导出：HTML（汇总统计 + 可展开的逐文件检测明细）与 CSV（UTF-8 带 BOM，Excel 可直接打开）

8. 截图鉴伪线索与热力图（JPEG / PNG / WebP / BMP）
   · 图形界面支持「粘贴截图」直接从剪贴板读取截图并分析，不必先手动保存文件
   · 在分块网格上计算局部高频残差（纹理/噪声差异）与 JPEG 重压缩误差，聚合较大的异常块集群并报告像素区域
   · 生成叠加热力图 PNG：暖色（黄/红）表示异常程度更高，蓝/黑表示差异低，可在界面里预览并另存为 PNG
   · 没有相机厂商/型号 EXIF、尺寸符合常见截图时给出「可能是屏幕截图或转发图」的来源提示，
     但不把 EXIF 缺失当成篡改证据
   · 热力图只是取证线索：复杂纹理、拼图、局部缩放或截图本身的正常压缩都可能出现暖色区域，
     不能证明某个区域一定被修改

9. 视频与音频容器取证（MP4 / MOV / M4V / M4A / 3GP、MP3）
   · MP4/MOV 盒结构：ftyp 品牌、moov 位于 mdat 前还是后（流媒体优化）、多个 ftyp/moov 盒、
     mdat 或其它盒截断、末尾最后一个盒之后是否追加了额外数据
   · mvhd 创建/修改时间、时间倒挂（修改早于创建）、修改晚于创建、时长
   · 轨道数量与类型、视频尺寸、编码 fourcc（如 avc1 / hvc1）、编辑列表 edts/elst（剪辑或重新封装常见）
   · 元数据标签（©too 编码器、©swr/©enc 编码软件、标题、艺术家、专辑、日期、注释、设备厂商/型号）与 GPS 位置（©xyz）
   · 较大的 free/skip 填充块、C2PA / JUMBF 内容凭证
   · MP3：ID3v2 版本与帧（TSSE/TENC/TXXX 编码软件、标题、艺术家、专辑、年份、流派、注释、内嵌封面）、
     ID3v2 标签截断、ID3v1 与 APEv2 标签、MPEG 音频帧参数（Layer、比特率、采样率、声道）与约时长

10. 文件夹 A/B 对比与本地文件历史台账
   · 递归对比两个文件夹：相同 / 内容已改 / 仅 A 有 / 仅 B 有 / 仅时间变化（SHA256 相同但修改时间不同）；
     内容变化的文件附带大小、SHA256、首个差异偏移与差异字节数
   · 导出 HTML 对比报告，状态用颜色区分，文案随当前界面语言
   · SQLite 历史台账记录每次快照中每个文件的 SHA256、大小、修改时间、识别格式、判定结论与结构事实
   · 将文件夹当前状态与最新快照对比：检出新增、删除、内容修改、仅时间变化；
     对修改过的文件列出大小、结论与变化的结构事实字段（例如图片尺寸变化、新增检测发现）
   · 台账只保存在本机用户配置目录，不上传任何数据

四、结论分级
[正常] 通过的结构性检查
[提示] 值得知道的信息，不一定有问题
[注意] 可疑痕迹，建议核实来源
[危险] 高度可疑：伪装、被篡改或校验失败

五、重要说明（检测边界）
1. 本工具基于文件结构、元数据、校验和、数字签名做判断，属于痕迹分析，
   不能证明文件「绝对真实」，也不能证明「绝对伪造」。
2. 最可靠的验证方式仍是：和官方公布的 SHA256 比对，或确认数字签名有效。
3. 编辑软件痕迹只能说明「被编辑软件保存过」，不等于内容造假（正常修图也会有）。
4. 没有 EXIF / 没有签名 / 没有校验和 都不等于有问题，很多正常文件本来就没有。
5. PDF 含 JavaScript、增量更新等只提高可疑度，不等于恶意。
6. JPEG 质量估算来自量化表，非标准表不代表有问题（相机、手机、若干软件会用自家表）。
   EXIF 缩略图不一致、量化表差异属于可疑线索，裁切或轻度修图也可能触发提示。
7. 目前不解析 RAR / 7z 内部文件列表，不解析旧版 doc/xls 的作者等属性，未做单文件 exe 打包。
8. 截图鉴伪与 JPEG 一致性扫描采用轻量本地启发式（局部高频残差 + JPEG 重压缩误差），
   不引入重型 AI/ML 分割模型，不能证明某个区域一定被编辑；
   视频/音频检测停留在容器与标签层，不逐帧解码全部媒体流；
   文件夹对比按相对路径匹配，重命名会表现为一条删除加一条新增；
   历史快照按记录时的界面语言保存事实字段，切换语言后再对比可能影响字段名称匹配。
9. 对抗输入限制与导出安全（0.3.2）：
   PDF 流剥离为线性耗时，单个元数据字符串最多解析 64 KB；
   PNG 文本块单块最多 1 MB、合计最多 2 MB，PNG 数据块最多解析 100000 个；
   JPEG 最多解析 20000 个段、段负载合计最多 32 MB；
   MP4 每个容器最多解析 50000 个盒；ID3v2 最多解析 5000 帧；
   ZIP 解压后超过 256 MB，或解压后超过 50 MB 且压缩比大于 100 时，跳过全量 CRC 校验并给出提示；
   Office XML 与 JAR Manifest 单个成员最多读取 4 MB；
   超过 400 MB 的 ZIP 按文件路径打开以读取完整中央目录，末尾附加数据检查仍只使用前 400 MB；
   超过 6400 万像素的图片跳过完整解码与热力图生成，热力图输入文件上限 400 MB；
   CSV 导出对以 = + - @ 制表符或回车开头的单元格加单引号前缀；
   CLI 与 GUI 导出拒绝覆盖任何输入文件（包括符号链接或硬链接指向输入文件），CLI 返回退出码 3 且原文件保持不变。

六、右键菜单开关说明
默认关闭，不会自动修改系统。
开启方式（任选其一）：
  · 图形界面右下角勾选「资源管理器右键菜单」
  · 命令行：python -m filetruth --context-menu on
关闭方式（任选其一）：
  · 图形界面右下角取消勾选「资源管理器右键菜单」
  · 命令行：python -m filetruth --context-menu off
查看状态：python -m filetruth --context-menu status
它只写入当前用户注册表 HKEY_CURRENT_USER\Software\Classes\*\shell\FileTruth 和
HKEY_CURRENT_USER\Software\Classes\Directory\shell\FileTruth，关闭时删除这两个键，
不需要管理员权限，也不会影响其他用户。当前用户机器上保持关闭。

七、目录结构
  filetruth\            核心源码
    engine.py           总调度：哈希、类型识别、分派检测器
    magic.py            文件头魔数识别与扩展名核对
    image_check.py      图片结构、EXIF、XMP、PNG/JPEG 块分析、量化表与缩略图取证
    screenshot_check.py 截图启发式扫描与热力图渲染（仅依赖 Pillow）
    video_check.py      MP4/MOV 盒解析与 MP3/ID3 容器取证
    tree_compare.py     文件夹 A/B 递归对比与 HTML 导出
    history.py          SQLite 本地文件历史台账（记录 / 列表 / 对比）
    pdf_check.py        PDF 结构、增量更新、危险动作分析
    pe_check.py         PE 结构、加壳特征、校验和、数字签名
    archive_check.py    Office / ZIP / OLE 分析
    batch.py            批量扫描、哈希清单核对、HTML/CSV 报告导出
    shellmenu.py        Windows 资源管理器右键菜单开关（HKCU）
    report_text.py      报告文本渲染
    i18n.py             语言选择、持久化与翻译查找
    translations_en.py  英文翻译表
    translations_ja.py  日文翻译表
    cli.py              命令行入口
    gui.py              tkinter 图形界面
  ctx_launch.py         右键菜单启动入口
  tests\                样本生成与回归测试
  samples\              自动生成的测试样本
  .venv\                Python 3.14 虚拟环境（已装 pillow、tkinterdnd2）
  run_gui.bat           启动图形界面
  run_cli.bat           命令行入口
  README.md             英文说明（纯文本风格）
  LICENSE               MIT 许可证
  .gitignore            本地忽略文件

八、重新跑测试
  .venv\Scripts\python.exe tests\make_samples.py
  .venv\Scripts\python.exe tests\run_tests.py
最近一次结果：Windows 本地 167 passed, 0 failed；云主机 Linux 169 passed, 0 failed。