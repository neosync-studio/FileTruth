FileTruth 文件真伪检测工具 0.4.4（预览版）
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
0.4.0 新增六组能力，仍然纯本地运行且不引入必须的新依赖：一键生成校验清单（sha256sum / CSV，CLI 与界面均支持）；文件时间线与文档身份卡，自动标出元数据时间矛盾（文本、HTML 报告与界面时间轴窗口）；可复验的 .ftcase 证据包，记录整包与每个文件的 SHA256；在截图热力图之外新增 ELA 与 JPEG Ghost 双压缩线索图；常见高风险下载文件体检（.lnk、.url、.reg、脚本、.hta、.html、.iso / .img）与双扩展名伪装识别；可选 ffmpeg 视频帧级分析（黑场 / 冻结 / 场景切换线索与缩略图导出），没有 ffmpeg 时自动回退到容器分析。
0.4.0 预览版加固修复：JPEG 按结构扫描真实结束标记，后拼接另一张完整 JPEG 不再漏报；PNG 缺少 IEND 时不再误报全部 CRC 校验通过；ZIP 在尾部含伪造 EOCD 或拼接第二个压缩包时仍定位首个有效压缩包并继续解析；ZIP 内脚本扩展名纳入提示；纯文本中的 %PDF- 不再误判为 PDF；截断的 PE 可选头给出明确损坏结论，Authenticode 证书表不再被误报为附加数据；MP4 截断读取不再误报尾部数据；首次启动 --lang 不再弹出语言选择框或覆盖临时语言；GUI 分析失败会显示具体错误；GNU 转义清单与尾部空格文件名均能正确读取。
0.4.3 预览版加固修复：BigTIFF 文件（II+\x00 / MM\x00+）现按 TIFF 识别；扩展双扩展名伪装识别范围（.tif/.tiff/.svg/.html/.htm/.md/.json/.xml/.js/.py 等常见类型），并补齐 .docm/.xlsm/.pptm 的扩展名映射；--make-manifest 拒绝覆盖输入目录中已有的普通文件，同时仍允许覆盖自己生成的旧清单；PDF 分析优化逐字节扫描，并在去除流数据后可见内容超过 16MB 时仅抽样扫描首尾等长部分，避免超大非流数据导致数分钟卡顿（完整文件仍参与哈希计算）；修复 QuickTime udta/ilst 元数据与 day 时间线事件、MP3 帧头校验、SVG/XHTML/HTML 内容嗅探、OOXML 关系目标、EXIF 时间字段、GUI 选中行完成刷新、加密 ZIP 条目列表、ISO 可疑扩展名以及 MP3/UTF-16 误判等问题；为新提示补齐英文与日文翻译。补充修复：HTML 注释剥离会跳过 style/script/textarea 等原始文本内容而不吞掉后续风险标签，并按 <base href> 解析相对表单 action；扩展改名 HTML 嗅探特征（内联事件、meta refresh、javascript: 链接）；双扩展名检测补齐 .jpe 与 .cpl；PDF 线性化校验要求文件开头存在真实线性化参数字典，伪造 /Linearized 不能掩盖增量更新，抽样扫描超大 PDF 时缺失 %%EOF 仍会告警；超过 Pillow 解压炸弹阈值的合法大图改为提示跳过完整解码而不再判为损坏；新增提示均补齐英文与日文翻译。再次补充修复：HTML 异常空注释（<!-->、<!--->、--!>）不再吞掉后续风险内容；HTML 风险扫描跳过 textarea/title/xmp/iframe/noembed/noframes/plaintext 等原始文本内容；超大 PDF 抽样路径按剥离流后的扫描视图判断缺失 %%EOF，流内假 EOF 不再掩盖告警。
0.4.4 预览版聚焦解析边界与历史台账一致性：PDF 无结束标记的流在剥离时保留流前内容，超大 PDF 抽样路径按剥离流后的可见扫描窗口判断 %%EOF 与尾部追加，流内假标记不再掩盖或伪造尾部告警；HTML 异常空注释（<!-->、<!--->、--!>）不再吞掉后续风险内容，风险扫描跳过 textarea/title/xmp/iframe/noembed/noframes/plaintext 等原始文本元素，畸形属性解析保持线性耗时；历史台账保存 findings 并在文件夹对比中提示新增告警，保留历史最大 revision，record_scan 仅遍历目录一次以避免并发增删时路径与哈希错配；MP3 按规范计算 Layer I 帧长、提示 ID3v2 标签与首个音频帧之间的大段空白，并识别 FF FE 开头带 CRC 的 MPEG 帧头而不误判 UTF-16LE 文本；XMP 仅从真实容器块提取（JPEG APP1、PNG iTXt/tEXt/zTXt、WebP XMP、TIFF/BigTIFF 标签 700、GIF DataXMP），EXIF UserComment 或 GIF 注释中的伪 XMP 不再触发 Photoshop 告警或时间线事件，并正确处理超过 2MB 的 PNG IDAT 之后出现的 XMP；GUI 粘贴截图的临时 PNG 在清空列表和退出时清理；diff_latest 遇到遍历后消失的文件按删除处理；新增提示均补齐英文与日文翻译。
0.4.2 预览版修复 0.4.1 内容嗅探引入的误报：仅当 [InternetShortcut] 与 <hta:application> 出现在文档开头时才作为快捷方式或 HTA 判定依据，源码或文档正文提及这些字符串不再被改判类型，同时避免恶意脚本因附带该字面量绕过脚本分析；Markdown 与纯文本以 <div align="center"> 等布局标签开头不再误判为 HTML，真实 HTML 与改名伪装成其他类型的 HTML 表单仍能识别；超过 400MB 分析读取窗口的 PE 文件不再误报节区被截断。
0.4.1 预览版是在完整语义复查后的正确性与安全加固版本：生成校验清单、热力图与取证线索图拒绝通过硬链接或符号链接别名覆盖源文件（包括 .git 等被跳过目录内的文件）；CSV 清单按声明的算法校验哈希长度；--verify 对文本/CSV 畸形行显式计入格式错误而不再静默跳过；--verify --json、--expect 与多目标参数退出码保持一致；修正 MP4 截断与缺失轨道处理器、MPEG-2.5 标签与连续 ID3v2 标签处理；MP3 扫描整条帧链、估算时长并报告最后一帧之后的附加数据；加强 ZIP EOCD/嵌套/加密处理、PDF Info 提取/线性化与尾部检查、PNG 压缩文本预算、GIF 尾部与截断检查、PE 校验和与节区截断检查，以及改名后的 HTML、快捷方式、注册表与脚本内容嗅探；历史台账、文件夹对比、HTML/CSV 导出与 CLI/GUI 输出安全处理非 UTF-8 路径；修复时间线时区、亚秒 mtime 比较、HTML 实体与 javascript: 伪协议识别、GUI 预览缩放与临时目录清理。

这是预览版本：检测结果属于痕迹分析，不能证明绝对真伪，也不保证零缺陷。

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
   之后可对比当前文件夹，查看某个文件何时变了大小、结论或哪些结构事实字段；
   「生成校验清单…」对选中的文件或文件夹生成 sha256sum 或 CSV 清单（保存扩展名为 .csv 时写 CSV，否则写 sha256sum 文本）；
   「文件时间线…」用时间轴窗口展示所选文件的元数据时间，并标出修改早于创建、默认/清零时间、时区异常等矛盾；
   「生成证据包…」把当前文件的报告、哈希、热力图 / ELA / JPEG Ghost 线索图（ffmpeg 可用时也含视频缩略图）打包为 .ftcase，并记录每个文件和整包的 SHA256；
   「验证据包…」检查 .ftcase 是否缺文件、多文件、内容被改、清单不一致，并可核对原文件是否仍匹配；
   「视频帧…」在 ffmpeg 可用时导出最多 6 张视频缩略图；没有 ffmpeg 时仍保留容器级检测结果。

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
  python -m filetruth --make-manifest 文件或文件夹 -o 清单文件 [--manifest-format sha256sum|csv]
  python -m filetruth 图片路径 --forensic-maps 输出目录
  python -m filetruth --case-create 文件 -o 输出.ftcase
  python -m filetruth --case-verify 证据包.ftcase [--original 原文件] [--json]
  python -m filetruth 视频路径 --video-frames 输出目录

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

11. 清单生成、文件时间线、证据包、压缩线索、下载体检与视频帧（0.4.0）
   · 一键生成校验清单：扫描文件或文件夹，输出兼容 sha256sum 的清单（哈希 + 两个空格 + 相对路径），
     或 CSV 清单（path、size、md5、sha1、sha256、kind、verdict 列）。输出文件自身不会写入清单；
     CSV 使用 UTF-8 带 BOM，并对公式起始字符加单引号保护。清单写到源目录以外时，校验需用 --base 指定源目录。
   · 文件时间线 / 文档身份卡：汇总文件系统 mtime/ctime、EXIF DateTime/DateTimeOriginal/DateTimeDigitized 与 OffsetTime、
     XMP CreateDate/ModifyDate/MetadataDate、PDF Info CreationDate/ModDate、Office core.xml 的 created/modified/revision
     与 app.xml 的 Application、MP4 mvhd 创建/修改时间及 ©day 标签。自动标记：修改早于创建、文件 mtime 明显早于内容创建时间、
     典型默认或清零时间（1990 年以前，或 1980-01-01 / 2000-01-01）、非法时区偏移、PDF Creator 与 Producer 不一致、
     EXIF Software 与 XMP CreatorTool 不一致，以及 Office 修订号相对历史台账回退。文本报告、HTML 报告与界面时间轴窗口均展示。
   · .ftcase 证据包：ZIP 内含 manifest.json、report.json、report.html；图片额外包含 heatmap.png、ela.png、jpeg_ghost.png；
     ffmpeg 可用且视频可解码时额外包含 frames/frame_NN.jpg。每个文件记录大小与 SHA256，manifest.json 另含规范内容摘要 content_sha256。
     复验可检出缺文件、清单外多出的文件、不安全路径、重名、大小或哈希不一致、报告结论与清单不一致，并可用 --original 核对原文件；
     整包 SHA256 会一并输出。
   · ELA 与 JPEG Ghost 线索图：在原有截图热力图之外，生成 Error Level Analysis（按固定 JPEG 质量重压后放大误差）
     与 JPEG Ghost（在质量 50 到 95 间多次重压，放大误差最低的差异图），并把统计值写入检测事实与提示。
     两者只是调查线索，在锐利边缘、文字、拼图、渐变或正常二次压缩下可能误报，不能单独作为篡改证据。
   · 日常高风险下载文件体检：解析 .lnk 的目标、参数、CLSID，检查 cmd / PowerShell / mshta / wscript、隐藏窗口、编码命令等链式调用；
     检查 .url 的危险协议（javascript:、vbscript:、ms-msdt: 等）、IP 主机、Punycode、@ 用户信息、短链与可执行文件下载；
     检查 .reg 是否写入 Run / RunOnce 自启动、关闭安全防护或 UAC、无文件执行项；
     检查脚本（.js/.jse/.vbs/.vbe/.wsf/.wsh/.ps1/.bat/.cmd）中的外链、长 Base64、编码命令、eval/iex、WScript.Shell / ActiveX、
     下载调用、隐藏窗口与混淆特征；.hta 额外提示可执行脚本风险；.html 检查脚本、事件处理器、iframe、eval/atob 与向外提交的表单；
     .iso / .img 按 ISO 9660 解析（最多 300 个目录项）列出其中的可执行或脚本文件，非 ISO 镜像给出容器类提示。
     invoice.pdf.js 这类双扩展名伪装直接判为危险。
   · 可选 ffmpeg 视频帧级分析：在 PATH 或 FILETRUTH_FFMPEG 中找到 ffmpeg 时，对不超过 2 GB 的视频运行
     blackdetect、freezedetect 与场景切换检测，并提示场景切换 / 黑场 / 冻结在正常剪辑视频中也可能出现；
     支持导出最多 6 张 JPEG 缩略图（优先场景切换帧，否则均匀取帧）。没有 ffmpeg 或解码失败时保留容器分析，并给出回退提示。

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
   视频/音频检测停留在容器与标签层，不逐帧解码全部媒体流（0.4.0 起仅在 ffmpeg 可用时做可选帧级分析）；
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
10. 0.4.0 新增限制与注意事项：时间线结论属于元数据线索，PDF Creator/Producer、EXIF Software/XMP CreatorTool 不一致
    也可能只是正常导出或编辑流程造成；修订号回退检测只对该文件曾被本地历史台账记录过的情况有效。
    .ftcase 能发现报告等打包内容被意外或简单改动，但不是数字签名；如需更强证据，请把整包 SHA256 另存到可信位置。
    ELA 与 JPEG Ghost 只是调查线索，不能证明篡改。脚本、HTML、注册表与快捷方式规则属于启发式判断，
    可能误报正常的运维脚本或安装程序，请结合命中的证据阅读。ISO 9660 最多解析 300 个目录项，不支持仅 UDF 的镜像，
    也不解包镜像内部的压缩包。视频帧分析依赖 ffmpeg（或 FILETRUTH_FFMPEG），超过 2 GB 跳过，最多导出 6 张缩略图；
    场景切换、黑场与冻结在剪辑过的视频里可能属于正常现象；没有 ffmpeg 时只做容器分析。
    生成清单使用相对源目录的路径，清单放在别处校验时需加 --base 源目录；
    如果源目录里已存在另一个旧清单文件，生成新清单时会把它当作普通文件一并写入，除非输出路径正好覆盖它。
11. 0.4.4 预览版已知边界：PDF 在 %%EOF 之后 32 字节以内的非空白追加会被当作填充忽略；
    PDF 去除流数据后可见内容仍超过 16MB 时，仅抽样扫描首尾等长部分（完整文件仍参与哈希计算）；
    加密 ZIP 条目因无口令无法读取内容，跳过全量 CRC 校验；加密 PDF 对象只做结构检查；
    ffmpeg 帧分析单步超时 20 秒，超时提示可能表述为无法解码；
    内容嗅探与风险规则属于启发式判断，极少数自定义容器或高度混淆脚本可能误判；
    Windows 专属功能（资源管理器右键菜单、Authenticode 签名校验、真实 Windows .lnk 样本与 tkinterdnd2 拖拽）
    未在 Linux 云主机覆盖，每次修改后仍需在 Windows 本机回归。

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
    screenshot_check.py 截图启发式扫描、热力图、ELA 与 JPEG Ghost 线索图渲染（仅依赖 Pillow）
    video_check.py      MP4/MOV 盒解析与 MP3/ID3 容器取证
    timeline.py         文件时间线 / 文档身份卡与时间矛盾检测
    risky_check.py      .lnk、.url、.reg、脚本、.hta、.html 与 ISO/IMG 镜像下载安全体检
    video_frames.py     可选 ffmpeg 帧级分析与缩略图导出
    case.py             .ftcase 证据包生成与复验
    tree_compare.py     文件夹 A/B 递归对比与 HTML 导出
    history.py          SQLite 本地文件历史台账（记录 / 列表 / 对比）
    pdf_check.py        PDF 结构、增量更新、危险动作分析
    pe_check.py         PE 结构、加壳特征、校验和、数字签名
    archive_check.py    Office / ZIP / OLE 分析
    batch.py            批量扫描、哈希清单生成/核对、HTML/CSV 报告导出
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
最近一次结果：Windows 本地 397 passed, 0 failed；云主机 Linux 438 passed, 0 failed（Python 3.10.12，Pillow 12.3.0 与 Pillow 10.4.0 均通过，tkinterdnd2 0.7.0，xvfb 下运行）。
