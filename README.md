FileTruth File Authenticity Check Tool 0.4.4 (preview)

1. What is this
A fully local file authenticity inspection tool. It does not upload any file and does not use the network.
Drop in a file or choose one and it returns a verdict within seconds: No obvious signs of tampering / Suspicious traces found / High risk, together with every piece of evidence behind the verdict.
It supports dragging in multiple files, scanning whole folders, verifying hash manifests, and exporting reports.
Version 0.3.0 adds screenshot authenticity clues with a heatmap and clipboard paste, folder A/B comparison, a local SQLite file history ledger, and MP4/MOV/MP3 container forensics.
Version 0.3.1 fixes hash manifest parsing: GNU --tag / BSD lines with a space before the parenthesis, UTF-8 BOM and UTF-16 (PowerShell 5.1 redirection) manifests, and an explicit error with exit code 3 when no entry can be parsed.
Version 0.3.2 hardens adversarial input handling and export safety: PE files containing a %PDF- string are no longer misclassified; MP4 files with a leading free box are still detected; PDF stream stripping is linear-time; decompression and memory bombs in PNG zTXt, ZIP members, MP4 boxes, JPEG segments and ID3v2 frames are bounded; CSV cells starting with formula characters are neutralized; and CLI/GUI exports refuse to overwrite input files, including symbolic links.
Version 0.3.3 closes a hard-link bypass: output paths that are hard links to an input file are also rejected by CLI and GUI exports.
Version 0.3.4 fixes two parsing regressions: when a PNG exceeds the 100000-chunk limit, the report no longer claims all chunk CRCs passed and still checks for trailing data after IEND (reporting a warning if IEND is not found); MP4 detection now skips past more than 64 leading free boxes and recognizes DASH/fMP4 segments that start with styp and contain moof without falsely warning about a missing moov.
Version 0.4.0 adds six groups of capabilities, still fully local and with no new required dependencies: one-click checksum manifest generation (sha256sum / CSV, CLI and GUI); a file timeline / document identity card with metadata time-contradiction detection (text, HTML and a GUI timeline window); verifiable .ftcase evidence packages with package and per-artifact SHA256; ELA and JPEG Ghost double-compression clue images alongside the screenshot heatmap; a download-safety check for risky everyday file types (.lnk, .url, .reg, scripts, .hta, .html, .iso / .img) and double-extension disguises; and optional ffmpeg-based video frame analysis with black / freeze / scene-cut clues and thumbnail export that automatically falls back to container-only analysis when ffmpeg is absent.
Version 0.4.0 preview hardening fixes: JPEG now scans the structural end marker instead of searching for the last FFD9, so a second JPEG appended after the first is detected; PNG reports a missing IEND without claiming every chunk CRC passed; ZIP locates the first valid EOCD even with a fake PK\x05\x06 or a second archive appended and keeps parsing the first archive; script extensions inside ZIPs are flagged; plain text containing %PDF- is no longer misclassified as PDF; truncated PE optional headers give a clear damage verdict and Authenticode certificate tables are excluded from overlay checks; MP4 truncated reads no longer raise false trailing-data warnings; first-launch --lang no longer opens the language chooser or overwrites the temporary language; GUI analysis errors show the actual error text; and GNU-escaped manifest names plus trailing spaces are preserved.
Version 0.4.3 preview hardening fixes: BigTIFF files are now recognized as TIFF; double-extension disguises using .tif/.tiff/.svg/.html/.htm/.md/.json/.xml/.js/.py and other common types are detected, and .docm/.xlsm/.pptm are mapped in extension checks; --make-manifest refuses to overwrite an existing ordinary input file inside the source folder while still allowing its own previous manifest; PDF analysis avoids multi-minute scans on oversized non-stream data by speeding up byte scanning and sampling head/tail when visible content exceeds 16 MB; QuickTime udta/ilst metadata and day-atom timeline events, MP3 header validation, SVG/XHTML/HTML sniffing, OOXML relationship targets, EXIF time fields, GUI selection refresh, encrypted ZIP entry listing, ISO risky extensions and MP3/UTF-16 false positives are fixed; English and Japanese translations are added for the new messages. Additional 0.4.3 hardening fixes: HTML comment stripping now keeps raw text inside style/script/textarea elements and resolves relative form actions against <base href>; renamed HTML sniffing covers inline event handlers, meta refresh and javascript: links; double-extension detection covers .jpe and .cpl; PDF linearization checks validate a real linearization dictionary near the file start so a forged /Linearized cannot hide incremental updates, and sampled oversized PDFs still warn when %%EOF is missing; oversized images above Pillow's decompression-bomb limit are reported as skipped full decoding instead of damage; and all new messages have English and Japanese translations. Further 0.4.3 preview fixes: HTML comments ending with <!-->, <!---> or --!> no longer hide following risk markup, raw-text/RCDATA elements (textarea, title, xmp, iframe, noembed, noframes, plaintext) are skipped by the HTML risk scanner, and sampled oversized PDFs check missing %%EOF from the stripped scan view so a stream-internal %%EOF cannot suppress the warning.
Version 0.4.4 preview is a correctness and stability release focused on parser boundaries and history consistency: PDF stream stripping keeps pre-stream bytes for unterminated streams, and sampled oversized PDFs check %%EOF and trailing data against the visible scan window so stream-internal markers cannot hide or fabricate tail warnings; HTML comments ending with <!-->, <!---> or --!> no longer hide following risk markup, raw-text/RCDATA elements (textarea, title, xmp, iframe, noembed, noframes, plaintext) are skipped by the HTML risk scanner, and malformed attributes are parsed in linear time; the history ledger stores findings, compares newly introduced warnings in folder diffs and keeps the highest recorded revision while record_scan walks each folder only once so concurrent file changes cannot mispair paths with hashes; MP3 checks Layer I frame lengths per the standard, detects large gaps between ID3v2 and the first audio frame, and recognizes FF FE CRC-protected MPEG headers without confusing UTF-16LE text; XMP metadata is extracted only from real container packets (JPEG APP1, PNG iTXt/tEXt/zTXt, WebP XMP, TIFF/BigTIFF tag 700 and GIF DataXMP) so pseudo-XMP in EXIF UserComment or GIF comments no longer triggers Photoshop alerts or timeline events, including when XMP follows PNG chunks larger than 2 MB; GUI clipboard screenshot temporary files are removed on clear and exit; diff_latest handles files that disappear after directory scanning; and English and Japanese translations are kept in sync.
Version 0.4.2 preview fixes false positives introduced by 0.4.1 content sniffing: [InternetShortcut] and <hta:application> are only treated as shortcut or HTA indicators when they appear in the document lead, so source code or documents that mention them are no longer reclassified (and malicious scripts are no longer bypassed); Markdown and plain-text files that start with layout HTML tags such as <div align="center"> are no longer flagged as HTML, while real HTML and renamed HTML forms are still detected; and PE files larger than the 400 MB analysis window no longer report a false truncated-section warning.
Version 0.4.1 preview is a correctness and safety hardening release after a full semantic audit: manifest generation, heatmap rendering and forensic-map rendering refuse hard-link and symbolic-link alias overwrites of source files (including skipped folders such as .git); CSV manifests validate hash length against the declared algorithm; --verify reports malformed text/CSV rows instead of silently skipping them; --verify --json, --expect and multi-target exit codes are consistent; MP4 truncation and missing track handlers, MPEG-2.5 labels and consecutive ID3v2 tags are handled correctly; MP3 scans its frame chain, estimates duration and reports payloads appended after the last frame; ZIP EOCD/nested/encrypted handling, PDF Info extraction/linearized and tail checks, PNG compressed-text budgets, GIF trailing/truncated checks, PE checksum and section truncation, and content sniffing for renamed HTML, shortcut, registry and script files are strengthened; non-UTF-8 paths are handled safely in history, tree comparison, HTML/CSV export and CLI/GUI output; timeline timezones, sub-second mtime comparison, HTML entity and javascript: URL detection, GUI preview scaling and temporary-directory cleanup are fixed.

This is a preview release: it is trace analysis, not proof of authenticity, and it is not a guarantee of zero defects.

Supported languages: English (default), Simplified Chinese, Japanese.
On the very first GUI launch, FileTruth asks you to choose one of the three languages and remembers the choice.
The configuration is stored in the user directory: on Windows %USERPROFILE%\.filetruth\config.json, on Linux or macOS ~/.filetruth/config.json.
The language can also be overridden without editing the file:
  python -m filetruth --lang en|zh|ja ...
  python -m filetruth --set-lang en|zh|ja
Environment variables: FILETRUTH_LANG temporarily overrides the language, FILETRUTH_CONFIG_DIR relocates the configuration directory.

2. How to use
1. Double-click run_gui.bat to open the graphical interface.
2. Drag files or folders into the window, or click Choose files… / Choose folder….
3. Select a file on the left to view its detailed report on the right.
4. At the bottom, paste an official hash (MD5 / SHA1 / SHA256) and click Verify hash.
   You can also click Compare with another file… for a byte-by-byte comparison, or Copy SHA256 to copy the current file's SHA256 to the clipboard.
5. Click Verify hash manifest… to pick a manifest such as SHA256SUMS.txt and check every entry as OK / Mismatch / Missing.
6. Click Export report… to save the current results as an HTML report or a CSV table.
7. The Explorer context menu checkbox at the bottom right is the switch for the right-click menu entry (off by default).
   Checking it writes the menu entries under the current user's registry, unchecking removes them. Administrator rights are not required.
8. The second toolbar row provides the new tools:
   Paste screenshot reads an image from the system clipboard and adds it to the analysis queue.
   Screenshot heatmap… shows an overlay where warm colors mark regions with more abnormal local texture or JPEG recompression error; save it as PNG if needed.
   Folder compare… hashes two folders and lists added / deleted / content modified / time-only changed files, with HTML export.
   History ledger… records folder snapshots in SQLite (by default %USERPROFILE%\.filetruth\history.db on Windows, ~/.filetruth/history.db on Linux/macOS; FILETRUTH_CONFIG_DIR relocates it) and compares a folder against its latest snapshot, showing size, verdict and metadata field changes.
   Generate checksum manifest… writes a sha256sum or CSV manifest for the selected file or folder (the save extension .csv selects CSV, otherwise sha256sum text).
   File timeline… opens a visual timeline of the selected file's metadata and flags time contradictions such as modified earlier than created, reset/default dates or invalid time zones.
   Create evidence package… packs the selected file's report, hashes, heatmap / ELA / JPEG Ghost clue images (and video frames when ffmpeg is available) into a .ftcase ZIP with per-artifact and whole-package SHA256.
   Verify evidence package… checks a .ftcase for missing, extra or modified members, manifest consistency and (optionally) whether a chosen original file still matches.
   Video frames… exports up to six video frame thumbnails when ffmpeg is available; without ffmpeg the video is still analysed at container level.

Command line usage (run_cli.bat or .venv\Scripts\python.exe -m filetruth):
  python -m filetruth <file or folder>
  python -m filetruth <file> --json
  python -m filetruth <file> --expect OFFICIAL_SHA256
  python -m filetruth <file> --compare ORIGINAL_FILE
  python -m filetruth <folder> --html report.html --csv report.csv
  python -m filetruth --verify SHA256SUMS.txt [--base BASE_DIR]
  python -m filetruth --context-menu status
  python -m filetruth --set-lang zh
  python -m filetruth <image> --heatmap heatmap.png
  python -m filetruth --compare-tree DIR_A DIR_B [--tree-html tree.html]
  python -m filetruth --history record --history-dir DIR
  python -m filetruth --history list [--json]
  python -m filetruth --history diff --history-dir DIR
  python -m filetruth --make-manifest FILE_OR_DIR -o MANIFEST [--manifest-format sha256sum|csv]
  python -m filetruth IMAGE --forensic-maps OUT_DIR
  python -m filetruth --case-create FILE -o OUT.ftcase
  python -m filetruth --case-verify CASE.ftcase [--original FILE] [--json]
  python -m filetruth VIDEO --video-frames OUT_DIR

Exit codes:
  0  No obvious signs of tampering (or every manifest entry is OK)
  1  Suspicious traces found
  2  High risk (likely tampered or disguised), or hash mismatch / file mismatch / manifest has mismatches or missing entries
  3  Usage error or a file could not be read, or the manifest has no recognizable entries

3. What it can detect
3.1 Images (JPG / PNG / GIF / BMP / WebP / TIFF)
  · Whether editing software touched the file: EXIF Software, XMP CreatorTool, JPEG APP13 (Photoshop metadata segment)
  · Whether the file was re-saved: modification time later than capture time, XMP edit history
  · CRC check for every PNG chunk; modified chunks are reported directly
  · Extra data appended after the image (possibly a hidden archive, program or another image)
  · GPS location, author and copyright metadata
  · AI generation metadata (Stable Diffusion / ComfyUI parameters, prompts and similar fields)
  · C2PA content credentials
  · Missing JPEG end marker (truncated file)
  · JPEG quantization table fingerprint: estimate the original compression quality Q from the DQT tables, check whether the table is a standard libjpeg table, and report a luminance table fingerprint (different software and save qualities leave different fingerprints)
  · EXIF thumbnail forensics: compare the embedded thumbnail with the main image on a 32x32 grayscale grid to see whether the thumbnail still shows the original frame (replaced or heavily edited images often keep the old thumbnail)
  · Quantization table comparison between thumbnail and main image: different quality suggests the main image was recompressed after the thumbnail was created

3.2 PDF documents
  · Multiple saves / incremental updates (several %%EOF markers, /Prev): a typical trace of re-edited contracts and receipts
  · Modification time later than creation time
  · Author, title, creator software, producer
  · JavaScript, automatic open actions, external program launch instructions
  · Embedded attachments, auto-submitted forms, annotations, forms, encryption, digital signatures
  · Page count and PDF version

3.3 Windows executables (EXE / DLL / SYS and other PE files)
  · Whether the digital signature is valid and whether the file changed after signing (HashMismatch is rated danger)
  · PE header checksum versus actual file content
  · Extension versus real content (for example an exe renamed to jpg)
  · Packing signs: section entropy, suspicious section names, writable and executable sections, abnormal entry point
  · Compile timestamp, architecture, subsystem, imported DLL list, .NET detection
  · Another program or archive appended at the end of the file

3.4 Office documents (docx / xlsx / pptx) and archives (zip / jar / apk)
  · CRC check of every file inside the archive
  · VBA macros and embedded objects in documents
  · Creator, last modified by, creation time, modification time, revision count, producing software
  · Extra data appended after the archive, executable files inside, zip bomb indicators

3.5 Legacy Office files (doc / xls / ppt) and MSI (OLE compound documents)
  · Suspected VBA macro project

3.6 General capabilities (all files)
  · File type detection from magic bytes without trusting the extension
  · Warnings for extension mismatches and double-extension disguises such as invoice.pdf.exe
  · MD5 / SHA1 / SHA256 hashes
  · Comparison against an expected hash and byte-by-byte comparison with another file (first difference offset and differing byte count)

3.7 Batch scanning and manifests
  · Recursive folder scan that skips .venv, .git, __pycache__, node_modules and similar directories, with 4 background worker threads
  · Hash manifest verification: sha256sum format (SHA256SUMS.txt, including the binary * marker), GNU --tag / BSD format SHA256 (filename) = hash (space before the parenthesis optional), and PowerShell Get-FileHash table and list text formats
  · Manifest encodings: UTF-8 (with or without BOM), UTF-16 LE / BE with BOM (including Windows PowerShell 5.1 > redirection), and UTF-32 with BOM
  · A manifest with no recognizable entries is reported as an error (exit code 3) instead of silently passing
  · Report export: HTML (summary chips plus expandable per-file details) and CSV (UTF-8 with BOM, opens directly in Excel)

3.8 Screenshot authenticity clues and heatmap (JPEG / PNG / WebP / BMP)
  · Paste a screenshot directly from the clipboard in the GUI (Paste screenshot) and inspect it without saving a file first
  · Heuristic scan of local high-frequency residuals (texture/noise differences) and JPEG recompression error on a block grid
  · Cluster larger abnormal blocks and report their pixel regions; highlight them in an overlay heatmap PNG (warm colors = higher anomaly, blue/black = low difference)
  · Detect missing camera EXIF and typical screenshot dimensions as a source clue, without treating missing EXIF as proof of tampering
  · The heatmap is an investigative clue only. Busy textures, collages, local scaling or normal screenshot compression can produce warm areas.

3.9 Video and audio container forensics (MP4 / MOV / M4V / M4A / 3GP, MP3)
  · MP4/MOV box structure: ftyp brand, moov placement before or after mdat (fast-start optimization), multiple ftyp/moov boxes, truncated mdat, appended data after the last box
  · mvhd creation/modification timestamps, time reversal (modified earlier than created), later modification, duration
  · Tracks, video dimensions, codec fourcc (for example avc1 / hvc1), edit lists (edts/elst, common after trimming or re-muxing)
  · Metadata labels (©too encoder, ©swr/©enc software, title, artist, album, date, comment, device make/model) and GPS location (©xyz)
  · Large free/skip padding boxes and C2PA / JUMBF content credentials
  · MP3: ID3v2 version and frames (encoder TSSE/TENC/TXXX, title, artist, album, year, genre, comment, embedded cover), ID3v2 truncation, ID3v1 and APEv2 tags, MPEG frame header parameters (Layer, bitrate, sample rate, channels) and estimated duration

3.10 Folder A/B comparison and local file history ledger
  · Recursive folder comparison: same, content modified, only in A, only in B, time-only changed (same SHA256 but different mtime); modified entries include size, SHA256, first differing offset and differing byte count
  · HTML comparison report with localized labels and color-coded rows
  · SQLite history ledger records a snapshot of each file's SHA256, size, mtime, detected kind, verdict and structural facts
  · Compare a folder's current state against its latest snapshot: detects added, deleted, modified and time-only changed files, and for modified files lists size / verdict / changed structural fact labels (for example image dimensions or new findings)
  · The ledger lives in the user configuration directory and never uploads data

3.11 Checksum manifest generation, file timeline, evidence packages, compression clues, download safety and video frames (0.4.0)
  · One-click checksum manifest: scan a file or folder and write a sha256sum-compatible manifest (hash + two spaces + relative path) or a CSV manifest with path, size, MD5, SHA1, SHA256, detected kind and verdict. The output file itself is excluded from the scan. CSV uses UTF-8 with BOM and neutralizes formula-leading cells. Manifests written outside the source folder can be verified with --base SOURCE_DIR.
  · File timeline / document identity card: collect creation and modification times from filesystem mtime/ctime, EXIF DateTime/DateTimeOriginal/DateTimeDigitized and OffsetTime, XMP CreateDate/ModifyDate/MetadataDate, PDF Info CreationDate/ModDate, Office core.xml created/modified/revision and app.xml Application, and MP4 mvhd creation/modification plus ©day tags. Flag modified earlier than created, file mtime much earlier than content creation, typical reset/default dates (before 1990, or 1980-01-01 / 2000-01-01), invalid time-zone offsets, PDF Creator versus Producer differences, EXIF Software versus XMP CreatorTool differences, and Office revision number rollback compared with the history ledger. Shown in the text report, in HTML reports and in a GUI timeline window.
  · .ftcase evidence package: a ZIP containing manifest.json, report.json, report.html and, for images, heatmap.png, ela.png and jpeg_ghost.png (and frames/frame_NN.jpg for decodable videos when ffmpeg is available). Each artifact has size and SHA256; manifest.json stores a canonical content_sha256. Verification detects missing files, undeclared extra files, unsafe paths, duplicate names, size or hash mismatches, manifest/report verdict mismatches and optionally compares against the original file with --original. The whole package SHA256 is also printed and returned.
  · ELA and JPEG Ghost clues: alongside the existing screenshot heatmap, generate an Error Level Analysis image (re-save at a fixed JPEG quality and amplify the error) and a JPEG Ghost image (re-save at several qualities from 50 to 95 and amplify the lowest-error difference). Summary statistics are added as facts and info notes. Both are investigative clues only and can false-positive on sharp edges, text, collages, gradients or ordinary double compression.
  · Download safety check for everyday risky files: Windows shortcuts (.lnk) are parsed for target, arguments, CLSID and suspicious cmd / PowerShell / mshta / wscript / hidden-window / encoded-command chains; Internet shortcuts (.url) are checked for dangerous protocols (javascript:, vbscript:, ms-msdt: and similar), IP hosts, Punycode, user-info (@), shorteners and executable downloads; .reg files are checked for Run / RunOnce autostarts and security-disable or fileless-execution keys; scripts (.js/.jse/.vbs/.vbe/.wsf/.wsh/.ps1/.bat/.cmd) are checked for external URLs, long Base64 strings, encoded commands, eval/iex, WScript.Shell / ActiveX objects, download calls, hidden windows and obfuscation; .hta files get an extra warning; .html pages are checked for scripts, event handlers, iframes, eval/atob and externally submitting forms; .iso / .img images are parsed as ISO 9660 (up to 300 directory entries) to list executable or script files inside, with non-ISO images warned as container types. Double-extension disguises such as invoice.pdf.js are flagged as danger.
  · Optional ffmpeg video frame analysis: when ffmpeg is found on PATH or via FILETRUTH_FFMPEG, run blackdetect, freezedetect and scene-change detection over videos up to 2 GB, add an info clue noting that scene cuts / black frames / freezes can be normal in edited videos, and allow exporting up to six JPEG thumbnails (scene-start frames when available, otherwise evenly spaced frames). When ffmpeg is absent or decoding fails, the container analysis still runs and an info note explains the fallback.

4. Severity levels
[OK]      A structural check passed
[Info]    Useful information, not necessarily a problem
[Warning] Suspicious trace, verify the source
[Danger]  Highly suspicious: disguise, tampering or failed validation

5. Important notes and detection limits
1. The tool judges files from structure, metadata, checksums and digital signatures. It is trace analysis and cannot prove a file is absolutely authentic or absolutely forged.
2. The most reliable checks remain comparing with the official SHA256 or confirming a valid digital signature.
3. Editing-software traces only mean the file was saved by editing software; they do not prove the content is fake, since normal retouching also triggers them.
4. Missing EXIF, missing signatures or missing checksums do not automatically mean a problem. Many normal files never had them.
5. JavaScript or incremental updates in a PDF only raise suspicion; they do not prove malice.
6. JPEG quality estimates come from quantization tables; a non-standard table is not proof of a problem because cameras, phones and several applications use their own tables. EXIF thumbnail differences and quantization table differences are suspicious clues only, and cropping or light retouching can also trigger them.
7. RAR / 7z internal listings are not parsed, legacy doc/xls author properties are not parsed, and there is no single-file exe packaging.
8. The screenshot heatmap and JPEG consistency scan use lightweight local heuristics (high-frequency residuals plus JPEG recompression error); they do not run heavy AI/ML segmentation models and cannot prove that a specific region was edited. MP4/MOV/MP3 inspection is container and tag level; it does not decode every media frame. Folder comparison matches relative paths only, so renamed files appear as one deletion plus one addition. History snapshots store the latest facts in the language used when recorded; switching languages between snapshots may affect fact-label comparison.
9. Adversarial input limits and export safety (0.3.2): PDF stream stripping is linear-time and metadata literals are capped at 64 KB each; PNG text chunks are capped at 1 MB per chunk and 2 MB total with at most 100000 PNG chunks; JPEG parsing is capped at 20000 segments and 32 MB of segment payload; MP4 box parsing is capped at 50000 boxes per container; ID3v2 parsing is capped at 5000 frames; ZIP full CRC verification is skipped (with warning or info) when an archive expands beyond 256 MB or exceeds 50 MB with a compression ratio above 100, and Office XML / JAR manifest member reads are capped at 4 MB each. ZIP archives larger than 400 MB are opened from the file path so their central directory is read completely, while trailing-data checks still use only the first 400 MB. Full image decoding and heatmaps are skipped above 64 million pixels, and heatmap files are capped at 400 MB. CSV export prefixes cells starting with = + - @ tab or carriage return with a single quote; CLI and GUI exports refuse to overwrite input files, including through symbolic links or hard links (CLI returns exit code 3).
10. New 0.4.0 limits and caveats: timeline findings are metadata clues, and software-chain differences such as PDF Creator versus Producer or EXIF Software versus XMP CreatorTool can simply come from normal export or editing workflows; revision rollback detection only has data for files previously recorded in the local history ledger. .ftcase packages detect accidental or unsophisticated modification of packed reports, but they are not digital signatures; if you need third-party tamper evidence, keep the package SHA256 in a separate trusted place. ELA and JPEG Ghost images are investigative clues and are not proof of tampering. Script, HTML, registry and shortcut checks are heuristic rules and may flag legitimate administration or installer files; inspect the matched evidence instead of relying only on the verdict. ISO 9660 parsing reads up to 300 directory entries, does not support UDF-only images, and does not open archives inside the image. Video frame analysis requires ffmpeg (or FILETRUTH_FFMPEG), skips videos larger than 2 GB, exports at most six thumbnails, and scene cuts, black frames and freezes can be normal in edited videos; without ffmpeg only container analysis runs. Manifest generation writes paths relative to the scanned source directory; a manifest placed elsewhere needs --base SOURCE_DIR when verifying. A manifest written into a folder that already contains another manifest file will include that older manifest as an ordinary file unless it is the output path itself.
11. Known preview limitations in 0.4.4: PDF trailing data within 32 bytes after %%EOF is treated as padding and not warned about; PDFs whose visible content after stripping streams still exceeds 16 MB are scanned by sampling equal head/tail parts (the full file still contributes to hashes); encrypted ZIP entries skip full CRC verification because their contents cannot be read without a password, and encrypted PDF objects are only checked structurally; ffmpeg frame analysis uses a 20-second step timeout and may describe a timeout as a decode failure; content sniffing and risk rules are heuristic and may misclassify unusual custom containers or heavily obfuscated scripts; Windows-only integrations (Explorer context menu, Authenticode signature queries, real Windows .lnk samples and tkinterdnd2 drag-and-drop) are not exercised on Linux and still need a Windows regression after changes.

6. Context menu switch
Off by default; it never modifies the system automatically.
To enable (use either method):
  · Check Explorer context menu at the bottom right of the GUI
  · Command line: python -m filetruth --context-menu on
To disable (use either method):
  · Uncheck Explorer context menu at the bottom right of the GUI
  · Command line: python -m filetruth --context-menu off
Check status: python -m filetruth --context-menu status
It only writes HKEY_CURRENT_USER\Software\Classes\*\shell\FileTruth and
HKEY_CURRENT_USER\Software\Classes\Directory\shell\FileTruth, and deletes those two keys when disabled.
It needs no administrator rights and does not affect other users. It stays disabled on the current machine.

7. Project layout
  filetruth\             core source code
    engine.py           orchestration: hashes, type detection, detector dispatch
    magic.py            magic-byte detection and extension checks
    image_check.py      image structure, EXIF, XMP, PNG/JPEG chunk analysis, quantization tables and thumbnail forensics
    screenshot_check.py screenshot heuristic scan, heatmap, ELA and JPEG Ghost rendering (Pillow only)
    video_check.py      MP4/MOV box parsing and MP3/ID3 container forensics
    timeline.py         file timeline / document identity card and time-contradiction checks
    risky_check.py      download safety checks for .lnk, .url, .reg, scripts, .hta, .html and ISO/IMG images
    video_frames.py     optional ffmpeg frame-level analysis and thumbnail export
    case.py             .ftcase evidence package creation and verification
    tree_compare.py     folder A/B recursive comparison and HTML export
    history.py          SQLite local file history ledger (record / list / diff)
    pdf_check.py        PDF structure, incremental updates, risky action analysis
    pe_check.py         PE structure, packing traits, checksum, digital signature
    archive_check.py    Office / ZIP / OLE analysis
    batch.py            batch scanning, hash manifest generation/verification, HTML/CSV report export
    shellmenu.py        Windows Explorer context menu switch (HKCU)
    report_text.py      text report rendering
    i18n.py             language selection, persistence and translation lookup
    translations_en.py  English translation table
    translations_ja.py  Japanese translation table
    cli.py              command line entry point
    gui.py              tkinter graphical interface
  ctx_launch.py         context menu launcher
  tests\                sample generator and regression tests
  samples\              generated test samples (do not commit binaries)
  .venv\                Python 3.14 virtual environment (pillow and tkinterdnd2 installed)
  run_gui.bat           launch the GUI
  run_cli.bat           command line entry point
  README.txt            Chinese documentation
  README.md             English documentation
  LICENSE               MIT license
  .gitignore            ignored local files

8. Running the tests again
  .venv\Scripts\python.exe tests\make_samples.py
  .venv\Scripts\python.exe tests\run_tests.py

On Linux cloud (system Python 3.10 with pillow and tkinterdnd2 in .pylibs310, under xvfb):
  PYTHONPATH=.pylibs310 xvfb-run -a /usr/bin/python3 tests/run_tests.py

Last results: Windows local 397 passed, 0 failed; Linux cloud 438 passed, 0 failed (Python 3.10.12 with Pillow 12.3.0 and Pillow 10.4.0, tkinterdnd2 0.7.0, under xvfb).
