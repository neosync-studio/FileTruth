FileTruth File Authenticity Check Tool 0.3.4 (preview)

1. What is this
A fully local file authenticity inspection tool. It does not upload any file and does not use the network.
Drop in a file or choose one and it returns a verdict within seconds: No obvious signs of tampering / Suspicious traces found / High risk, together with every piece of evidence behind the verdict.
It supports dragging in multiple files, scanning whole folders, verifying hash manifests, and exporting reports.
Version 0.3.0 adds screenshot authenticity clues with a heatmap and clipboard paste, folder A/B comparison, a local SQLite file history ledger, and MP4/MOV/MP3 container forensics.
Version 0.3.1 fixes hash manifest parsing: GNU --tag / BSD lines with a space before the parenthesis, UTF-8 BOM and UTF-16 (PowerShell 5.1 redirection) manifests, and an explicit error with exit code 3 when no entry can be parsed.
Version 0.3.2 hardens adversarial input handling and export safety: PE files containing a %PDF- string are no longer misclassified; MP4 files with a leading free box are still detected; PDF stream stripping is linear-time; decompression and memory bombs in PNG zTXt, ZIP members, MP4 boxes, JPEG segments and ID3v2 frames are bounded; CSV cells starting with formula characters are neutralized; and CLI/GUI exports refuse to overwrite input files, including symbolic links.
Version 0.3.3 closes a hard-link bypass: output paths that are hard links to an input file are also rejected by CLI and GUI exports.
Version 0.3.4 fixes two parsing regressions: when a PNG exceeds the 100000-chunk limit, the report no longer claims all chunk CRCs passed and still checks for trailing data after IEND (reporting a warning if IEND is not found); MP4 detection now skips past more than 64 leading free boxes and recognizes DASH/fMP4 segments that start with styp and contain moof without falsely warning about a missing moov.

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
    screenshot_check.py screenshot heuristic scan and heatmap rendering (Pillow only)
    video_check.py      MP4/MOV box parsing and MP3/ID3 container forensics
    tree_compare.py     folder A/B recursive comparison and HTML export
    history.py          SQLite local file history ledger (record / list / diff)
    pdf_check.py        PDF structure, incremental updates, risky action analysis
    pe_check.py         PE structure, packing traits, checksum, digital signature
    archive_check.py    Office / ZIP / OLE analysis
    batch.py            batch scanning, hash manifest verification, HTML/CSV report export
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

Last results: Windows local 167 passed, 0 failed; Linux cloud 169 passed, 0 failed.
