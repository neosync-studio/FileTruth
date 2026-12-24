import hashlib


def human_size(n):
    units = ["B", "KB", "MB", "GB", "TB"]
    v = float(n)
    i = 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024.0
        i += 1
    if i == 0:
        return f"{int(n)} B"
    return f"{v:.2f} {units[i]}"


def safe_display_text(value):
    if not isinstance(value, str):
        return value
    try:
        return value.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace')
    except Exception:
        return value.encode('utf-8', 'replace').decode('utf-8', 'replace')


def compute_hashes(path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}