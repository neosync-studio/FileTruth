from .i18n import tr

from dataclasses import dataclass, field
LEVEL_RANK = {'ok': 0, 'info': 1, 'warn': 2, 'danger': 3}
VERDICT_TEXT = {'clean': tr('未见明显篡改痕迹'), 'warn': tr('存在可疑痕迹'), 'danger': tr('高风险：疑似被篡改或伪装')}

@dataclass
class Finding:
    level: str
    title: str
    detail: str = ''

@dataclass
class Report:
    path: str
    size: int = 0
    kind: str = 'unknown'
    kind_label: str = tr('未知格式')
    ext: str = ''
    findings: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    hashes: dict = field(default_factory=dict)
    timeline: dict = field(default_factory=dict)
    video_frames: dict = field(default_factory=dict)

    def add(self, level, title, detail=''):
        self.findings.append(Finding(level, title, detail))

    def fact(self, label, value):
        if value not in (None, '', []):
            self.facts.append((label, str(value)))

    def sort(self):
        self.findings.sort(key=lambda f: -LEVEL_RANK.get(f.level, 0))

    @property
    def verdict(self):
        top = 0
        for f in self.findings:
            top = max(top, LEVEL_RANK.get(f.level, 0))
        if top >= 3:
            return 'danger'
        if top == 2:
            return 'warn'
        return 'clean'

    @property
    def verdict_text(self):
        return VERDICT_TEXT[self.verdict]

    def count(self, level):
        return sum((1 for f in self.findings if f.level == level))
