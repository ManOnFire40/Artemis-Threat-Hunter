"""What discovery found in one SIEM: its sources (with the event ids seen in each) and its field names."""
from dataclasses import dataclass, field


@dataclass
class Source:
    """One place events come from.
    splunk  attrs: index, sourcetype, source
    qradar  attrs: log_source_type
    elastic attrs: field (event.dataset or event.module), value"""
    id: str
    name: str
    attrs: dict
    count: int = 0
    codes: dict = field(default_factory=dict)   # event id (str) -> events seen
    fields: list = field(default_factory=list)  # field names seen in this source ([] = not known per source)

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "attrs": dict(self.attrs), "count": self.count,
                "codes": dict(self.codes), "fields": list(self.fields)}

    @classmethod
    def from_dict(cls, d: dict) -> "Source":
        return cls(str(d["id"]), str(d.get("name") or d["id"]), dict(d.get("attrs") or {}), int(d.get("count") or 0),
                   {str(k): int(v) for k, v in (d.get("codes") or {}).items()},
                   [str(f) for f in d.get("fields") or []])


@dataclass
class Inventory:
    platform: str
    sources: list = field(default_factory=list)
    fields: list = field(default_factory=list)  # every field name seen (all sources)
    meta: dict = field(default_factory=dict)    # url, index_pattern, collected, window, mode ... (never secrets)
    warnings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"platform": self.platform, "sources": [s.to_dict() for s in self.sources],
                "fields": list(self.fields), "meta": dict(self.meta), "warnings": list(self.warnings)}

    @classmethod
    def from_dict(cls, d: dict) -> "Inventory":
        if not isinstance(d, dict) or "platform" not in d:
            raise ValueError("not a discovery result")
        return cls(str(d["platform"]), [Source.from_dict(s) for s in d.get("sources") or []],
                   [str(f) for f in d.get("fields") or []], dict(d.get("meta") or {}),
                   [str(w) for w in d.get("warnings") or []])

    def merge(self, other: "Inventory") -> "Inventory":
        """Combine two partial results of one platform (e.g. QRadar's property list + its event id counts)."""
        if other.platform != self.platform:
            raise ValueError(f"cannot combine {self.platform} and {other.platform} results")
        by_id = {s.id: s for s in self.sources}
        for s in other.sources:
            mine = by_id.get(s.id)
            if mine is None:
                by_id[s.id] = s
                continue
            mine.count += s.count
            for k, v in s.codes.items():
                mine.codes[k] = mine.codes.get(k, 0) + v
            mine.fields = sorted(set(mine.fields) | set(s.fields))
        fields = sorted(set(self.fields) | set(other.fields))
        return Inventory(self.platform, list(by_id.values()), fields, {**self.meta, **other.meta},
                         self.warnings + [w for w in other.warnings if w not in self.warnings])


def add_row(by_id: dict, sid: str, name: str, attrs: dict, code: str | None, count: int, fields=()) -> None:
    """Accumulate one (source, event id) row of a discovery result."""
    src = by_id.get(sid)
    if src is None:
        src = by_id[sid] = Source(sid, name, attrs)
    src.count += count
    if code not in (None, "", "-", "(none)"):
        src.codes[code] = src.codes.get(code, 0) + count
    if fields:
        src.fields = sorted(set(src.fields) | set(fields))
