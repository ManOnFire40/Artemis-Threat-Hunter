"""Compile technique detections into per-version query cards."""
from dataclasses import asdict, dataclass, field

from artemis.detection_ast import And, Cond
from artemis.dialects import DIALECTS, LiteralCharError, RenderError

UNVERIFIED_NOTE = (
    "EventType filter omitted (value not verified for this version): "
    "may also match other event types — add the event type filter in your console")


@dataclass
class Card:
    technique_id: str
    title: str
    description: str
    false_positives: str
    source: str
    query: str | None
    unavailable_reason: str | None
    notes: list[str] = field(default_factory=list)
    sigma_id: str | None = None
    author: str | None = None
    level: str | None = None
    status: str | None = None
    hunt_id: str | None = None
    mode: str | None = None
    created: str | None = None
    modified: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


RAW_NOTE = "Your query — not checked by Artemis"


def compile_card(det, tech_id, version) -> Card | None:
    card = _compile_card(det, tech_id, version)
    if card is not None:
        card.created = getattr(det, "created", None)
        card.modified = getattr(det, "modified", None)
    return card


def _compile_card(det, tech_id, version) -> Card | None:
    """Compile one detection for one target. A raw (pasted-query) detection yields its text unchanged,
    or None when the analyst supplied no query for this target."""
    raw = getattr(det, "raw_queries", None)
    hunt_id = getattr(det, "hunt_id", None)
    if raw is not None:
        text = raw.get(version.id)
        if text is None:
            return None
        return Card(tech_id, det.title, det.description, det.false_positives, det.source,
                    text, None, [RAW_NOTE], det.sigma_id, getattr(det, "author", None),
                    getattr(det, "level", None), getattr(det, "status", None), hunt_id, "raw")
    card = Card(tech_id, det.title, det.description, det.false_positives,
                det.source, None, None, [], det.sigma_id,
                getattr(det, "author", None), getattr(det, "level", None), getattr(det, "status", None),
                hunt_id, "build" if det.source == "mine" else None)
    if not version.supported:
        card.unavailable_reason = version.unsupported_message
        return card
    if version.group != "kaspersky" or version.query_template is not None:
        return _compile_templated(card, det, version)
    ast = det.ast
    event_type = version.event_types.get(det.event)
    if event_type is None:
        card.notes.append(UNVERIFIED_NOTE)
    else:
        ast = And((Cond("event.type", "eq", event_type), ast))
    field_map = {**version.fields, "event.type": "EventType"}
    try:
        card.query = DIALECTS[version.dialect](ast, field_map)
    except LiteralCharError as err:
        card.unavailable_reason = err.for_target(version.label)
    except RenderError as err:
        card.unavailable_reason = str(err)
    return card


def _compile_templated(card, det, version) -> Card:
    """SIEM and EDR/XDR targets and KEDR Expert 8.0: `<event filter>` + `(<conditions>)` placed in the target's template.
    A kind without an event filter is never rendered (no filter-less queries)."""
    card.notes = list(version.caveats)
    event_filter = version.event_filters.get(det.event)
    if not event_filter:
        card.unavailable_reason = (version.unmapped_reason or
                                   f"not collected: {det.event} events are not mapped for {version.label}")
        return card
    # An override set to null removes a field for that event kind (the column does not exist there).
    field_map = {k: v for k, v in {**version.fields, **version.field_overrides.get(det.event, {})}.items() if v}
    try:
        conditions = DIALECTS[version.dialect](det.ast, field_map)
    except LiteralCharError as err:
        card.unavailable_reason = err.for_target(version.label)
        return card
    except RenderError as err:
        card.unavailable_reason = str(err)
        return card
    card.query = (version.query_template.replace("{event_filter}", event_filter)
                  .replace("{conditions}", f"({conditions})"))
    return card


def compile_all(techniques, versions) -> dict:
    out = {}
    for v in versions:
        per = {}
        if v.supported:
            for t in techniques:
                per[t.id] = [c.to_dict() for d in t.detections if (c := compile_card(d, t.id, v)) is not None]
        out[v.id] = per
    return out
