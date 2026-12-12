"""Extract bounded type and semantic codes without retaining values or keys."""

from itertools import islice

from app.schemas.traffic import BodyType, FieldMeaning, FieldShape


MEANINGS = {
    "id": FieldMeaning.OBJECT_REFERENCE, "objectid": FieldMeaning.OBJECT_REFERENCE,
    "resourceid": FieldMeaning.OBJECT_REFERENCE, "itemid": FieldMeaning.OBJECT_REFERENCE,
    "userid": FieldMeaning.SUBJECT, "user": FieldMeaning.SUBJECT, "accountid": FieldMeaning.SUBJECT,
    "ownerid": FieldMeaning.OWNERSHIP, "owner": FieldMeaning.OWNERSHIP,
    "role": FieldMeaning.ROLE, "roles": FieldMeaning.ROLE, "permissions": FieldMeaning.ROLE,
}
TYPES = {dict: BodyType.OBJECT, list: BodyType.ARRAY, str: BodyType.STRING, bool: BodyType.BOOLEAN,
         int: BodyType.NUMBER, float: BodyType.NUMBER, type(None): BodyType.NULL}


def body_shape(value) -> tuple[BodyType, tuple[FieldShape, ...]]:
    fields = set()
    pending = [(value, 0)]
    for _ in range(128):
        if not pending:
            break
        item, depth = pending.pop()
        if depth >= 6:
            continue
        if isinstance(item, dict):
            for name, child in islice(item.items(), 32):
                meaning = MEANINGS.get(name.lower().replace("_", "").replace("-", "")) if len(name) <= 48 else None
                if meaning:
                    fields.add((meaning, TYPES[type(child)]))
                if isinstance(child, (dict, list)):
                    pending.append((child, depth + 1))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item[:16])
    return TYPES[type(value)], tuple(FieldShape(meaning=m, kind=k) for m, k in sorted(fields))
