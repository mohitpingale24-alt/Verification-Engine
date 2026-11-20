"""Read-only structural preflight using exactly the import endpoint's schema."""
from pydantic import ValidationError

from .schemas import ImportInventory


SCOPE = "Checks input structure only; it does not verify factual completeness, AWS behavior, or recovery success."


def validate_import(value):
    try:
        body = ImportInventory.model_validate(value)
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        return {"valid": False, "errors": [
            {"path": ".".join(map(str, error["loc"])) or "$",
             "message": error["msg"], "code": error["type"]}
            for error in errors[:100]], "error_count": len(errors),
            "summary": None, "scope": SCOPE}
    return {"valid": True, "errors": [], "error_count": 0,
            "summary": {field: len(getattr(body.payload, field))
                        for field in ("resources", "principals", "relationships", "gaps")},
            "scope": SCOPE}
