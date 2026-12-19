import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from vpe.ingest.schemas import Asset, Finding

ModelT = TypeVar("ModelT", bound=BaseModel)


@dataclass(frozen=True)
class RowError:
    source: str
    row: int
    message: str


class IngestionError(ValueError):
    """Raised when one or more input records fail validation."""

    def __init__(self, errors: list[RowError]):
        self.errors = tuple(errors)
        details = "\n".join(f"{error.source}, row {error.row}: {error.message}" for error in errors)
        super().__init__(details)


def _validate_record(
    model: type[ModelT],
    record: object,
    source: str,
    row: int,
) -> ModelT:
    if not isinstance(record, dict):
        raise IngestionError([RowError(source, row, "Expected a JSON object or CSV record")])

    normalized = {
        key: value if not isinstance(value, str) or value.strip() else None
        for key, value in record.items()
    }

    try:
        return model.model_validate(normalized)
    except ValidationError as exc:
        errors = []
        for item in exc.errors(include_url=False):
            field = ".".join(str(part) for part in item["loc"])
            message = f"{field}: {item['msg']}" if field else item["msg"]
            errors.append(RowError(source, row, message))

        raise IngestionError(errors) from exc


def _load_json(path: str | Path, model: type[ModelT]) -> list[ModelT]:
    source = str(path)

    with Path(path).open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise IngestionError([RowError(source, 1, "JSON root must be an array of records")])

    records = []
    errors = []

    for index, item in enumerate(data, start=1):
        try:
            records.append(_validate_record(model, item, source, index))
        except IngestionError as exc:
            errors.extend(exc.errors)

    if errors:
        raise IngestionError(errors)

    return records


def _load_csv(path: str | Path, model: type[ModelT]) -> list[ModelT]:
    source = str(path)

    with Path(path).open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise IngestionError([RowError(source, 1, "CSV file is empty or has no header")])

        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise IngestionError([RowError(source, 1, "CSV contains duplicate column names")])

        if any(not name.strip() for name in reader.fieldnames):
            raise IngestionError([RowError(source, 1, "CSV contains an empty column name")])

        records = []
        errors = []

        for row_number, row in enumerate(reader, start=2):
            if None in row:
                errors.append(RowError(source, row_number, "Row contains extra columns"))
                continue

            try:
                records.append(_validate_record(model, row, source, row_number))
            except IngestionError as exc:
                errors.extend(exc.errors)

    if errors:
        raise IngestionError(errors)

    return records


def load_assets_csv(path: str | Path) -> list[Asset]:
    return _load_csv(path, Asset)


def load_assets_json(path: str | Path) -> list[Asset]:
    return _load_json(path, Asset)


def load_findings_csv(path: str | Path) -> list[Finding]:
    return _load_csv(path, Finding)


def load_findings_json(path: str | Path) -> list[Finding]:
    return _load_json(path, Finding)
