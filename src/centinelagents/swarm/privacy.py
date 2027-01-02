"""Privacy checks that measure instead of assuming: how many people in a data set can be singled out."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterator

from .models import CodeFinding, SourceFile
from .rules import make

MIN_ROWS = 20
_DIRECT = re.compile(r"(?i)^(?:full_?name|name|first_?name|last_?name|surname|email|phone|mobile|address|ssn|cedula|dni|passport|nombre|apellido|correo|telefono)$")
_QUASI = re.compile(r"(?i)^(?:zip(?:_?code)?|postal_?code|postcode|yob|dob|birth_?(?:date|year|day)|date_of_birth|age|sex|gender|race|ethnicity|"
                    r"city|province|parish|neighborhood|occupation|job|marital_?status|nationality|edad|sexo|genero|fecha_nacimiento|ciudad)$")
_SENSITIVE = re.compile(r"(?i)^(?:diagnosis|disease|condition|treatment|medication|hiv\w*|salary|income|religion|party|vote\w*|"
                        r"credit_?score|balance|diagnostico|salario|ingreso)$")


def _rows(sf: SourceFile) -> tuple[list[dict], int]:
    """Rows of the data set and the line of its first record."""
    if sf.lang == "data":
        try:
            dialect = csv.Sniffer().sniff(sf.text[:4096], ",;\t|")
        except csv.Error:
            return [], 1
        return [r for r in csv.DictReader(io.StringIO(sf.text), dialect=dialect)], 1
    if sf.lang == "json" and sf.text.lstrip()[:1] in "[{":
        try:
            data = json.loads(sf.text)
        except (ValueError, RecursionError):
            return [], 1
        if isinstance(data, dict):
            data = max((v for v in data.values() if isinstance(v, list)), key=len, default=[])
        if isinstance(data, list) and data and all(isinstance(r, dict) for r in data):
            return data, 1
    return [], 1


def scan_dataset(sf: SourceFile) -> Iterator[CodeFinding]:
    if sf.lang not in {"json", "data"}:
        return
    rows, line = _rows(sf)
    if len(rows) < MIN_ROWS:
        return
    columns = [str(c) for c in rows[0]]
    direct = [c for c in columns if _DIRECT.match(c)]
    quasi = [c for c in columns if _QUASI.match(c)]
    sensitive = [c for c in columns if _SENSITIVE.match(c)]
    # Only column names and counts are reported, never values.
    if direct and (quasi or sensitive or len(direct) > 1):
        yield make("PRI-DATASET", sf, line, snippet="columns: " + ", ".join(columns[:12]),
                   note=f"{len(rows)} records with {', '.join(direct[:6])}.")
    elif len(quasi) >= 2:
        groups = Counter(tuple(str(r.get(c)) for c in quasi) for r in rows)
        unique = sum(n for n in groups.values() if n == 1)
        k = min(groups.values())
        if unique:
            yield make("PRI-REID", sf, line, snippet="columns: " + ", ".join(columns[:12]),
                       severity="HIGH" if sensitive else "MEDIUM",
                       note=f"Measured: {unique} of {len(rows)} records ({unique / len(rows):.0%}) are unique by ({', '.join(quasi)}); k = {k}.")
        elif sensitive:
            seen: dict[tuple, set] = defaultdict(set)
            for r in rows:
                seen[tuple(str(r.get(c)) for c in quasi)].add(tuple(str(r.get(c)) for c in sensitive))
            same = [g for g, values in seen.items() if len(values) == 1]
            if same:
                yield make("PRI-REID", sf, line, snippet="columns: " + ", ".join(columns[:12]),
                           note=f"Measured: k = {k}, but in {len(same)} of {len(seen)} groups everyone shares the same "
                                f"{', '.join(sensitive)}, so belonging to the group reveals it.")
