"""Наблюдение patch-146 на фикстурах: что сервис делает с набором строк (без новых API).

Модуль нарочно использует только API 1.3.3 (`PiiDetector()`, `Pseudonymizer(det, store)`):
тем же кодом снят эталон на v1.3.3 (`fixtures/product_words_146_v133.json`), и тест
сравнивает с ним вывод текущего кода при выключенных флагах - байт в байт.

Пересъёмка эталона (из каталога python, PYTHONPATH - дерево v1.3.3):
    python -m tests.core.golden_146 > tests/fixtures/product_words_146_v133.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from labops_pii.detector import PiiDetector
from labops_pii.service import Pseudonymizer
from labops_pii.store import MemoryReplacementStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CASES_FILE = FIXTURES / "product_words_146.json"
GOLDEN_FILE = FIXTURES / "product_words_146_v133.json"


def load_cases() -> dict[str, Any]:
    """Набор строк patch-146 (общий для прототипов)."""
    data: dict[str, Any] = json.loads(CASES_FILE.read_text(encoding="utf-8"))
    return data


def _masked(service: Pseudonymizer, thread_id: str, text: str) -> dict[str, Any]:
    """Маскированный текст и сущности одного вызова."""
    masked, entities = service.pseudonymize(thread_id, text)
    return {"text": masked, "entities": [[e.type, e.token] for e in entities]}


def observe(detector: PiiDetector, service: Pseudonymizer) -> dict[str, Any]:
    """Всё, что сервис делает с набором: находки, маска, /check, перемаскировка, треды.

    Args:
        detector: Детектор (у эталона - `PiiDetector()` 1.3.3).
        service: Сервис поверх него с чистой таблицей замен.

    Returns:
        Словарь, пригодный для JSON и побайтного сравнения.
    """
    data = load_cases()
    out: dict[str, Any] = {"cases": {}, "tool_json": {}, "threads": {}}
    for case in data["cases"]:
        text = case["text"]
        out["cases"][case["id"]] = {
            "detect": [
                [d.start, d.end, d.pii_type.value, d.key, d.priority, d.exact]
                for d in detector.detect(text)
            ],
            "masked": _masked(service, f"case-{case['id']}", text),
        }
    for item in data["tool_json"]:
        thread = f"json-{item['id']}"
        remasked, entities = service.remask(thread, item["text"])
        out["tool_json"][item["id"]] = {
            "check": service.check(item["text"]),
            "remask": {"text": remasked, "entities": [[e.type, e.token] for e in entities]},
        }
    for thread in data["threads"]:
        turns = []
        for texts in thread["turns"]:
            batch = service.pseudonymize_batch(f"thread-{thread['id']}", texts)
            turns.append([[masked, [[e.type, e.token] for e in ents]] for masked, ents in batch])
        out["threads"][thread["id"]] = turns
    return out


def main() -> None:
    """Печатает наблюдение кода из PYTHONPATH (эталон снимается на v1.3.3)."""
    detector = PiiDetector()
    service = Pseudonymizer(detector, MemoryReplacementStore())
    json.dump(observe(detector, service), sys.stdout, ensure_ascii=False, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
