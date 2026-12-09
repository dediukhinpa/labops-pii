"""patch-146: словарный отсев NER («Д») и гигиена лемм треда («Г1») на настоящем NER.

Набор строк - `fixtures/product_words_146.json` (вымышленные товары, ФИО, контакты). Флаги:
PSEUDONYMIZER_NER_DICTIONARY_FILTER и PSEUDONYMIZER_THREAD_LEMMA_HYGIENE, по умолчанию
выключены, и тогда вывод сервиса побайтно равен эталону, снятому на v1.3.3.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from labops_pii import api
from labops_pii.config import (
    ENV_NER_DICTIONARY_FILTER,
    ENV_THREAD_LEMMA_HYGIENE,
    ConfigError,
    Settings,
    load_settings,
)
from labops_pii.detector import Detection, PiiDetector, PiiType
from labops_pii.morph import has_person_sign, is_common_word
from labops_pii.service import Pseudonymizer
from labops_pii.store import MemoryReplacementStore
from tests.core.golden_146 import GOLDEN_FILE, load_cases, observe

CASES = load_cases()
PRODUCT_KINDS = ("product", "brand")
# Ложные PERSON на товарных строках набора (настоящий NER): выкл. - все 12 товаров с заглавных
# и 4 марки; вкл. - остаются слова вне словаря («Термокружка», «Оверсайз», «Шоппер»), слова с
# разбором имя/фамилия («Сковорода», «Мельхиор», «Аврора») и марки (вариант «В» не делаем)
EXPECTED_PRODUCT_FINDINGS = {"off": 16, "on": 11}
# Товары, которые словарный отсев снимает: все слова словарные нарицательные
DROPPED_BY_FILTER = {"t01", "t02", "t03", "t04", "t05"}
# Известный остаток (принят владельцем) - показывается как есть, при обоих значениях флага:
# «Мороз» - фамилия по словарю, «Соболь» - одушевлённое (частая фамилия), «Белый» NER не берёт
RESIDUAL_AS_IS = {"r01": ["Мороз"], "r02": ["Соболь"], "r03": []}


def _by_id(section: str) -> dict[str, dict[str, Any]]:
    """Записи раздела набора по id."""
    return {item["id"]: item for item in CASES[section]}


@pytest.fixture(scope="module")
def detector_off() -> PiiDetector:
    """Детектор 1.3.3 (флаг словарного отсева выключен)."""
    return PiiDetector()


@pytest.fixture(scope="module")
def detector_on() -> PiiDetector:
    """Детектор со словарным отсевом NER."""
    return PiiDetector(ner_dictionary_filter=True)


@pytest.fixture(params=["off", "on"])
def detector(
    request: pytest.FixtureRequest, detector_off: PiiDetector, detector_on: PiiDetector
) -> Iterator[PiiDetector]:
    """Оба детектора по очереди: правила ФИО и контактов не зависят от флага."""
    yield detector_off if request.param == "off" else detector_on


def _persons(text: str, found: list[Detection]) -> list[str]:
    """Тексты находок PERSON."""
    return [text[d.start:d.end] for d in found if d.pii_type is PiiType.PERSON]


def _covered(text: str, found: list[Detection], needle: str, person: bool) -> bool:
    """Фрагмент закрыт находкой нужного вида (PERSON или любая не PERSON)."""
    start = text.index(needle)
    end = start + len(needle)
    return any(
        d.start <= start and end <= d.end and (d.pii_type is PiiType.PERSON) is person
        for d in found
    )


def _product_findings(detector: PiiDetector) -> dict[str, list[str]]:
    """Ложные PERSON по товарным строкам набора: id -> тексты находок."""
    result: dict[str, list[str]] = {}
    for case in CASES["cases"]:
        if case["kind"] in PRODUCT_KINDS:
            persons = _persons(case["text"], detector.detect(case["text"]))
            if persons:
                result[case["id"]] = persons
    return result


# --- Д: словарный отсев находок NER ---------------------------------------------------------


def test_filter_drops_common_word_product_findings(
    detector_off: PiiDetector, detector_on: PiiDetector
) -> None:
    off = _product_findings(detector_off)
    on = _product_findings(detector_on)
    assert sum(len(v) for v in off.values()) == EXPECTED_PRODUCT_FINDINGS["off"]
    assert sum(len(v) for v in on.values()) == EXPECTED_PRODUCT_FINDINGS["on"]
    assert set(off) - set(on) == DROPPED_BY_FILTER
    assert set(on) <= set(off)  # отсев только снимает находки, новых не даёт


def test_person_names_stay_masked(detector: PiiDetector) -> None:
    for case in CASES["cases"]:
        if case["kind"] != "person":
            continue
        found = detector.detect(case["text"])
        for needle in case["must_mask"]:
            assert _covered(case["text"], found, needle, person=True), (case["id"], needle)


def test_contacts_and_requisites_stay_masked(detector: PiiDetector) -> None:
    for case in CASES["cases"]:
        if case["kind"] != "contact":
            continue
        found = detector.detect(case["text"])
        for needle in case["must_mask"]:
            assert _covered(case["text"], found, needle, person=False), (case["id"], needle)


def test_known_residual_surname_common_noun_as_is(detector: PiiDetector) -> None:
    """Одиночная фамилия-нарицательное: показано как есть (остаток принят владельцем)."""
    residual = {
        case["id"]: _persons(case["text"], detector.detect(case["text"]))
        for case in CASES["cases"]
        if case["kind"] == "residual"
    }
    assert residual == RESIDUAL_AS_IS


def test_initial_is_never_common_word() -> None:
    """Инициал не нарицательное: находка «Термос И.» остаётся ФИО; строчная «л» - литры."""
    assert not is_common_word("И")
    assert is_common_word("л") and not is_common_word("Л")


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("Термос", True), ("Стальной", True), ("Ложки", True), ("Нержавеющие", True),
        ("мл", True), ("шт", True), ("л", True),
        ("Мороз", False),  # разбор «фамилия»
        ("Сковорода", False),  # неодушевлённое, но есть разбор «фамилия»
        ("Мельник", False), ("Соболь", False),  # одушевлённые существительные
        ("Мария", False), ("Петровна", False),
        ("Ростекс", False), ("Шоппер", False),  # вне словаря
        ("И", False),  # инициал
    ],
)
def test_is_common_word(word: str, expected: bool) -> None:
    assert is_common_word(word) is expected


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("иванов", True), ("мария", True), ("петрович", True), ("мороз", True),
        ("ферзухин", True),  # вне словаря, догадка pymorphy - фамилия
        ("аврора", True),  # имя
        ("ложка", False), ("кружка", False), ("классик", False), ("брелок", False),
        ("ростекс", False), ("белый", False), ("соболь", False),
        ("smith", True),  # латиница - прежнее поведение
        ("и", True),  # инициал
    ],
)
def test_has_person_sign(word: str, expected: bool) -> None:
    assert has_person_sign(word) is expected


# --- без флагов: байт в байт 1.3.3 ----------------------------------------------------------


def test_flags_off_byte_identical_to_v133(detector_off: PiiDetector) -> None:
    golden = json.loads(GOLDEN_FILE.read_text(encoding="utf-8"))
    default = observe(detector_off, Pseudonymizer(detector_off, MemoryReplacementStore()))
    explicit_detector = PiiDetector(ner_dictionary_filter=False)
    explicit = observe(
        explicit_detector,
        Pseudonymizer(explicit_detector, MemoryReplacementStore(), thread_lemma_hygiene=False),
    )
    assert default == golden
    assert explicit == golden


# --- вторая линия: /check и перемаскировка сообщения tool целиком ---------------------------


def test_second_line_check_and_remask_use_filter(
    detector_off: PiiDetector, detector_on: PiiDetector
) -> None:
    item = _by_id("tool_json")["j01"]
    off = Pseudonymizer(detector_off, MemoryReplacementStore())
    on = Pseudonymizer(detector_on, MemoryReplacementStore(), thread_lemma_hygiene=True)
    assert off.check(item["text"]) == [PiiType.PERSON.value]
    assert off.remask("t", item["text"])[0] != item["text"]
    assert on.check(item["text"]) == []
    assert on.remask("t", item["text"]) == (item["text"], [])


@pytest.mark.parametrize("item_id", ["j02", "j03"])
def test_second_line_still_masks_people_and_requisites(
    detector_on: PiiDetector, item_id: str
) -> None:
    item = _by_id("tool_json")[item_id]
    service = Pseudonymizer(detector_on, MemoryReplacementStore(), thread_lemma_hygiene=True)
    assert PiiType.PERSON.value in service.check(item["text"])
    remasked, _ = service.remask("t", item["text"])
    for needle in item["must_mask"]:
        assert needle not in remasked, needle


# --- многоходовость: леммы треда --------------------------------------------------------------


def _run_thread(service: Pseudonymizer, thread_id: str, turns: list[list[str]]) -> list[str]:
    """Ходы треда по порядку (каждый - пачка); тексты последнего хода."""
    last: list[str] = []
    for texts in turns:
        last = [masked for masked, _ in service.pseudonymize_batch(thread_id, texts)]
    return last


def _assert_last_turn(last: list[str], thread: dict[str, Any], *, keep_open: bool) -> None:
    """В последнем ходе must_mask закрыто; must_keep открыто (keep_open) или закрыто."""
    joined = "\n".join(last)
    for needle in thread["must_mask"]:
        assert needle not in joined, needle
    for needle in thread["must_keep"]:
        assert (needle in joined) is keep_open, (needle, joined)


@pytest.mark.parametrize("thread_id", ["th01", "th02"])
def test_thread_false_lemma_spreads_with_flags_off(
    detector_off: PiiDetector, thread_id: str
) -> None:
    """Прежнее поведение: товар, ложно принятый за ФИО в ходе 1, закрыт и в ходе 2."""
    thread = _by_id("threads")[thread_id]
    service = Pseudonymizer(detector_off, MemoryReplacementStore())
    last = _run_thread(service, thread_id, thread["turns"])
    _assert_last_turn(last, thread, keep_open=False)


@pytest.mark.parametrize("thread_id", ["th01", "th02"])
def test_thread_flags_on_product_open_surname_masked(
    detector_on: PiiDetector, thread_id: str
) -> None:
    thread = _by_id("threads")[thread_id]
    service = Pseudonymizer(detector_on, MemoryReplacementStore(), thread_lemma_hygiene=True)
    last = _run_thread(service, thread_id, thread["turns"])
    _assert_last_turn(last, thread, keep_open=True)


def test_hygiene_alone_masks_in_own_text_but_not_in_thread(detector_off: PiiDetector) -> None:
    """Только «Г1»: ложная находка закрыта в своём тексте, но лемма её дальше не закрывает."""
    thread = _by_id("threads")["th01"]
    service = Pseudonymizer(detector_off, MemoryReplacementStore(), thread_lemma_hygiene=True)
    first = [m for m, _ in service.pseudonymize_batch("g1", thread["turns"][0])]
    assert "Ручка" not in first[0]  # NER взял товар за ФИО: в своём тексте он закрыт
    last = _run_thread(service, "g1", thread["turns"][1:])
    _assert_last_turn(last, thread, keep_open=True)


def test_hygiene_cleans_lemma_accumulated_before_flag(detector_off: PiiDetector) -> None:
    """Тред, испорченный до флага: лемма «кружка» уже в таблице, сброс не нужен."""
    thread = _by_id("threads")["th03"]
    store = MemoryReplacementStore()
    before = Pseudonymizer(detector_off, store)
    turns: list[list[str]] = thread["turns"]
    second = _run_thread(before, "legacy", turns[:2])
    assert "Кружка" not in second[0]  # до флага лемма закрывала товар в следующем ходе
    assert before.check("Кружка синяя", "legacy") == [PiiType.PERSON.value]
    after = Pseudonymizer(detector_off, store, thread_lemma_hygiene=True)
    last = _run_thread(after, "legacy", turns[2:])
    _assert_last_turn(last, thread, keep_open=True)
    # Запрос внешнего инструмента (/check с тредом) больше не отклоняется из-за товара
    assert after.check("Кружка синяя", "legacy") == []
    # Имя из той же ложной находки - по словарю имя: лемма им по-прежнему закрывает
    assert "Аврора" not in after.pseudonymize("legacy", "Цвет как у Аврора")[0]


def test_hygiene_known_residual_common_noun_surname(detector_off: PiiDetector) -> None:
    """Остаток «Г1» (принят владельцем): фамилия, которую словарь знает только нарицательным,
    после полного ФИО в одиночку закрывается лишь NER, а не леммой треда."""
    full = "Отгрузку подтвердил Белый Иван Петрович"
    alone = "Белый подтвердил отгрузку"
    off = Pseudonymizer(detector_off, MemoryReplacementStore())
    on = Pseudonymizer(detector_off, MemoryReplacementStore(), thread_lemma_hygiene=True)
    assert on.pseudonymize("fresh", alone)[0] == alone  # без леммы NER это слово не берёт
    for service in (off, on):
        assert "Белый" not in service.pseudonymize("t", full)[0]
    assert "Белый" not in off.pseudonymize("t", alone)[0]
    assert "Белый" in on.pseudonymize("t", alone)[0]


# --- настройки и сборка сервиса -------------------------------------------------------------


BASE_ENV = {"PSEUDONYMIZER_API_TOKEN": "t"}


def test_flags_default_off() -> None:
    settings = load_settings(BASE_ENV)
    assert settings.ner_dictionary_filter is False
    assert settings.thread_lemma_hygiene is False


@pytest.mark.parametrize("name", [ENV_NER_DICTIONARY_FILTER, ENV_THREAD_LEMMA_HYGIENE])
def test_flags_strict(name: str) -> None:
    with pytest.raises(ConfigError, match=name):
        load_settings({**BASE_ENV, name: "onn"})
    assert getattr(load_settings({**BASE_ENV, name: "on"}), _field(name)) is True


def _field(env_name: str) -> str:
    """Поле Settings для переменной флага."""
    return {
        ENV_NER_DICTIONARY_FILTER: "ner_dictionary_filter",
        ENV_THREAD_LEMMA_HYGIENE: "thread_lemma_hygiene",
    }[env_name]


def test_create_app_passes_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_detector(*args: Any, **kwargs: Any) -> object:
        seen["detector"] = kwargs
        return object()

    real = api.Pseudonymizer

    def spy_service(*args: Any, **kwargs: Any) -> Pseudonymizer:
        seen["service"] = kwargs
        return real(*args, **kwargs)

    monkeypatch.setattr(api, "PiiDetector", fake_detector)
    monkeypatch.setattr(api, "Pseudonymizer", spy_service)
    settings = Settings(api_token="t", ner_dictionary_filter=True, thread_lemma_hygiene=True)
    api.create_app(settings, MemoryReplacementStore())
    assert seen["detector"]["ner_dictionary_filter"] is True
    assert seen["service"]["thread_lemma_hygiene"] is True
