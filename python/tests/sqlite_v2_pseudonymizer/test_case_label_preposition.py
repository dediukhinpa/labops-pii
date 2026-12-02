"""Падежная метка: не угадывать род на равновесном имени (D4) и добивать падеж предлогом (D5).

D4: «Кузнецову Марину» (вин.) помечалось дательным, потому что род брался по первому разбору
имени («Марину» → masc). D5: форма «Кузнецовой Марине Олеговне» неоднозначна дат./предл. и без
контекста метки не получала — управляющий предлог («о») снимает неоднозначность.
"""

from __future__ import annotations

from labops_pii.morph import person_case
from labops_pii.service import Pseudonymizer


def test_accusative_not_mislabeled_as_dative() -> None:
    """D4: равновесное имя больше не даёт ошибочный дательный у винительной формы."""
    assert person_case("Кузнецову Марину") != "datv"


def test_ambiguous_form_without_preposition_has_no_label() -> None:
    """Без управляющего предлога неоднозначная форма остаётся без метки (как раньше)."""
    assert person_case("Кузнецову Марину") is None
    assert person_case("Кузнецовой Марине Олеговне") is None


def test_preposition_resolves_locative() -> None:
    """D5: предлог «о» делает форму предложной."""
    assert person_case("Кузнецовой Марине Олеговне", preposition="о") == "loct"


def test_preposition_resolves_accusative() -> None:
    assert person_case("Кузнецову Марину", preposition="про") == "accs"


def test_preposition_resolves_dative() -> None:
    assert person_case("Кузнецову Марину", preposition="к") == "datv"


def test_ambiguous_preposition_does_not_guess() -> None:
    """Многозначный предлог (на: вин./предл.) метку не навязывает."""
    assert person_case("Кузнецову Марину", preposition="на") is None


def test_unambiguous_cases_keep_label() -> None:
    """Регресс: однозначные падежи по-прежнему размечаются."""
    assert person_case("Кузнецовой Марины Олеговны") == "gent"
    assert person_case("Соколовой Мариной") == "ablt"
    assert person_case("Кузнецову Ольгу Игоревну") == "accs"


def test_service_locative_roundtrip(service: Pseudonymizer) -> None:
    """Предложный падеж после «о» восстанавливается точно (один человек, один токен)."""
    thread = "t-loct-prep"
    text = (
        "Кузнецова Марина Олеговна — кандидат. "
        "Отзыв о Кузнецовой Марине Олеговне положительный."
    )
    masked, entities = service.pseudonymize(thread, text, case_labels=True)
    assert len({e.token for e in entities if e.type == "PERSON"}) == 1, masked
    assert service.restore(thread, masked) == text
