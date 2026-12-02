"""Кореференция женских имён в косвенных падежах: «Марину» не должно порождать второй токен.

Баг (02.12.2026): у имени с равновесными мужским и женским разборами («Марину» → masc «марин»
0.5 / femn «марина» 0.5) лемма уходила в мужскую, ключ ФИО расходился с именительным, и один
человек получал несколько токенов. На восстановлении это давало обрезанные/подменённые ФИО
в документах («Дарья Влад»).
"""

from __future__ import annotations

import pytest

from labops_pii.morph import keys_compatible, person_key
from labops_pii.service import Pseudonymizer

# Женские имена с равновесным мужским разбором в косвенном падеже (именительный / винительный).
AMBIGUOUS_FEMALE_NAMES = (
    ("Марина", "Марину"),
    ("Галина", "Галину"),
    ("Полина", "Полину"),
    ("Карина", "Карину"),
)


@pytest.mark.parametrize(("nomn", "accs"), AMBIGUOUS_FEMALE_NAMES)
def test_ambiguous_female_name_same_lemma_in_key(nomn: str, accs: str) -> None:
    """Полное ФИО с отчеством в косвенном падеже даёт тот же ключ, что и в именительном."""
    assert person_key(f"Кузнецова {nomn} Олеговна") == person_key(f"Кузнецову {accs} Олеговну")


@pytest.mark.parametrize(("nomn", "accs"), AMBIGUOUS_FEMALE_NAMES)
def test_ambiguous_female_name_keys_compatible(nomn: str, accs: str) -> None:
    """Краткая косвенная форма («Кузнецову Марину») совместима с полным ФИО того же человека."""
    full = person_key(f"Кузнецова {nomn} Олеговна")
    short = person_key(f"Кузнецову {accs}")
    assert keys_compatible(full, short)


def test_male_name_genitive_still_masculine() -> None:
    """Регресс-страховка: мужское имя в родительном не должно стать женским."""
    assert person_key("Кузнецов Марк Олегович") == person_key("Кузнецова Марка Олеговича")


def test_single_token_across_cases(service: Pseudonymizer) -> None:
    """Один человек в трёх падежах — один токен PERSON, restore совпадает с оригиналом."""
    thread = "t-fem-coref"
    # Падежи с однозначной меткой (им./вин./род.): проверяем и склейку личности, и точное
    # восстановление. Неоднозначные по форме дат./предл. — отдельный дефект D5 (метки падежа).
    text = (
        "Кузнецова Марина Олеговна — кандидат. Пригласить Кузнецову Марину Олеговну. "
        "Резюме Кузнецовой Марины Олеговны приложено."
    )
    masked, entities = service.pseudonymize(thread, text, case_labels=True)
    persons = {e.token for e in entities if e.type == "PERSON"}
    assert len(persons) == 1, masked
    assert service.restore(thread, masked) == text
