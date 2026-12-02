import { describe, expect, test } from 'bun:test';

import {
  detectAddresses,
  detectNamesAndAddresses,
  detectPersons,
  replaceSpans,
  type DetectorOptions,
} from '../src/index';

// Набор sqlite_v2: адреса ищутся, «вектрик» в белом списке
const SQLITE_V2: DetectorOptions = { maskAddresses: true, allowedWords: ['вектрик'] };

/** Тексты найденных ФИО. */
function persons(text: string, options: DetectorOptions = SQLITE_V2): string[] {
  return detectPersons(text, options).map((span) => span.text);
}

describe('ФИО в кавычках без слов вокруг (дефект 1.1.1 был в Python-сервисе, TS ловил)', () => {
  const FULL = 'Белоусова Анна Сергеевна';
  const OTHER = 'Игорь Валентинович Крутоголов';
  const pairs: [string, string][] = [
    ['«', '»'],
    ['„', '“'],
    ['“', '”'],
    ['"', '"'],
    ['‹', '›'],
  ];

  test.each(pairs)('кавычки %s...%s: ФИО находится без префикса и с ним', (left, right) => {
    for (const name of [FULL, OTHER]) {
      expect(persons(`${left}${name}${right}`)).toEqual([name]);
      expect(persons(`ФИО: ${left}${name}${right}`)).toEqual([name]);
      expect(persons(`Кандидат ${left}${name}${right}`)).toEqual([name]);
      expect(persons(`${left}${name}${right}\nОпыт: 5 лет`)).toEqual([name]);
      expect(persons(`| 1 | ${left}${name}${right} | Москва |`)).toEqual([name]);
    }
  });

  test('ФИО в строке JSON с экранированными кавычками', () => {
    const body = JSON.stringify({ comment: `ФИО: "${FULL}" принят` });
    expect(persons(body)).toEqual([FULL]);
  });

  test.each([
    '«Ромашка»',
    '«Яндекс»',
    '«Сбер»',
    'Войти в «Яндекс Маркет»',
    'Приложение «Сбер Банк Онлайн»',
    'ООО «Красная Роза Трейд»',
    'ООО «Торговый Дом Ромашка»',
    'Фильм «Вторая Мировая Война»',
    'Газета «Белая Ночь»',
  ])('название «%s» не ФИО', (text) => {
    expect(persons(text)).toEqual([]);
  });
});

describe('ФИО: явные случаи', () => {
  test.each([
    ['Иванов Иван', 'Иванов Иван'],
    ['Иванову Петру', 'Иванову Петру'],
    ['И. И. Иванов', 'И. И. Иванов'],
    ['Иванов Иван Иванович', 'Иванов Иван Иванович'],
    ['Иван Иванович', 'Иван Иванович'],
    ['Передайте Ольге Николаевне Смирновой', 'Ольге Николаевне Смирновой'],
    ['ИВАНОВ ИВАН ИВАНОВИЧ', 'ИВАНОВ ИВАН ИВАНОВИЧ'],
    ['менеджер иванов иван иванович ответил', 'иванов иван иванович'],
    ['Фёдорову Николаю Андреевичу', 'Фёдорову Николаю Андреевичу'],
    ['Contact: Li Wei', 'Li Wei'],
  ])('находит «%s»', (text, expected) => {
    expect(persons(text)).toEqual([expected]);
  });

  test('«Иванов И.И.»: конечная точка инициалов остаётся снаружи', () => {
    expect(persons('Иванов И.И.')).toEqual(['Иванов И.И']);
    expect(persons('Иванов И. И. подписал')).toEqual(['Иванов И. И']);
  });

  test('одиночное имя или фамилия — только после слова-признака', () => {
    expect(persons('Менеджер Алексей сообщит цену')).toEqual(['Алексей']);
    expect(persons('Позвони Петрову, пожалуйста')).toEqual(['Петрову']);
    expect(persons('Доставка по Королёву и Чехову')).toEqual([]);
  });

  test('список людей: вторая фамилия после «и» маскируется тоже', () => {
    expect(persons('Согласуй с Сидоровым и Козловым')).toEqual(['Сидоровым', 'Козловым']);
  });
});

describe('ФИО: не ПДн', () => {
  test.each([
    'Вектрика',
    'Вектрике и Вектрикой',
    'Войти в «Вектрику»',
    'Вектрика запускает сервис. Товар доставлен.',
    'Доставка работает. Каталог обновлён. Корзина пуста. Мастер приедет завтра.',
    'Заказ принят. Машина выехала. Картина в раме. Резина зимняя.',
    'Королевна Мария',
    'Это практична и логична',
    'Москва, Тверская улица',
    'школа имени Ивана Петрова',
    'Вера, Надежда, Любовь — наборы к 8 Марта',
    'Лада Веста и Лада Гранта',
    'Нижний Новгород, Санкт-Петербург, Ростов-на-Дону',
    'ТЕХМЕТАЛЛ СЕРВИС',
    'ВЕРА НАДЕЖДА ЛЮБОВЬ',
  ])('«%s» без находок', (text) => {
    expect(persons(text)).toEqual([]);
  });

  test('«Вектрик Иванов» белым списком не покрывается: чужое слово остаётся', () => {
    expect(persons('Вектрик Иванов, менеджер')).not.toContain('Вектрик');
  });

  test('дополнительное слово белого списка', () => {
    expect(persons('Менеджер Алексей', { ...SQLITE_V2, allowedWords: ['алексе'] })).toEqual([]);
  });
});

describe('адреса', () => {
  test.each([
    ['ул. Ленина, д. 5, кв. 12', 'ул. Ленина, д. 5, кв. 12'],
    ['Доставка: г. Москва, ул. Ленина, д. 5, кв. 12.', 'ул. Ленина, д. 5, кв. 12'],
    ['г. Москва, Ленина 5', 'Ленина 5'],
    ['119019, ул. Арбат, д. 1', '119019, ул. Арбат, д. 1'],
    ['УЛ. ЛЕНИНА, Д. 5', 'УЛ. ЛЕНИНА, Д. 5'],
    ['пр-т Мира, д. 10, корп. 2, стр. 1', 'пр-т Мира, д. 10, корп. 2, стр. 1'],
    // «г»/«город» с точкой или пробелом, тип улицы и пометка дома с разделителем
    ['г Москва, Ленина, 5', 'Ленина, 5'],
    ['город Москва, Ленина 5', 'Ленина 5'],
    ['г.Москва, Ленина 5', 'Ленина 5'],
    ['г.Казань, ул. Складская, 5', 'ул. Складская, 5'],
    ['по адресу: Ленина 5', 'Ленина 5'],
    ['Адрес:Ленина 5', 'Ленина 5'],
    ['ул.Ленина 5', 'ул.Ленина 5'],
    ['УЛ ЛЕНИНА, 5', 'УЛ ЛЕНИНА, 5'],
    ['ул. Ленина д5', 'ул. Ленина д5'],
  ])('находит адрес в «%s»', (text, expected) => {
    expect(detectAddresses(text).map((span) => span.text)).toEqual([expected]);
  });

  test.each([
    'г. Москва',
    'Склад в г. Москва, Заказ 5.',
    'д. 5 мм',
    'ул. Ленина 5 коробок',
    'Доставка на улице Ленина возможна',
    'Артикул АБ-12 д.5 по ТУ',
    'Партия 119019 отгружена',
  ])('«%s» — не адрес', (text) => {
    expect(detectAddresses(text)).toEqual([]);
  });

  // Ключевое слово вплотную к слову капсом — не адрес: до 1.3.2 «ГИСП» читалось как «г. ИСП»,
  // «УЛЬЯНОВСК» — как «ул.» + название, хвост «д» в «Завод» — как пометка дома
  test.each([
    '(реестр Минпромторга, ГИСП, ПП 719). Вызывай',
    'ГОСТ, ТУ 14)',
    'ГРЭС, БЛОК 4)',
    'ГОРОДСКОЙ, ПП 7)',
    'УЛЬЯНОВСК 5.',
    'ПЕРМЬ 5.',
    'БУЛГАКОВА 5)',
    'АДРЕСАТЫ 5)',
    'г. Казань, Завод 2 смены',
  ])('«%s» — ключевое слово вплотную к слову, не адрес', (text) => {
    expect(detectAddresses(text)).toEqual([]);
  });

  test('улица по фамилии — один адрес, без ФИО внутри', () => {
    const spans = detectNamesAndAddresses('ул. Ивана Франко, д. 4', SQLITE_V2);
    expect(spans.map((s) => [s.kind, s.text])).toEqual([['address', 'ул. Ивана Франко, д. 4']]);
  });

  test('флаг maskAddresses задаёт, ищутся ли адреса (по умолчанию да)', () => {
    const text = 'ул. Ленина, д. 5';
    expect(detectNamesAndAddresses(text)).toHaveLength(1);
    expect(detectNamesAndAddresses(text, {})).toHaveLength(1);
    expect(detectNamesAndAddresses(text, { maskAddresses: false })).toEqual([]);
    expect(detectNamesAndAddresses(text, SQLITE_V2)).toHaveLength(1);
    expect(detectNamesAndAddresses(text, { maskAddresses: true })).toHaveLength(1);
  });

  test('цифры других систем и NBSP не сдвигают границы', () => {
    const text = 'Адрес: ул. Ленина, д. ５';
    const spans = detectAddresses(text);
    expect(spans).toHaveLength(1);
    expect(text.slice(spans[0]?.start, spans[0]?.end)).toBe('ул. Ленина, д. ５');
  });
});

describe('интерфейс', () => {
  test('replaceSpans подставляет метки', () => {
    const text = 'Менеджер Иванов Иван, ул. Ленина, д. 5.';
    const spans = detectNamesAndAddresses(text, SQLITE_V2);
    const result = replaceSpans(text, spans, (s) => (s.kind === 'person' ? '[ФИО]' : '[адрес]'));
    expect(result).toBe('Менеджер [ФИО], [адрес].');
  });

  test('не строка на входе — ошибка (fail closed)', () => {
    expect(() => detectPersons(42 as unknown as string)).toThrow();
    expect(() => detectAddresses(null as unknown as string)).toThrow();
  });

  test('параметр profile удалён — ошибка с подсказкой, а не молчаливая подмена', () => {
    for (const profile of ['sqlite_v2', 'labops', 'nope']) {
      const options = { profile } as unknown as DetectorOptions;
      expect(() => detectPersons('Иванов Иван', options)).toThrow(/MIGRATION/);
      expect(() => detectNamesAndAddresses('Иванов Иван', options)).toThrow(/MIGRATION/);
    }
  });

  test('слов белого списка по умолчанию нет: исключение появляется только из параметра', () => {
    expect(persons('Менеджер Алексей', {})).not.toEqual([]);
    expect(persons('Менеджер Алексей', { allowedWords: ['алексе'] })).toEqual([]);
  });

  test('длинный текст страницы обрабатывается быстро', () => {
    const chunk = 'Цемент М500 мешок 50 кг, доставка по Красноярску. Менеджер Иванов Иван. ' +
      'Склад: ул. Мира, д. 12. ';
    const text = chunk.repeat(2000);
    const started = performance.now();
    const spans = detectNamesAndAddresses(text, SQLITE_V2);
    const elapsedMs = performance.now() - started;
    expect(spans.length).toBeGreaterThan(3000);
    expect(elapsedMs).toBeLessThan(3000);
  });
});

describe('replaceSpans', () => {
  test('пересекающиеся фрагменты закрываются целиком', () => {
    const text = 'Иванов Иван ул. Ленина, д. 5, кв. 2';
    const spans = [
      { kind: 'person' as const, start: 0, end: 12, text: 'Иванов Иван ' },
      { kind: 'address' as const, start: 8, end: 30, text: 'ван ул. Ленина, д. 5, ' },
    ];
    const out = replaceSpans(text, spans, (s) => (s.kind === 'person' ? '[ФИО]' : '[адрес]'));
    expect(out).toBe(`[ФИО]${text.slice(30)}`);
    expect(out).not.toContain('Ленина');
  });
});
