# wafcurs

`wafcurs` — CLI-инструмент, который синтезирует **позитивную модель безопасности**
(whitelist) для [Coraza WAF](https://coraza.io) из захваченного HTTP-трафика.
На входе — `.pcap` с чистым трафиком позади reverse proxy, на выходе —
`whitelist.conf` со строгими `SecRule`-директивами для каждого эндпоинта.

Pipeline **офлайновый, детерминированный, стримовый**: одинаковые входные
PCAP'ы порождают побайтово идентичный вывод между запусками, LLM в процессе
нет, capture на 50 GB занимает столько же RAM, сколько и на 50 MB.

## Что реализовано

### Сетевой ingestion

- Packet source на `gopacket` с lazy decode и no-copy буферами
- TCP-реассемблирование через `tcpassembly`, по одной consumer-горутине на
  flow
- Ограничение чтения body на стрим (1 MiB) — adversarial uploads не могут
  выжрать память
- Периодический `FlushOlderThan` чистит half-open flows на долгих
  capture'ах
- Опциональный BPF-фильтр (`--bpf`) применяется на уровне libpcap

### Извлечение запроса

- Query-параметры из `URL.RawQuery`
- Form bodies (`application/x-www-form-urlencoded`)
- Рекурсивное флаттенирование JSON с Coraza-style путями (`user.email`,
  `tags[*]`)
- Headers — конфигурируемый allowlist (User-Agent, Accept, Accept-Language,
  Accept-Encoding, Content-Type, Authorization, Referer, Origin) плюс все
  `X-*` headers
- Cookies через `http.Request.Cookies()` → один параметр на cookie
- Канонический Content-Type (убирает `; charset=…`, lowercase)
- Стримовая нормализация путей: `/users/123 → /users/{id}`,
  `/items/<uuid>/edit → /items/{uuid}/edit`

### Профайлинг эндпоинтов

- Агрегация по `(Method, Endpoint)` с ограниченной памятью (кол-во
  bucket'ов = число distinct route'ов, не объём трафика)
- Сбор значений на параметр, трекинг присутствия (флаг `Optional`)
- Map частот Content-Type'ов на эндпоинт
- Hit count на эндпоинт

### Path templating (пост-агрегационный)

После профайлера вторая стадия детектит параметры, которые не поймала
стримовая нормализация:

- `{uuid}` — канонический UUID
- `{id}` — pure digits
- `{hash}` — hex одинаковой длины
- `{slug}` — lowercase alnum с дефисами (`red-widget`)
- `{key}` — generic `[A-Za-z0-9_-]+`, fallback

Templater группирует профили по `(Method, SegmentCount)`, жадно выбирает
сегмент с максимальной cardinality, мёрджит профили под единый шаблон.
Отключается `--no-template`, агрессивность тюнится `--template-min`.

### Inference engine

Один детерминированный движок синтезирует на каждый параметр самое строгое
ограничение, которое можно обосновать из данных. Acceptance ladder:

1. **Enum** — ≤8 distinct значений → `@within asc desc admin`
2. **UUID** — канонический 8-4-4-4-12 UUID → strict UUID regex
3. **Integer** — только цифры → `^\d{minLen,maxLen}$`
4. **Typed-token template** — каждое значение разбивается на максимальные
   runs одной категории (digit / lower / upper / control / non-ASCII) плюс
   пунктуационные литералы; значения группируются по форме (shape) и
   рендерятся в per-segment regex с length bounds (`^[A-Z]{2}\d{4}$`).
   Сохраняет позиционную структуру, которую union-of-char-classes теряет
5. **Class-union fallback** — гетерогенные значения сводятся к объединению
   наблюдённых категорий (`[a-f0-9]`, `[a-zA-Z0-9_-]`, …), anchored, с
   length bounds; всегда конечный, никогда не permissive `.*`

Поверх per-value ограничений — два опциональных слоя:

- **Структурный слой** (`-schema`, по умолчанию вкл.): closed-world
  allowlist имён параметров на эндпоинт + HPP-guard'ы (`&ARGS:x @gt 1`).
  Ловит mass-assignment / parameter pollution / NoSQL-operator injection,
  которые per-value regex не видит (каждое значение по отдельности валидно).
- **Распределительный слой** (`-dist`, по умолчанию выкл.): char-class
  Markov-модель аномалий для free-text полей, где regex вырождается в
  permissive. Enforce'ится Go-матчером (coverage / adversarial eval), не
  экспортируется в Coraza (нет оператора для per-request log-likelihood).

Вывод отсортирован по `(Source, Name)`, одинаковые входы дают побайтово
одинаковый whitelist между запусками. При вытеснении из reservoir'а движок
отказывается от sample-зависимого шаблона в пользу stream-sound fallback,
чтобы не отвергать легитимные не-сэмплированные значения.

### SecRule exporter

На каждый эндпоинт эмитятся:

- Method guard — `SecRule REQUEST_METHOD "!@streq GET" …`
- Content-Type guard — `SecRule REQUEST_HEADERS:Content-Type "!@within …"`
  в phase 1 (reject до парсинга body)
- Per-parameter `!@rx` или `!@within` с правильными target'ами:
  - `ARGS:foo` для query / form / JSON
  - `REQUEST_HEADERS:User-Agent` для headers
  - `REQUEST_COOKIES:session` для cookies

Сортировка по `(Endpoint, Method)`, последовательные rule ID начиная с
`--rule-id` (default `1000000`). Single quotes в msg экранируются.

### Coverage-валидация

Если `--coverage-holdout` ненулевой, детерминированный FNV-1a хэш
распределяет каждый request на training (по умолчанию 80%) или holdout
(20%). После записи whitelist'а runner:

1. Компилирует каждый `EndpointRules` в in-memory matcher
   (шаблонные пути → regex `^/users/[^/]+/posts$`, enum'ы → hash sets,
   regex constraint'ы → `regexp.Compile`)
2. Прогоняет holdout buffer через matcher'ы
3. Пишет per-endpoint отчёт в `--coverage-report`: pass / fail counts,
   доминирующая причина отказа (unknown route, content-type miss, regex
   miss, missing required field, unknown parameter, parameter pollution,
   distribution anomaly). Матчер зеркалит структурный и распределительный
   слои, поэтому holdout честно меряет и их false positive

Полезно для тезисной оценки — мерит, насколько строги синтезированные
правила относительно невидимого, но легитимного трафика того же pcap'а.

## Сборка

```
sudo apt install libpcap-dev    # gopacket/pcap — cgo-обёртка
go build ./cmd/wafcurs
```

Протестировано на Go 1.22+, Linux. Другие платформы должны работать, если
доступны заголовки `libpcap`.

## Использование

```
./wafcurs -in capture.pcap -out whitelist.conf

# с подкрученным templating'ом для редкого трафика и 20% holdout
./wafcurs -in capture.pcap \
          -out whitelist.conf \
          -template-min 5 \
          -coverage-holdout 0.2 \
          -coverage-report coverage.txt
```

### Флаги

| Флаг                | По умолчанию     | Назначение                                                 |
| ------------------- | ---------------- | ---------------------------------------------------------- |
| `-in`               | (обязателен)     | входной pcap / pcapng файл                                 |
| `-out`              | `whitelist.conf` | путь для SecRule output                                    |
| `-bpf`              | `tcp`            | BPF-фильтр на уровне libpcap                               |
| `-rule-id`          | `1000000`        | первый SecRule id; дальше инкрементируется                 |
| `-no-template`      | `false`          | выключить стадию path templater                            |
| `-template-min`     | `3`              | минимум sibling-профилей для merge'а в шаблон              |
| `-coverage-holdout` | `0`              | доля (0..0.5) requests, отложенных для валидации           |
| `-coverage-report`  | `coverage.txt`   | путь для отчёта (используется при `-coverage-holdout > 0`) |
| `-schema`           | `true`           | эмитить структурный слой: allowlist имён + HPP-guard'ы     |
| `-schema-min-hits`  | `20`             | порог трафика на эндпоинт, ниже — closed-world подавляется |
| `-dist`             | `false`          | распределительный слой (char-class Markov) для free-text   |
| `-dist-margin`      | `0.5`            | запас порога аномалии над train-max (выше → меньше FP)     |
| `-reservoir-size`   | `1024`           | размер Vitter-R reservoir на параметр                      |
| `-max-distinct`     | `16`             | cap distinct-set для enum-дисквалификации                  |

## Структура проекта

```
cmd/wafcurs/                 CLI entrypoint, парсинг флагов, DI wiring
internal/
  domain/
    model/                   pure data: HTTPRequest, EndpointProfile, …
    port/                    interfaces — единственное, на что
                             infrastructure может ссылаться внутрь
  application/
    pipeline/                оркестратор стадий с optional hooks
    templater/               пост-агрегационное templating'ование путей
    coverage/                holdout split + offline matcher + report
  infrastructure/
    pcap/                    gopacket FileSource + tcpassembly driver
    httpparse/               request → ParsedRequest с headers/cookies
    profiler/                in-memory bucket-by-EndpointKey
    inference/               typed-token template + schema + distributional синтез
    exporter/                Coraza SecRule emitter
ARCHITECTURE.md              data-flow diagram + Clean Architecture layers
BENCHMARKS.md                baseline numbers + holdout-coverage сравнение
```

См. `ARCHITECTURE.md` для диаграммы потоков, модели concurrency и
контракта обработки ошибок.

## Тесты

```
go test ./...
```

73 теста в 24 пакетах покрывают: inference (enum / digit / UUID / hex /
typed-token template + alternation + детерминизм + soundness против
attack-корпуса + content-aware narrowing + eviction-soundness), структурный
слой (allowlist имён, HPP), распределительный слой (Markov-аномалии,
детерминизм, sync char-классов), path templater (merge'и для slug / hash +
порог MinGroupSize), извлечение headers & cookies, JSON-флаттенинг с
`[*]`-конвенцией, каноникализацию content-type'а, компиляцию matcher'ов в
coverage (шаблонные пути, enum'ы, content-types, schema, dist) и end-to-end
smoke test для coverage runner'а.

## Статус

Production-grade для пути network → SecRule. Один детерминированный движок
синтеза с трёхслойной позитивной моделью: per-value (typed-token template
∨ class-union), структурный (allowlist имён + HPP) и распределительный
(char-class Markov для free-text). Holdout-coverage в `BENCHMARKS.md`
используется как количественная мотивация в evaluation-главе тезиса.

## Лицензия

MIT — см. `LICENSE`.
