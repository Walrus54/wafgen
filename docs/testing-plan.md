# wafcurs — Testing Plan & Session Handoff

> Этот файл — точка входа для НОВОЙ сессии после `/clear`. Читать вместе с
> `~/.claude/projects/-home-walrus-wafcurs/memory/MEMORY.md` (особенно
> `roadmap-execution`, `real-app-bench-results`, `positive-waf-limits`).
> Дата: 2026-06-21. Ветка: `feature/inference-soundness`. Ничего не закоммичено.

---

## 0. START HERE — состояние в 6 пунктах

1. **wafcurs** — positive-security WAF: учит per-endpoint whitelist из pcap легит-трафика
   (enum / regex / integer / token-template / class-union fallback + schema-слой),
   экспортит Coraza SecRule с catch-all default-deny. Сравнивается с OWASP CRS
   (negative/signature).
2. **Главный честный вывод этой сессии:** на Juice Shop **value-детекцию измерить
   нельзя** — вся crawled-поверхность вырождена (поля с ≤1 различным легит-значением).
   И «25-32% < CRS», и «100% > CRS» — АРТЕФАКТЫ этого, ОБА неверны как утверждения
   о детекции. Не повторять ни ту, ни другую формулировку.
3. **Две метрики нельзя смешивать:** _value-detection_ (поймал ли payload в РЕАЛЬНОМ
   параметре обученного эндпоинта) и _OOD-confinement_ (default-deny несуществующих
   путей — тривиально, реальный app их и так 404-ит). Сырой «attack block %» их
   смешивает и завышает positive-WAF.
4. **Сделано (код, не закоммичено):** P0-1 (метрика утечки), P0-2 (развод пунктуации
   `ClassInjPunct`), `cmd/wafeval-surface` (измеритель SVDR). См. §2.
5. **Зачем нужен новый тест:** чтобы roadmap-улучшения (`docs/improvement-roadmap.md`)
   стали ДОКАЗУЕМЫ. Сейчас они проходят только юнит-тесты; на Juice Shop невидимы
   (leak там уже 0%).
6. **Ожидаемый итог честного теста** (не прятать!): упор в inherent-предел positive-WAF
   на free-text — на новом легит-значении либо FP, либо утечка payload'а. Это и есть
   результат для курсовой, а не «99.3/100».

---

## 1. Два связанных дока (уже существуют)

- `docs/eval-methodology-plan.md` — методология честной оценки (SVDR/OOD-CR, env-norm,
  training-coverage sweep, «что можно/нельзя заявлять»). Создан агентом.
- `docs/improvement-roadmap.md` — P0-1..P2-9, ранжированные улучшения движка с file:line.
  Рекомендованный порядок: P0-1 → P0-2 → P1-5 → P1-7 → P0-3/P1-4 → добор.

Этот файл (`testing-plan.md`) — КАК тестировать, чтобы §-улучшения стали измеримы.

---

## 2. Что уже сделано в коде (ветка feature/inference-soundness)

### P0-1 — рантайм-метрика утечки корпуса

- `internal/infrastructure/inference/leak.go`: `MeasureLeak(rules) LeakReport`,
  `ConstraintLeaks(c)`, `matchableRegex(c)`. Гоняет эмитированный regex/enum через
  `corpus.RejectsAll`. Layer C (Dist) намеренно НЕ учитывается (мерим дыру regex-слоя).
- Подключено в `cmd/wafcurs/main.go` (tap `leakTap` на канал правил → лог
  `"corpus leak rate"`). Тесты: `leak_test.go`.
- **Факт:** на Juice Shop leak = 0.0% (595 констрейнтов) — value-слой уже тугой.

### P0-2 — развод пунктуации (сужение free-text fallback)

- `internal/domain/model/charclass.go`: новый атом `ClassInjPunct`
  (`" $ % & ' ( ) * ; < > [ \ ] ` { | }`), `isInjPunct`. `Classify` роутит инъекц.
  пунктуацию в него.
- `internal/domain/model/dist.go`: `NumCharClasses` 15→16. Guard-тест
  `dist_test.go` обновлён (`ClassInjPunct`).
- `internal/infrastructure/inference/charclass.go`: убран слепой `[\x20-\x7e]`;
  рендерятся только наблюдённые подклассы (`safePunctRunes` / `injPunctRunes`,
  `bracketEscape`). Поле, видевшее `: @ ,`, теперь режет `< > ' " ; ( )`.
- Тесты: `p0_2_test.go` (`TestSafePunctFallbackRejectsInjection`,
  `TestInjPunctFieldStillLeaks`, `TestSafePunctDoesNotAdmitInjPunct`).
- **Факт:** на Juice Shop 0 регресса (leak 0%, FP 99.3%, value-правила byte-identical) —
  потому что у Juice Shop нет дырявых `[\x20-\x7e]` полей. Выигрыш доказан юнит-тестом.

### Измеритель SVDR

- `cmd/wafeval-surface/main.go`: берёт pcap легит-запросов как шаблоны, инъектит
  `inference.AttackCorpus` в КАЖДЫЙ реальный параметр (query/json/form), остальное
  (UA, cookies, путь) валидно → блок атрибутируется payload'у. Метрики: legit-accept,
  **SVDR all** и **SVDR non-degenerate** (авто-исключение полей с ≤1 различным легит-
  значением), разбивка по placement. Флаг `-debug` печатает инвентарь полей.
- **Факт (Juice Shop, -debug):** 6 из 7 инъектируемых полей вырождены (n=1):
  `q`=пустой, `email`/`password`/`name`/`d` по одному значению. Единственное
  non-degenerate = `fields` на `/rest/user/whoami` (2 значения, enum). Значит «SVDR
  100%» меряет по сути ничто. **Инструмент корректен — он это и вскрыл.**

### Всё зелёное

`go build ./... && go vet ./... && go test ./...` → 83 теста, 0 fail. vet чист.

---

## 3. Критические находки — НЕ повторять ошибки

- НЕ заявлять «wafcurs ловит лучше/хуже CRS» на основе Juice Shop. Поверхность
  вырождена; цифра врёт в любую сторону.
- НЕ подавать сырой «100% block» как сравнительную метрику (это OOD default-deny
  несуществующих путей; CRS их пропускает к 404 by design).
- НЕ доверять SVDR на вырожденных полях (пустой q, frozen email). Всегда смотреть
  `-debug` инвентарь / колонку non-degenerate.
- Помнить про env-pinning: whitelist пиннит UA `HeadlessChrome`/Referer/cookie
  `continueCode`. Если тестовые запросы не несут валидный UA — блок будет за UA, а не
  за payload. `wafeval-surface` это решает (шаблоны несут реальные заголовки).
- Layer C (`CharMarkov`, `dist.go`) ВЫКЛЮЧЕН по умолчанию и НЕ экспортируется в Coraza
  → shipped whitelist.conf не имеет распределённой защиты на free-text. `wafeval`/
  `wafeval-surface` гоняют РЕАЛЬНУЮ Coraza → меряют БЕЗ Layer C. Go-матчер
  (`coverage.go`) — с Layer C. Это разные числа, помечать какое.

---

## 4. ПЛАН ТЕСТИРОВАНИЯ (что строить)

### P-TEST-1 (ПЕРВЫЙ, главный): field-level harness — независим от инфры

**Зачем:** Juice Shop не может мерить value-детекцию. Тестируем каждый ТИП ПОЛЯ на
реальных непересекающихся данных. Не нужен Docker/Coraza/краулер.

**Где:** новый `cmd/wafeval-field/main.go` (+ `testdata/fields/` или флаг с путём к
датасетам). Можно начать как тест-харнесс в `internal/infrastructure/inference/`.

**Данные (РЕАЛЬНЫЕ, публичные, НЕ написанные нами; train/holdout непересекающиеся,
одно распределение):**

- free-text search / product names: `/usr/share/dict/words` (англ. слова) или
  публичный product-каталог; брать 2 непересекающихся среза.
- username: публичный список ников.
- email: имена из реального name-списка + домены (semi-synthetic — пометить честно).
- comment/review: публичный reviews-датасет (если оффлайн недоступен — задокументировать
  скачивание; не подделывать руками).
- numeric id / slug / date — генерятся по формату (sanity-поля, ожидаем 100%/0%).

**Алгоритм на поле:**

1. split values детерминированно (hash по значению) train/holdout, напр. 70/30.
2. построить `model.EndpointProfile`, скормить train через `prof.Observe(...)` (один
   query-param), `prof.Hits = len(train)`.
3. `rules := inference.New().Infer(ctx, prof)` (варьировать `EmitDist`, `DistMargin`).
4. скомпилировать матчер `coverage.Compile([]*EndpointRules{rules})` и для каждого
   значения/payload звать `m.Match(req)` → ok/cause. (Go-матчер = С Layer C.)
   Дополнительно мерить regex-only через `matchableRegex` (= как в Coraza, БЕЗ Dist).
5. метрики на поле:
   - **FP** = доля holdout, которую констрейнт ОТВЕРГ (ложно).
   - **detection** = доля `AttackCorpus` + **encoded-вариантов**, которую ОТВЕРГ.
6. вывести **с Layer C и без** (две колонки — прод vs eval).

**Главный делайверабл — не одно число, а КРИВАЯ FP↔recall:**

- sweep по `DistMargin` ∈ {0, 0.25, 0.5, 1.0} и по объёму train ∈ {5,10,25,50,100}%.
- CSV: field,margin,train_frac,fp,detection,with_dist. Построить кривые.
- На вырожденном/структурном поле кривая тривиальна; на free-text — это и есть результат
  (точка размена, где positive-WAF либо FP, либо течёт).

**Acceptance / что считать успехом:**

- структурные поля (id/date/slug/email-как-формат): detection 100%, FP 0% — sanity.
- free-text: НЕ порог, а опубликованная кривая + явный вывод про inherent-предел и про
  то, сколько добавляет Layer C поверх regex.
- encoded-payload'ы: показать, что сейчас текут (decoder-bypass) → это обоснование P1-7.

**Связь с roadmap:** этот харнесс — измеритель для P0-2 (сужение классов на free-text-
полях с безопасной пунктуацией), P0-3/P1-4 (вклад Layer C = разница with/without dist),
P1-6 (семантические типы), P1-7 (encoded-варианты), P2-8 (i18n-поля).

### P-TEST-2 (быстрый реальный якорь): починить поле `q` Juice Shop

- Причина пустого q: краулер не доносит терм через ngx-mat-search-bar (см.
  `real-app-bench-results`). Обойти: бить `/rest/products/search?q=<term>` НАПРЯМУЮ
  через `wafrec` (reverse-proxy-рекордер, `cmd/wafrec`) двумя непересекающимися
  списками слов (train/holdout). Юзать существующий пайплайн `scripts/bench-real-app.sh`
  как основу, но заменить шаг захвата q.
- Затем train + `cmd/wafeval-surface` по q → ОДИН честный app-level замер реального
  free-text поля (q перестанет быть degenerate).
- Узко (одно поле), но реальный end-to-end через Coraza.

### P-TEST-3 (опционально, реализм): второе приложение с free-text

- Форум/CMS/комментарии (поля естественно high-card). Дорого (app+краулер). Делать,
  только если нужен реализм для защиты курсовой сверх field-level.

### Сквозные правила методологии (применять ВЕЗДЕ)

- две оси РАЗДЕЛЬНО: value-detection vs OOD-confinement; никогда не слитный «block %».
- env-нормализация (валидный UA/Referer/cookie).
- encoded-варианты payload'ов в каждом attack-наборе (иначе число льстит обеим сторонам).
- train/holdout непересекающиеся, из одного реального распределения, не авторские.
- помечать: с Layer C (Go-матчер) или без (Coraza-экспорт).
- детерминизм: повторный прогон тренера → byte-identical whitelist (sha256).

---

## 5. Roadmap-статус и привязка к тесту

| пункт                                                         | статус     | чем мерить                                     |
| ------------------------------------------------------------- | ---------- | ---------------------------------------------- |
| P0-1 метрика утечки                                           | ✅ сделано | сама метрика                                   |
| P0-2 развод пунктуации                                        | ✅ сделано | P-TEST-1 на free-text с безопасной пунктуацией |
| P1-5 online per-segment bounds (template переживает eviction) | ⬜         | P-TEST-1 на поле с Seen>1024                   |
| P1-7 денормализация (decoder-bypass)                          | ⬜         | P-TEST-1 с encoded-вариантами                  |
| P0-3/P1-4 Layer C в прод + ON                                 | ⬜         | P-TEST-1 разница with/without dist             |
| P1-6 семантические типы                                       | ⬜         | P-TEST-1 на email/url/date полях               |
| P2-8 i18n `[\s\S]`-коллапс                                    | ⬜         | P-TEST-1 на кириллица/CJK поле                 |

**Вывод:** P1-5/P1-7/P0-3 НЕ делать вслепую — сначала P-TEST-1, иначе снова красивые
пустые числа.

---

## 6. Воспроведение существующих бенчей (артефакты на месте)

Корпус: `bench/real-app/{legit-train,legit-holdout,attack-sqlmap,attack-gotestwaf}.pcap`.
Бинарь-сборка кладётся туда же.

```bash
cd ~/wafcurs
OUT=bench/real-app
SK='(/assets|\.(js|css|png|jpg|jpeg|svg|ico|woff2?|map)$|socket\.io)'
go build -o $OUT/wafcurs ./cmd/wafcurs
go build -o $OUT/wafeval ./cmd/wafeval
go build -o $OUT/wafeval-surface ./cmd/wafeval-surface

# train (печатает corpus leak rate)
$OUT/wafcurs -in $OUT/legit-train.pcap -out $OUT/whitelist.conf -log-level info

# raw block (НЕ сравнительная метрика — OOD-инфляция)
$OUT/wafeval -rules $OUT/whitelist.conf -legit $OUT/legit-holdout.pcap \
  -attack $OUT/attack-gotestwaf.pcap -skip-paths "$SK"

# честный on-surface SVDR (+ -debug для инвентаря полей)
$OUT/wafeval-surface -rules $OUT/whitelist.conf -legit $OUT/legit-holdout.pcap -skip-paths "$SK"
$OUT/wafeval-surface -rules $OUT/whitelist.conf -legit $OUT/legit-holdout.pcap -skip-paths "$SK" -debug
```

Известные числа (этот движок, Juice Shop): leak 0%; raw block 100% (OOD-инфляция);
SVDR — артефакт вырожденной поверхности (см. §2).

Bash-классификатор харнесса иногда временно лежит ("temporarily unavailable") — это
инфра, не код; подождать/повторить.

---

## 7. Анти-цели

- НЕ добавлять негативные CRS-сигнатуры в инференс (сломает positive-тезис).
- НЕ ослаблять length-bounds ради recall.
- НЕ подавать слитные метрики и не выдавать OOD-default-deny за детекцию.
- НЕ хэндкрафтить тестовые данные (train/holdout — реальные публичные).

---

## 8. Глоссарий метрик

- **leak rate** — доля value-констрейнтов, чей regex/enum пропускает хоть один payload
  из `AttackCorpus`. Прокси к дыре regex-слоя. (`inference.MeasureLeak`)
- **SVDR** (Surface Value Detection Rate) — доля payload'ов, заблокированных при
  инъекции в РЕАЛЬНЫЙ параметр обученного эндпоинта (валидное окружение).
  `non-degenerate` = исключая поля с ≤1 различным легит-значением.
- **OOD-CR** (Out-Of-Distribution Confinement Rate) — доткол default-deny на путях/
  параметрах вне обученной поверхности. Отдельная ось, не путать с детекцией.
- **with/without Layer C** — Go-матчер (`coverage`) включает CharMarkov; Coraza-экспорт
  (`wafeval`) — нет. Всегда помечать.

```

```
