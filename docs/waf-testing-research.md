# Как тестируют реальные WAF — методики, инструменты, датасеты

Ресерч для главы «Сравнение с аналогами». Цель — показать, по каким
признанным методикам оценивают эффективность WAF, чтобы статистика wafcurs
была сопоставима с индустриальной практикой, а не самопальной.

## 1. Что вообще измеряют у WAF

Тестирование реального WAF разбивается на четыре независимые оси:

1. **Detection / recall** — доля атак, которую WAF блокирует (True Positive
   Rate).
2. **False positives** — доля легитимного трафика, которую WAF ошибочно
   блокирует (False Positive Rate). Для бизнеса это критичнее recall: ложная
   блокировка ломает рабочие запросы.
3. **Bypass-устойчивость** — держит ли WAF не «голые» сигнатуры, а
   обфусцированные/мутированные варианты той же атаки (evasion).
4. **Производительность** — задержка и пропускная способность под нагрузкой.

Главный методологический принцип всех серьёзных бенчмарков: **гонять и
атаки, и легитимный трафик**. WAF, который блокирует 100% атак, бесполезен,
если он же блокирует 13% нормальных запросов — поэтому recall без FPR ничего
не значит.

## 2. Метрики и формулы

Запрос классифицируется как attack/legit, WAF выдаёт block/allow → матрица
ошибок:

|       | WAF блокирует | WAF пропускает |
| ----- | ------------- | -------------- |
| атака | TP            | FN             |
| легит | FP            | TN             |

- **TPR / Sensitivity / Recall** = TP / (TP + FN) — детект атак.
- **FPR** = FP / (FP + TN) — ложные блокировки легита.
- **TNR / Specificity** = TN / (TN + FP) = 1 − FPR.
- **Precision** = TP / (TP + FP).
- **F1** = 2·Precision·Recall / (Precision + Recall).
- **Balanced Accuracy** = (Sensitivity + Specificity) / 2 — основная метрика
  Fastly WAF Efficacy Framework; устойчива к дисбалансу классов (атак обычно
  на порядки меньше легита).
- **MCC** (коэффициент корреляции Мэтьюса) — самая строгая single-number
  метрика для несбалансированных классов.

Для тюнингуемых WAF (порог аномалии, paranoia level CRS) строят **кривую
TPR–FPR** (ROC-подобную): каждый уровень paranoia/порога — точка на кривой.
Именно так корректно сравнивать сигнатурный WAF с обучаемым — не одной
цифрой, а компромиссом recall↔FP. (Это ровно то, что в `BENCHMARKS.md`
показано для wafcurs vs CRS PL1–PL4.)

## 3. Индустриальные методики-эталоны

- **Fastly WAF Efficacy Framework** — каноническое определение TP/FP/TN/FN
  для WAF + balanced accuracy. Стенд: бэкенд-заглушка (httpbin), WAF в
  blocking-режиме с кастомным кодом ответа (406), прогон через Nuclei,
  логирование в JSON, анализ. Корпус: payload'ы в URL/headers/body/cookies,
  raw + encoded, источники — PayloadsAllTheThings, PortSwigger, Nuclei,
  exploit-db.
- **openappsec WAF Comparison Project (2024–2026)** — публичный бенчмарк 14
  коммерческих/опенсорс WAF. Масштаб задаёт планку «правдоподобия»:
  **1 040 242 легитимных запроса** с 692 реальных сайтов (14 категорий) +
  **73 924 вредоносных payload'а**. Метрики: Security Coverage (TPR) и
  Precision (FPR).
- **Check Point 2026 WAF Security Test** — тот же подход (>1M легита, 74k
  атак); лучший результат в отчёте — 99.3% detection при 0.81% FP. Полезно
  как референс «нормальных» цифр: даже топовые коммерческие WAF не дают
  100%/0%.
- **MDPI 2024, «Evaluation Framework for False Positives in Open-Source WAFs
  Based on OWASP CRS Paranoia Levels»** — академическая работа ровно про
  компромисс FP↔paranoia level, прямой методологический аналог нашему
  сравнению wafcurs vs CRS.

Вывод для курсовой: измерять **обе** оси (TPR и FPR), на **большом и
реалистичном** легит-корпусе, и представлять результат как точку/кривую на
плоскости recall↔FP, а не одно число.

## 4. Инструменты

### Функциональное тестирование (detection + FP)

- **GoTestWAF** (Wallarm, Go, open-source) — наиболее подходящий «тестер
  аналогов». Генерирует запросы как произведение `payloads × encoders ×
placeholders` (тело, заголовки, query, cookie; кодировки — base64, URL,
  JSON и др.), тестирует **и false negatives, и false positives** (есть набор
  легитимных строк), выдаёт grade-отчёт. Поддерживает REST/GraphQL/gRPC/SOAP.
  Можно натравить прямо на Coraza+wafcurs whitelist.
- **go-ftw / ftw** (OWASP CRS, «Framework for Testing WAFs») — YAML-тесты,
  каждый кейс шлёт HTTP-запрос и сверяет лог WAF с `log_contains`. Заточен под
  регрессии CRS в CI; годится и для своих правил. Эталон для проверки, что WAF
  срабатывает на конкретное правило.
- **Nuclei** (ProjectDiscovery) — шаблоны атак; используется как движок
  прогона в методике Fastly.

### Bypass / adversarial (устойчивость к обходу)

- **WAF-A-MoLE** — guided mutation-fuzzer для **ML-based** WAF. Семантически
  эквивалентные мутации SQLi-payload'а, чтобы обойти синтаксический анализ.
  В оригинальной статье обошёл все рассмотренные ML-WAF (arXiv:2001.01952).
- **AutoSpear** (BlackHat Asia 2022) — black-box обход, не требует обучения,
  обобщается на разные WAF; чинит ограничения WAF-A-MoLE.
- **WAFNinja**, **wafpass** — полу-ручные наборы для перебора обходов.

### Вспомогательное

- **wafw00f** — определяет, _какой_ WAF стоит (recon), не меряет
  эффективность.
- **WAFBench / wrk / hey / hyperfine** — нагрузка и латентность.

## 5. Датасеты

### Легитимный + аномальный HTTP (для обучаемых WAF и FP-замеров)

- **CSIC 2010** (Испанский CSIC) — 36k normal (train) + 36k normal и >25k
  anomalous (test). Лабораторный, без таймстампов (нельзя мерить
  brute-force/DoS по времени). Самый цитируемый в ML-WAF.
- **ECML/PKDD 2007** — >24k normal (train) + >25k (test); реальный трафик.
- **Объединённый репозиторий** `msudol/Web-Application-Attack-Datasets`
  (ECML/PKDD 2007 + CSIC 2010).
- Ограничение обоих: старые (2007/2010), не покрывают современные атаки, JSON
  API, GraphQL. Для актуальности их дополняют свежими корпусами payload'ов.

### Корпуса атак (payload-листы)

- **PayloadsAllTheThings**, **SecLists**, **payloadbox**, **PortSwigger**
  cheat-sheets, **exploit-db**. Покрывают XSS/SQLi/RCE/traversal/SSRF/SSTI/
  log4shell + обфускации.

## 6. Тестовый стенд для реального WAF

Типовая схема «как развернуть и прогнать»:

1. **Уязвимый бэкенд**: DVWA, OWASP Juice Shop, WebGoat, bWAPP или заглушка
   (httpbin) — куда WAF проксирует.
2. **WAF перед ним**: ModSecurity + OWASP CRS (nginx/apache), Coraza,
   Nemesida, либо облачные (AWS WAF, Cloudflare, Azure, F5). Фиксировать
   версии и режим (blocking, не detection-only).
3. **Прогон**: GoTestWAF / Nuclei / go-ftw + легит-корпус.
4. **Сбор результата**: коды ответа (403/406 = блок) и логи WAF → матрица
   ошибок → метрики из §2.

## 7. Как сделать сравнение ОБЪЕКТИВНЫМ (грабли)

Эти пункты отличают правдоподобную статистику от самоподтверждающейся —
именно их мы применили в `bench-vs-crs`/`bench-vs-analogs.sh`:

- **Train/test split без утечки.** Для обучаемого WAF (wafcurs, ML-WAF)
  легит для замера FP должен быть held-out — другой набор из того же
  распределения, не виденный при обучении. Иначе FP искусственно занижается.
- **Реалистичный легит, не только атаки.** Без легит-корпуса FPR не
  измерить, а значит и сравнение бессмысленно.
- **Инжект в реальные эндпоинты**, а не «голый» payload на `/`. Иначе
  positive-WAF «блокирует» атаку просто как неизвестный путь (артефакт, не
  детект значения).
- **Одинаковый стенд и режим** для всех аналогов, фиксированные версии,
  один движок (у нас — Coraza под все конфиги).
- **Encoding/evasion.** Тестировать raw и закодированные варианты (как
  делает GoTestWAF через encoders), иначе recall завышен.
- **Балансировка классов.** Атак обычно на порядки меньше легита →
  использовать balanced accuracy / MCC, а не «сырую» accuracy.
- **Воспроизводимость.** Фиксированный seed генерации, версии, желательно
  docker-стенд; та же команда → те же числа.
- **Результат — кривая, не точка.** Для тюнингуемых WAF (CRS paranoia,
  порог) показывать TPR↔FPR по уровням.

## 8. Рекомендации применительно к wafcurs

- **Аналоги функционально**: прогнать **GoTestWAF** против Coraza с
  загруженным wafcurs whitelist и против Coraza+CRS — единый внешний
  инструмент, признанные кейсы (TP+FP), grade-отчёт. Это усиливает текущий
  `bench-vs-crs` сторонней методикой.
- **Регрессии правил**: **go-ftw** с YAML-кейсами на сгенерированные
  SecRule — проверка, что whitelist реально срабатывает на ожидаемых атаках.
- **FP на реальном трафике**: вместо синтетики прогнать CSIC-2010 normal
  (или собственный pcap легита) как held-out — даст индустриально
  сопоставимый FPR.
- **Bypass-устойчивость**: **WAF-A-MoLE**/**AutoSpear** на SQLi против
  whitelist — но учесть, что они заточены под обход _обучаемого_ анализа;
  для positive-модели на enum/charclass обход иной природы (значение либо в
  классе, либо нет).
- **Метрики**: добавить к accept/block-rate balanced accuracy и matrix —
  тогда числа напрямую сравнимы с openappsec/Fastly/Check Point.

## Источники

- [Wallarm GoTestWAF (GitHub)](https://github.com/wallarm/gotestwaf) ·
  [overview](https://www.wallarm.com/gotestwaf/overview) ·
  [OWASP test cases](https://deepwiki.com/wallarm/gotestwaf/5.1-owasp-test-cases)
- [Fastly — WAF Efficacy Framework](https://www.fastly.com/blog/the-waf-efficacy-framework-measuring-the-effectiveness-of-your-waf)
- [open-appsec — WAF Comparison Project](https://docs.openappsec.io/references/waf-comparison-project) ·
  [Best WAF Solutions 2024-2025](https://www.openappsec.io/post/best-waf-solutions-in-2024-2025-real-world-comparison)
- [Check Point — 2026 WAF Security Test](https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/)
- [MDPI 2024 — FP Evaluation across CRS Paranoia Levels](https://www.mdpi.com/2673-4591/115/1/1)
- [coreruleset/go-ftw (GitHub)](https://github.com/coreruleset/go-ftw) ·
  [coreruleset/ftw](https://github.com/coreruleset/ftw) ·
  [CRS — Testing the Rule Set](https://coreruleset.org/docs/6-development/6-5-testing-the-rule-set/)
- [WAF-A-MoLE (GitHub)](https://github.com/AvalZ/WAF-A-MoLE) ·
  [arXiv:2001.01952](https://arxiv.org/abs/2001.01952)
- [AutoSpear — BlackHat Asia 2022 (PDF)](https://i.blackhat.com/Asia-22/Thursday-Materials/AS-22-Qu-AutoSpear-Towards-Automatically-Bypassing-and-Inspecting-Web-Application-Firewalls.pdf)
- [CSIC 2010 + ECML/PKDD 2007 combined (GitHub)](https://github.com/msudol/Web-Application-Attack-Datasets) ·
  [ML on CSIC 2010](https://github.com/Monkey-D-Groot/Machine-Learning-on-CSIC-2010)
- [Обзор публичных датасетов для детекта веб-атак (INJOIT)](http://injoit.org/index.php/j1/article/view/1770)
