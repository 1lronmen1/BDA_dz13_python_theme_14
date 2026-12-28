# SZI API Client — обращение к API СЗИ (VirusTotal, Kaspersky OpenTIP, mock)

[![Python](https://img.shields.io/badge/Python-3.13-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Status](https://img.shields.io/badge/status-учебный--проект-orange)]()

> **Учебный CLI-инструмент для обращения к API средств защиты информации.**
> Получает и выводит JSON-отчёт по IP-адресу через VirusTotal API v3,
> Kaspersky OpenTIP или локальный mock-провайдер. При недоступности
> реального API автоматически переключается на mock.

## Информация о проекте

| Поле | Значение |
| --- | --- |
| **Автор** | Байстрюченко Д.А. |
| **Группа / организация** | МКБ261 |
| **Язык** | Python 3.13 |
| **ОС** | Windows 10 LTSC |
| **IDE** | VSCode |
| **Дата** | 28.12.2026 |

## Содержание

- [Возможности](#возможности)
- [Стек технологий](#стек-технологий)
- [Структура проекта](#структура-проекта)
- [Требования и окружение](#требования-и-окружение)
- [Установка](#установка)
- [Запуск](#запуск)
- [Примеры работы](#примеры-работы)
- [Данные](#данные)
- [Результаты](#результаты)
- [Возможные проблемы](#возможные-проблемы)
- [Дисклеймер](#дисклеймер)
- [Лицензия](#лицензия)

## Возможности

- **Три провайдера на выбор:** VirusTotal API v3 (`x-apikey`), Kaspersky OpenTIP (`x-api-key`), локальный mock (без сети).
- **Автоматический fallback на mock** при отсутствии ключа, 401/403, 429 или сетевой ошибке — приложение не «падает», а отдаёт результат из фикстур.
- **Единый `ApiClient`:** `requests.Session`, таймаут, повторы на 429/5xx (только для GET/HEAD/OPTIONS — POST/DELETE не ретраятся), логирование без утечки секретов.
- **Интерактивное меню и CLI-режим** (`--provider`, `--ip`, `--output`, `--no-output`).
- **JSON-отчёт в stdout + сохранение в `outputs/report.json`** (кириллица в `raw` сохраняется читаемой благодаря `ensure_ascii=False`).
- **Тесты без сети** (`pytest` + `requests-mock`), ~99 тестов.

## Стек технологий

| Назначение | Инструмент |
| --- | --- |
| HTTP-клиент | `requests` (`Session`, `HTTPAdapter`), `urllib3.Retry` |
| Конфигурация | `python-dotenv` (`.env`), `os.environ` |
| Сериализация | `json` (stdlib) |
| CLI | `argparse` (stdlib) |
| Логирование | `logging` (stdlib, файл + stderr) |
| Тесты | `pytest`, `requests-mock` |

## Структура проекта

```
.
├── szi_api_client/
│   ├── __init__.py
│   ├── __main__.py          # точка входа `python -m szi_api_client`
│   ├── cli.py               # argparse, меню, fallback на mock
│   ├── config.py            # Settings из .env / переменных окружения
│   ├── http_client.py       # ApiClient (Session, Retry, маппинг ошибок)
│   ├── reporting.py         # атомарное сохранение JSON
│   └── providers/
│       ├── base.py          # Protocol Provider + LookupResult
│       ├── vt.py            # VirusTotal API v3
│       ├── opentip.py       # Kaspersky OpenTIP
│       └── mock.py          # локальные фикстуры (без сети)
├── tests/                   # pytest, без сети (requests-mock)
├── fixtures/
│   └── mock_ip/             # mock-ответы по IP (JSON)
├── outputs/
│   └── report.json          # результат последнего запуска
├── .env.example             # шаблон переменных окружения
├── .gitignore
├── requirements.txt
└── README.md
```

## Требования и окружение

- Python 3.11+ (проверено на 3.13.0)
- Windows 10 LTSC (проверено); Linux/macOS — по идее, тоже должно работать, не тестировалось
- Библиотеки: `requests`, `python-dotenv`, `pytest`, `requests-mock`

## Установка

```bash
pip install -r requirements.txt
```

Скопируй шаблон окружения и заполни ключи:

```bash
copy .env.example .env
```

В `.env` впиши (минимум один из ключей — по желанию):

```dotenv
VT_API_KEY=<ключ VirusTotal>          # https://www.virustotal.com/gui/my-apikey
OPENTIP_API_KEY=<токен OpenTIP>       # https://opentip.kaspersky.com/token
```

> **Про `json` из текста задания.** `json` — встроенный модуль Python (stdlib),
> `pip install json` не нужен и не сработает. Установке подлежат только
> `requests` и `python-dotenv` (см. `requirements.txt`).

## Запуск

**CLI-режим** (без вопросов, для скриптов и пайпов):

```bash
python -m szi_api_client --provider mock --ip 198.51.100.99
python -m szi_api_client --provider vt --ip 198.51.100.99
python -m szi_api_client --provider opentip --ip 8.8.8.8
```

**Интерактивный режим** (меню + ввод IP):

```bash
python -m szi_api_client
```

**Аргументы:**

| Аргумент | Описание |
| --- | --- |
| `--provider {vt,opentip,mock}` | Провайдер. Если не задан — будет меню. |
| `--ip <addr>` | IP-адрес для lookup. Если не задан — будет запрос ввода. |
| `--output <path>` | Куда сохранить JSON. По умолчанию `outputs/report.json`. |
| `--no-output` | Не сохранять результат в файл. |
| `-h`, `--help` | Справка. |

## Примеры работы

**Mock-провайдер (без сети):**

```text
$ python -m szi_api_client --provider mock --ip 198.51.100.99
{
  "provider": "mock",
  "ip": "198.51.100.99",
  "malicious": 12,
  "suspicious": 3,
  "verdict": "malicious",
  "raw": {
    "ip": "198.51.100.99",
    "country": "US",
    "as_owner": "Demo Cloud C",
    "last_analysis_stats": {"malicious": 12, "suspicious": 3, "harmless": 55, "undetected": 5},
    "comments": ["SOC: C2-сервер, наблюдали beacon каждые 60 с", "SOC: блокировать на периметре"]
  }
}
Сохранено: outputs\report.json
```

**Fallback: `vt` без ключа → результат из mock (с предупреждением в stderr):**

```text
$ python -m szi_api_client --provider vt --ip 198.51.100.99
WARNING szi_api_client.cli: Провайдер vt недоступен: VT_API_KEY не задан — провайдер vt недоступен
INFO szi_api_client.cli: Fallback: переходим на mock
{ ... JSON от mock ... }
```

**Интерактивное меню:**

```text
$ python -m szi_api_client
Выберите провайдера:
  1. vt — VirusTotal (интернет, нужен VT_API_KEY)
  2. opentip — Kaspersky OpenTIP (интернет, нужен OPENTIP_API_KEY)
  3. mock — Mock (локальные фикстуры, без сети)
Введите номер [1-3]: 3
Введите IP-адрес: 198.51.100.99
{ ... JSON ... }
```

## Данные

| Источник | Описание | Где взять |
| --- | --- | --- |
| `fixtures/mock_ip/*.json` | Готовые mock-ответы для 4 IP (2 malicious, 1 suspicious, 1 clean) | В репозитории |
| `outputs/report.json` | Результат последнего запуска (пример) | Создаётся автоматически |

Mock-фикстуры — синтетические, по мотивам учебного ноутбука курса. Реальные
IP в фикстурах — из диапазонов документации (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`).

## Результаты

- **JSON-ответ в stdout** — нормализованный `LookupResult`: `provider`, `ip`, `malicious`, `suspicious`, `verdict`, `raw`.
- **Сохранённый файл:** `outputs/report.json` (или путь из `--output`) — тот же JSON.
- **Лог:** `szi_api_client.log` — все события уровня DEBUG+; stderr — WARNING+.

## Возможные проблемы

| Симптом | Решение |
| --- | --- |
| `ModuleNotFoundError: szi_api_client` | Запускай из корня репозитория; либо добавь корень в `PYTHONPATH` |
| `AuthError: VT_API_KEY не задан` | Заполни `VT_API_KEY` в `.env` **или** используй `--provider mock` |
| `AuthError: OPENTIP_API_KEY не задан` | Заполни `OPENTIP_API_KEY` в `.env` **или** используй `--provider mock` |
| `NotFoundError: mock: нет фикстуры` | Такого IP нет в `fixtures/mock_ip/` — добавь `<ip>.json` или используй реальный провайдер |
| `RateLimitError: Превышен лимит запросов (429)` | Лимит исчерпан, приложение автоматически переключится на mock; повтори позже |
| Кириллица квадратами в консоли | `chcp 65001` в PowerShell/CMD перед запуском |
| `pip install json` падает | `json` — встроенный модуль, ставить его не нужно; см. «Установка» |

## Дисклеймер

> Проект создан в **учебных целях** в рамках курса «Python для аналитиков ИБ»
> (лабораторная работа по управлению СЗИ).
> Инструменты работают с API **легально полученных сервисов** (VirusTotal,
> Kaspersky OpenTIP) или с локальными mock-данными. Автор не несёт
> ответственности за применение кода вне учебного контекста.
>
> **Ключи API — только в `.env`.** Не коммить `.env` в git (он в `.gitignore`).
> При работе с VirusTotal помни: загруженный файл становится доступен
> сообществу сервиса — конфиденциальные файлы не загружаются.

## Лицензия

Код распространяется под лицензией **MIT** (см. файл [`LICENSE`](LICENSE)).