"""Точка входа: ``python -m szi_api_client``.

Запуск
------
    python -m szi_api_client --provider {vt,opentip,mock} --ip <IP>
    python -m szi_api_client --help          # справка по аргументам
    python -m szi_api_client                 # интерактивное меню

Переменные окружения (задаются в .env, НЕ в коде)
-------------------------------------------------
    VT_API_KEY        — ключ VirusTotal API v3 (https://www.virustotal.com/gui/my-apikey)
    OPENTIP_API_KEY   — токен Kaspersky OpenTIP (https://opentip.kaspersky.com/token)
    SZI_TIMEOUT       — таймаут HTTP-запроса, сек (по умолчанию 15)
    SZI_RETRIES       — число повторов при 429/5xx (по умолчанию 3)
    SZI_LOG_LEVEL     — DEBUG | INFO | WARNING | ERROR (по умолчанию INFO)

Если ключ не задан или API вернул ошибку (401/403/429/сеть) — приложение
автоматически переключается на mock-провайдера (локальные фикстуры).
"""

import sys

from szi_api_client.cli import main

if __name__ == "__main__":
    sys.exit(main())