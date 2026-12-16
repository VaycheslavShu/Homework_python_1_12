# Автоматизация мониторинга угроз и реагирования на них.

Небольшой инструмент на Python, который:

- собирает данные из **логов Suricata (EVE JSON)** и **VirusTotal API** (с mock-фолбэком при отсутствии ключа);
- ищет **подозрительный DNS-трафик**, **вредоносные IP** и **уязвимости с высоким CVSS**;
- имитирует **реагирование** (блокировка IP, уведомления);
- сохраняет **отчёт** (`report.json`, `threats.csv`) и **график** (`chart.png`).

## Установка

```bash
pip install -r requirements.txt
```

## Запуск

```bash
python main.py
```

Опционально — задайте ключ VirusTotal через переменную окружения, чтобы
использовать реальный API вместо mock-режима:

```bash
export VT_API_KEY="ваш_ключ"
python main.py
```

## Результаты

После запуска в корне проекта появятся:

- `report.json` — полный отчёт по угрозам и действиям
- `threats.csv` — таблица обнаруженных угроз
- `chart.png` — график: топ-5 IP по DNS-запросам и распределение CVSS

## Пример вывода

```
[BLOCK] Заблокирован IP 203.0.113.11 (detected by 5 engines)
[ALERT] Анамальный DNS: 192.168.1.100 -> suspicious-c2.example.com (15 queries, severity=medium)
[ALERT] Критическая уязвимость СVE-2023-1234 (CVSS=9.8) on web-01: RCE in Example Web Framework
```
Стек технологий: pandas, matplotlib, python 3.10.
Автор :В.Шулика (VaycheslavShu)