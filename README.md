# scanner
Python-based active reconnaissance scanner. Port scanning (TCP/UDP), banner grabbing, subdomain enumeration, CVE lookup via NVD API, and HTML reporting. Educational project.


# 🐍 Mini-Recon-Scanner

Учебный сканер активной разведки (Active Reconnaissance), написанный на Python. 
Создан в процессе изучения сетевой безопасности, сокетов и работы с API.

## ✨ Возможности (Features)

* **Сканирование портов:** TCP и UDP сканирование с использованием многопоточности (`ThreadPoolExecutor`).
* **Поддержка подсетей:** Возможность сканировать целые диапазоны IP (CIDR, например `192.168.1.0/24`).
* **Banner Grabbing:** Чтение приветственных сообщений сервисов (включая обход шифрования для HTTPS с помощью `ssl`).
* **Поиск поддоменов:** Перебор популярных имен (dev, admin, mail) на основе словаря.
* **OS Fingerprinting:** Попытка определения операционной системы по значению TTL через `ping`.
* **Проверка CVE:** Автоматический поиск уязвимостей по версии ПО через официальный API NVD (National Vulnerability Database).
* **Поиск анонимного FTP:** Проверка доступа к FTP-серверу без пароля.
* **Красивые отчеты:** Сохранение результатов в JSON и генерация адаптивного HTML-отчета (через Jinja2).

## 🚀 Установка (Installation)

1. Склонируйте репозиторий:
   ```bash
   git clone https://github.com/ВАШ_НИК/Mini-Recon-Scanner.git
   cd Mini-Recon-Scanner
