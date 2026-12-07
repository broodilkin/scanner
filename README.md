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
Установите зависимости:
pip install requests tqdm jinja2

 Использование (Usage)
Сканирование конкретных портов на сайте (по умолчанию 25 популярных портов):

python main.py example.com -p 80,443
Сканирование подсети с поиском поддоменов и генерацией отчета:

python main.py example.com -s -p 22,80,443,3306
Сканирование локальной сети (CIDR):

bash
python main.py 192.168.1.0/24 -t 200 --timeout 1.0
Сканирование UDP портов:

python main.py 8.8.8.8 -p 53 -u

Аргументы командной строки:
target — IP, домен или подсеть (обязательный).

-p, --ports — Список портов (например: 80,443,8000-8100).

-t, --threads — Количество потоков (по умолчанию 100).

--timeout — Время ожидания ответа в секундах (по умолчанию 0.8).

-s, --subdomains — Включить поиск поддоменов.

-u, --udp — Использовать UDP вместо TCP.

📊 Результаты
После завершения сканирования в папке появляются:

scan_result.json — сырые данные в формате JSON.

scan_report.html — красивый отчет, который можно открыть в браузере.
