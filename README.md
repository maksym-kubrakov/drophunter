# DropHunter

Веб-панель для пошуку дроп-доменів серед вихідних посилань медіа-сайтів (вигрузки Ahrefs «Linked domains»).
Повне ТЗ — у [SPEC.md](SPEC.md).

**Стан: етап M2** — імпорт CSV, «всесвіт» доменів, джерела; DNS-перевірка (Unbound), кандидати, префільтр, екран «Прогін» з воронкою.
Далі: M3 перевірка доступності · M4 Ahrefs + скор · M5 періодичність · M6 Wayback.

---

## Тестовий запуск на своєму комп'ютері (Windows / Mac)

1. Встановіть **Docker Desktop**: https://www.docker.com/products/docker-desktop/ і запустіть його (у треї має бути кит).
2. Завантажте код: на сторінці репозиторію на GitHub виберіть потрібну гілку → **Code → Download ZIP**, розпакуйте.
   (Або `git clone`, якщо є git.)
3. У розпакованій папці двічі клацніть **`start-windows.bat`** (Windows) або **`start-mac.command`** (Mac;
   якщо macOS не дає — правий клік → «Відкрити»). Скрипт сам створить `.env` з випадковими паролями,
   збере й запустить усе (перший раз — кілька хвилин) і відкриє панель у браузері. Логін і пароль він покаже у вікні
   (вони ж — у файлі `.env`).
4. Якщо порт 80 зайнятий («port is already allocated») — поставте в `.env` `HTTP_PORT=8080` і запустіть скрипт ще раз.
5. Вручну те саме: скопіювати `.env.example` у `.env`, у терміналі в папці виконати `docker compose up -d --build`, відкрити http://localhost.
6. Зупинити: `docker compose down` (дані зберігаються). Подивитись логи: `docker compose logs -f worker`.

Важливо для DNS-етапу: **вимкніть VPN** на час прогону. Якщо провайдер/VPN підміняє DNS або блокує вихідні DNS-запити,
прогін сам зупиниться на «контрольних доменах» і пояснить чому — це захист від хибних «вільних» доменів.

На Docker Desktop (Mac/Windows) скрипт запуску ставить у `.env` `DNS_UPSTREAM=tls`: DNS-запити йдуть до
Cloudflare/Quad9/Google по зашифрованому DNS-over-TLS. Власна рекурсія (режим сервера, `recursive`) відкриває
тисячі з'єднань, і Docker Desktop від цього «зависає» («too many open files»). На Linux-сервері — `recursive`.

---

## Встановлення на сервер (Ubuntu)

Потрібно: сервер з 2 vCPU / 4 GB RAM (мінімум), доступ по SSH.

1. Встановіть Docker (один раз):
   ```bash
   curl -fsSL https://get.docker.com | sh
   ```
2. Скопіюйте проєкт на сервер (через `git clone` вашого репозиторію) і перейдіть у папку:
   ```bash
   git clone <адреса-репозиторію> drophunter && cd drophunter
   ```
3. Створіть файл налаштувань і заповніть його:
   ```bash
   cp .env.example .env && nano .env
   ```
   - `POSTGRES_PASSWORD`, `SECRET_KEY` — довгі випадкові рядки (згенерувати: `openssl rand -hex 32`);
   - `ADMIN_USERNAME` / `ADMIN_PASSWORD` — логін і пароль адміна (створюється при першому запуску);
   - `SITE_ADDRESS` — домен панелі, напр. `drop.example.com` (DNS-запис A має вказувати на IP сервера) →
     HTTPS налаштується автоматично. Без домену залиште `:80` (тоді панель працює по HTTP — пароль іде
     незашифрованим, тож краще мати домен). З доменом поставте `SECURE_COOKIES=1`.
4. Запустіть:
   ```bash
   mkdir -p data backups && sudo chown 1000 data && docker compose up -d --build
   ```
5. Відкрийте `https://ваш-домен` (або `http://IP-сервера`) і увійдіть.

### Оновлення
```bash
git pull && docker compose up -d --build
```
Міграції БД застосовуються автоматично при старті.

### Логи
```bash
docker compose logs -f app       # веб-панель
docker compose logs -f worker    # фонові задачі (імпорт, прогони)
docker compose logs -f unbound   # DNS-резолвер
docker compose ps                # стан усіх сервісів
```

### Бекапи
Сервіс `backup` раз на добу робить дамп БД у папку `./backups` (зберігаються останні `BACKUP_KEEP_DAYS` днів).
Скопіюйте їх кудись поза сервер (напр. `rsync` на інший комп'ютер).

Відновлення з бекапу:
```bash
docker compose stop app worker
gunzip -c backups/drophunter-2026-12-11_10-00.sql.gz | docker compose exec -T postgres psql -U drophunter -d drophunter -v ON_ERROR_STOP=1 -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" -f -
docker compose start app worker
```

### Забули пароль
```bash
docker compose exec app python -m drophunter.cli set-password admin НовийПароль
```

---

## Як користуватись (M1)

1. **Завантаження** → перетягніть CSV-файли з Ahrefs (Site Explorer → Outgoing links → Linked domains → Export).
   Можна багато файлів за раз. Сайт-джерело й дата беруться з імені файлу
   (`antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv`), гео вгадується з зони джерела — все можна виправити.
2. Після аналізу видно прев'ю: скільки рядків, скільки нових доменів, розподіл по зонах і DR, що відсіяно й чому.
3. **Імпортувати всі готові** → домени потрапляють у «всесвіт». Той самий файл двічі не імпортується.
4. **Джерела** → гео, мережі видань (для детекту футерних посилань), нагадування про застарілі вигрузки.
5. **Домени** → пошук і фільтри по всесвіту; картка домену показує, хто на нього лінкує.

### Прогін (M2)
**Прогін → Запустити прогін.** Етапи:
1. **DNS.** Спершу контрольні запити (google.com, wikipedia.org … мають працювати, випадкові `zzqx-….com` — ні).
   Не збігається → прогін зупиняється (DNS підмінений). Далі — перевірка wildcard-зон і NS-запит для кожного домену,
   у якого минув TTL (живі — раз на 21 день, неживі — раз на 3 дні; змінюється в Налаштуваннях).
2. **Кандидати.** Що означає кожна DNS-відповідь — у `config/zones.yaml`: NXDOMAIN → кандидат на «вільний»;
   NO_NS / SERVFAIL → зареєстрований. У wildcard-зонах DNS неінформативний → усі домени зони йдуть далі.
3. **Префільтр** (лише для кандидатів):
   - зона дозволена для гео джерел (національні зони гео + загальний список, Налаштування) — інакше «кошик»;
   - DR з CSV ≥ 10 **або** ≥ 3 джерел з ≥ 2 різних мереж видань;
   - немає спам-патернів у назві (Налаштування → Спам-словник; там же можна перевірити будь-який домен);
   - не «шаблонне посилання» (≥ 3 джерел однієї мережі, DR 0).
   Нічого не видаляється: відсіяні мають причину, її видно в «Доменах» і можна переграти префільтр після зміни правил.

Прогін можна зупинити й продовжити — уже перевірене не перевіряється вдруге. Історія змін DNS-станів
(напр. ALIVE → NXDOMAIN — домен «помер») пишеться в картку домену.

**Джерела → Підказки мереж**: джерела з однаковими NS-серверами чи IP часто належать одній мережі видань —
їх можна об'єднати однією кнопкою.

Імпорт без UI (напр. для великої пачки файлів, уже завантажених на сервер у `./data/inbox`):
```bash
docker compose exec worker python -m drophunter.cli import-file /data/inbox/*.csv
```

### Що робить нормалізація
- зводить хости до registrable-домену за Public Suffix List (`sport.onet.pl` → `onet.pl`, `shop.euro.com.pl` → `euro.com.pl`);
- IDN (`dyżurnet.pl`) → punycode (`xn--dyurnet-xwb.pl`), людська форма теж зберігається;
- **«Не продається»**: державні/освітні зони (`gov.*`, `edu.*`, `ac.*`, `*.int` …), платформи субдоменів (`blogspot.com`, `github.io` …);
- **«Не домен»**: биті рядки (`�`), IP-адреси, невідомі зони, `m.in` тощо.
Нічого не видаляється — все зберігається з причиною. Правила — у `config/normalize.yaml`.

---

## Для розробника

Стек: Python 3.12, FastAPI, SQLAlchemy + Alembic, PostgreSQL, Procrastinate (черга задач у PostgreSQL),
Jinja2 + HTMX + Pico CSS (без збірки фронтенду).

```
drophunter/
  importer/csvparse.py   читання CSV (UTF-16/UTF-8, TAB/кома, колонки за назвою)
  importer/normalize.py  нормалізація доменів (PSL, IDN, виключення)
  importer/importer.py   прев'ю й імпорт (COPY у тимчасову таблицю → upsert)
  pipeline/dnscheck.py   NS-запити, контрольні домени, wildcard-детект
  pipeline/prefilter.py  правила префільтра
  pipeline/run.py        прогін воронки (етапи, прогрес, пауза/продовження)
  tasks.py               фонові задачі
  web/                   сторінки
  models.py              модель даних; міграції — migrations/
config/                  YAML-правила (normalize.yaml, zones.yaml)
docker/unbound/          локальний рекурсивний DNS-резолвер
tests/fakedns.py         фейковий DNS для тестів
```

Тести:
```bash
pip install -r requirements-dev.txt
pytest                                   # юніт-тести
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/drophunter_test pytest   # + інтеграційні (БД буде очищено!)
```

Нова міграція після зміни `models.py`:
```bash
alembic revision --autogenerate -m "опис"
```
