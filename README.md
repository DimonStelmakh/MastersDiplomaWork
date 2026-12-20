# Система багаторівневого контролю доступу в Smart Energy Lab на основі принципів Zero Trust

Програмний продукт магістерської дисертації на тему **«Розробка та впровадження моделі багаторівневого контролю доступу в Smart Energy Lab на основі принципів Zero Trust»**.

Автор: Стельмах Дмитро Юрійович, група ТВ-52мп, кафедра інженерії програмного забезпечення в енергетиці НН ІАТЕ КПІ ім. Ігоря Сікорського.
Науковий керівник: доц. Шуклін Герман Вікторович. Київ, 2026.

На програму подано заявку на реєстрацію авторського права № r202600425 від 26.11.2026.

## Короткий опис

Система є модулем спільної програмної оболонки Smart Energy Lab. Вона вирішує, чи можна користувачеві виконати операцію лабораторії, з урахуванням його ролі, критичності операції та поточного рівня довіри сесії.

- **Багаторівнева автентифікація:** пароль з аналізом контексту входу (мережева адреса, час, пристрій), далі за потреби код TOTP і код з електронної пошти.
- **Пасивна поведінкова біометрія:** динаміка набору тексту, рухи миші, дотики та датчики руху. Ансамбль One-Class SVM, Isolation Forest і z-оцінок обчислює рівень довіри сесії за останні ≈2 хвилини роботи.
- **Авторизація операцій типів A–D** для чотирьох ролей (Студент, Співробітник, Старший співробітник, Суперадміністратор) з покроковою перевіркою. Для операцій C потрібен TOTP, якщо довіра нижча за 0,7. Для операцій D TOTP потрібен завжди, а якщо довіра нижча за 0,7 — ще й код з пошти.
- **Токени довіри** для тимчасового делегування права на одну операцію з обмеженим строком і кількістю використань; у базі зберігається лише SHA-256-хеш токена.
- **Журнал подій безпеки** і сторінка адміністрування ролей.

## Склад репозиторію

| Шлях | Вміст |
|---|---|
| `backend/` | Серверна частина: FastAPI, PostgreSQL, Redis, scikit-learn; модульні тести pytest |
| `frontend-obolonka/ZeroTrust_Stelmakh/` | Клієнтський модуль для оболонки Smart Energy Lab (React, TypeScript) — основний інтерфейс |
| `frontend/` | Ранній автономний вебінтерфейс (JavaScript, nginx) для локального запуску без оболонки; не містить сторінок операцій і адміністрування |
| `docker/init.sql` | Початкова схема бази даних для локального запуску |
| `docker-compose.yml`, `.env.example` | Конфігурація локального запуску |
| `StelmakhDY_TV52mp_magistr.pdf`, `StelmakhDY_TV52mp_prezentatsiia_2026.pptx`, `Instruktsiia_korystuvacha.pdf` | Магістерська дисертація, презентація, інструкція користувача |

## Необхідне програмне забезпечення

**Серверна частина**

- ОС: Linux, Windows 10/11 або macOS — будь-яка, на якій працює Docker.
- Docker з Docker Compose v2 (команда `docker compose`).
- Контейнери, які завантажуються автоматично: Python 3.12 (`python:3.12-slim`), PostgreSQL (16 в оболонці, 15 у локальному запуску), Redis 7.
- Бібліотеки Python (`backend/requirements.txt`): FastAPI 0.109, Uvicorn 0.27, SQLAlchemy 2.0 з asyncpg, redis 5.0, scikit-learn 1.4, NumPy 1.26, pandas 2.1, SciPy 1.12, python-jose 3.3 (JWT), passlib і bcrypt, pyotp 2.9, qrcode 7.4, aiosmtplib 3.0, Pydantic 2.5, pytest 7.4.
- Поштова скринька SMTP для надсилання кодів і сповіщень. Перевірено з `smtp.ukr.net:465`; Gmail із сервера кафедри не працює, бо блокує з'єднання з його IP-адреси.

**Клієнтська частина**

- Оболонка Smart Energy Lab: React 19, React Router 7, TypeScript 5, Tailwind CSS 4, Vite 7.
- Node.js 22.12 або новіший для збирання оболонки.

**Користувачам**

- Сучасний браузер.
- Застосунок-автентифікатор із підтримкою TOTP (Google Authenticator, Authy тощо).

## Встановлення

### Варіант 1. У складі оболонки Smart Energy Lab (основний)

1. Зберіть і опублікуйте образ серверної частини або скористайтеся готовим образом `dimonstelmakh/smartenergy-zt-access:latest`:
   ```bash
   docker build -t dimonstelmakh/smartenergy-zt-access:latest backend
   docker push dimonstelmakh/smartenergy-zt-access:latest
   ```
2. Скопіюйте `frontend-obolonka/ZeroTrust_Stelmakh` у `obolonka/app/routes/` репозиторію оболонки. Додайте маршрут у `obolonka/app/routes.ts` і картку модуля в `obolonka/app/routes/kotiSivu.tsx` (фрагменти наведено нижче). Порт бекенду задано в `lib/config.ts` (`ZT_PORT = 6021`), а адреса сервера береться з `API_BASE_URL` у `obolonka/consts.ts`.
3. Додайте в `docker-compose.yaml` оболонки сервіси `zt-access-stelmakh`, `zt-postgres-stelmakh` і `zt-redis-stelmakh` в окремій мережі `zt-stelmakh` (фрагмент наведено нижче). У файлі `.env` на сервері задайте змінні:

   | Змінна | Призначення |
   |---|---|
   | `ZT_STELMAKH_DB_PASSWORD` | пароль бази даних |
   | `ZT_STELMAKH_SECRET_KEY` | ключ підпису JWT, щонайменше 32 випадкові символи |
   | `ZT_STELMAKH_ADMIN_USERNAME`, `ZT_STELMAKH_ADMIN_EMAIL`, `ZT_STELMAKH_ADMIN_PASSWORD` | початковий суперадміністратор |
   | `ZT_STELMAKH_SMTP_HOST`, `ZT_STELMAKH_SMTP_PORT`, `ZT_STELMAKH_SMTP_USER`, `ZT_STELMAKH_SMTP_PASSWORD`, `ZT_STELMAKH_SMTP_FROM` | пошта для кодів і сповіщень |

4. Запустіть лише власні сервіси й перевірте їхній стан:
   ```bash
   docker compose pull zt-access-stelmakh
   docker compose up -d zt-access-stelmakh
   curl -s localhost:6021/health
   ```
   Під час першого запуску застосунок створює таблиці бази даних, довідник із 10 операцій і суперадміністратора зі змінних `ZT_STELMAKH_ADMIN_*`. Модуль доступний за адресою `http://<сервер>:5173/zero-trust-Stelmakh`, документація API — за адресою `http://<сервер>:6021/docs`.

> На спільному сервері не виконуйте `docker compose down` для всього проєкту: керуйте лише власними сервісами, вказуючи їхні імена. Паролі бази даних і адміністратора застосовуються тільки під час першого запуску на порожньому томі. Після зміни `.env` виконайте `docker compose up -d zt-access-stelmakh`, бо `restart` не перечитує змінні.

<details>
<summary>Фрагменти конфігурації оболонки</summary>

`obolonka/app/routes.ts`:
```ts
// Dmytro Stelmakh - Zero Trust access control system
route("zero-trust-Stelmakh", "routes/ZeroTrust_Stelmakh/index.tsx", [
  index("routes/ZeroTrust_Stelmakh/pages/Entry.tsx"),
  route("login", "routes/ZeroTrust_Stelmakh/pages/Login.tsx"),
  route("register", "routes/ZeroTrust_Stelmakh/pages/Register.tsx"),
  route("forgot-password", "routes/ZeroTrust_Stelmakh/pages/ForgotPassword.tsx"),
  route("reset-password", "routes/ZeroTrust_Stelmakh/pages/ResetPassword.tsx"),
  route("verify-email/:token", "routes/ZeroTrust_Stelmakh/pages/VerifyEmail.tsx"),
  route("dashboard", "routes/ZeroTrust_Stelmakh/pages/Dashboard.tsx"),
  route("operations", "routes/ZeroTrust_Stelmakh/pages/Operations.tsx"),
  route("admin", "routes/ZeroTrust_Stelmakh/pages/Admin.tsx"),
]),
```

`obolonka/app/routes/kotiSivu.tsx` (масив модулів):
```ts
{ title: "Контроль доступу Zero Trust", description: "Автентифікація, ролі та контроль доступу до операцій за моделлю Zero Trust.", author: "Стельмах", path: "/zero-trust-Stelmakh", category: "Безпека", defenseLevel: "Магістр", implementedAt: "жовтень 2026", icon: LockKeyhole, accent: "fuchsia" },
```

`docker-compose.yaml` (сервіси; також додайте мережу `zt-stelmakh` і томи `zt_stelmakh_pg`, `zt_stelmakh_redis`, `zt_stelmakh_models`):
```yaml
  zt-access-stelmakh:
    image: dimonstelmakh/smartenergy-zt-access:latest
    ports:
      - "6021:8000"
    restart: unless-stopped
    environment:
      DATABASE_URL: postgresql://zt:${ZT_STELMAKH_DB_PASSWORD:?Set ZT_STELMAKH_DB_PASSWORD in .env}@zt-postgres-stelmakh:5432/zt_access
      REDIS_URL: redis://zt-redis-stelmakh:6379/0
      SECRET_KEY: "${ZT_STELMAKH_SECRET_KEY:?Set ZT_STELMAKH_SECRET_KEY in .env}"
      CORS_ORIGINS: http://<сервер>:5173,http://localhost:5173
      FRONTEND_URL: http://<сервер>:5173/zero-trust-Stelmakh
      TRUST_SCORE_THRESHOLD: "0.7"
      SMTP_HOST: "${ZT_STELMAKH_SMTP_HOST:-smtp.ukr.net}"
      SMTP_PORT: "${ZT_STELMAKH_SMTP_PORT:-465}"
      SMTP_USER: "${ZT_STELMAKH_SMTP_USER:-}"
      SMTP_PASSWORD: "${ZT_STELMAKH_SMTP_PASSWORD:-}"
      SMTP_FROM: "${ZT_STELMAKH_SMTP_FROM:-}"
      EMAIL_FALLBACK_LOG_CODES: "true"
      BOOTSTRAP_ADMIN_USERNAME: "${ZT_STELMAKH_ADMIN_USERNAME:-admin}"
      BOOTSTRAP_ADMIN_EMAIL: "${ZT_STELMAKH_ADMIN_EMAIL:-}"
      BOOTSTRAP_ADMIN_PASSWORD: "${ZT_STELMAKH_ADMIN_PASSWORD:?Set ZT_STELMAKH_ADMIN_PASSWORD in .env}"
    volumes:
      - zt_stelmakh_models:/app/ml_models
    depends_on:
      zt-postgres-stelmakh:
        condition: service_healthy
      zt-redis-stelmakh:
        condition: service_healthy
    networks:
      - zt-stelmakh

  zt-postgres-stelmakh:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: zt
      POSTGRES_PASSWORD: "${ZT_STELMAKH_DB_PASSWORD:?Set ZT_STELMAKH_DB_PASSWORD in .env}"
      POSTGRES_DB: zt_access
    volumes:
      - zt_stelmakh_pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U zt -d zt_access"]
      interval: 10s
      timeout: 5s
      retries: 5
    networks:
      - zt-stelmakh

  zt-redis-stelmakh:
    image: redis:7-alpine
    restart: unless-stopped
    command: redis-server --appendonly yes
    volumes:
      - zt_stelmakh_redis:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 5s
      retries: 5
    networks:
      - zt-stelmakh
```
</details>

### Варіант 2. Локальний запуск (розробка й перевірка)

1. Склонуйте репозиторій:
   ```bash
   git clone https://github.com/2026-TV-52mp/Stelmakh_DY.git
   cd Stelmakh_DY
   ```
2. Створіть `.env` з `.env.example` і заповніть у ньому `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SECRET_KEY`, `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, а також `SMTP_*`. Якщо пошти немає, задайте `EMAIL_FALLBACK_LOG_CODES=true`: тоді коди з листів виводитимуться в журнал контейнера `pba_backend`.
   ```bash
   cp .env.example .env
   ```
3. Запустіть контейнери:
   ```bash
   docker compose up -d --build
   ```
   Мають бути вільні порти 80, 5432, 6379, 8000 і 6021.
4. Перевірте роботу:
   - стан сервера: `http://localhost:8000/health`;
   - документація API (Swagger): `http://localhost:8000/docs`;
   - ранній вебінтерфейс: `http://localhost`.
5. Щоб працювати з повним інтерфейсом, запустіть оболонку локально:
   1. Склонуйте репозиторій оболонки з модулем.
   2. У файлі `obolonka/consts.ts` тимчасово задайте `API_BASE_URL = "http://localhost"`. Цю зміну не комітьте.
   3. Виконайте:
      ```bash
      cd obolonka
      npm ci
      npm run dev
      ```
   4. Відкрийте `http://localhost:5173/zero-trust-Stelmakh`. Бекенд доступний для оболонки на порту 6021. Щоб посилання з листів вели в модуль, задайте в `.env` `FRONTEND_URL=http://localhost:5173/zero-trust-Stelmakh`.

### Тести

```bash
cd backend
pip install -r requirements.txt   # Python 3.12
pytest
```

Очікуваний результат: `77 passed`.

## Інструкція користувача

Як працювати з системою, описано в окремому документі [Instruktsiia_korystuvacha.pdf](Instruktsiia_korystuvacha.pdf): реєстрація й перший вхід, налаштування TOTP, панель керування, виконання операцій і повторна перевірка, видача та використання токенів довіри, адміністрування.

## Документи

- [Магістерська дисертація](StelmakhDY_TV52mp_magistr.pdf)
- [Презентація до захисту](StelmakhDY_TV52mp_prezentatsiia_2026.pptx)
- [Інструкція користувача](Instruktsiia_korystuvacha.pdf)

## Обмеження поточної версії

- Геолокація за IP-адресою реалізована як заглушка з нейтральною оцінкою 0,3.
- Стенд працює за протоколом HTTP. За HTTP браузери телефонів не передають дані датчиків руху, тому мобільний поведінковий профіль не формується; для повноцінної роботи на телефонах потрібен HTTPS.
- Пристрій визначається за рядком ідентифікації браузера (User-Agent).

---

## English

**Multi-level access control system for the Smart Energy Lab based on Zero Trust principles.** This is the software product of the master's thesis "Development and Implementation of a Multi-Level Access Control Model in the Smart Energy Lab Based on Zero Trust Principles" by Dmytro Stelmakh (group TV-52mp, Igor Sikorsky Kyiv Polytechnic Institute, 2026; supervisor Assoc. Prof. Herman Shuklin).

The system runs as a module of the shared Smart Energy Lab software shell and decides whether a user may perform a laboratory operation, taking into account:
- the user's role;
- the criticality of the operation (types A–D);
- the current session trust score.

It combines:
- context-aware login with TOTP and e-mail codes;
- passive behavioural biometrics: keystroke and mouse dynamics, touch, motion sensors, assessed by an ensemble of One-Class SVM, Isolation Forest and z-scores;
- role-based authorization with step-up re-authentication;
- operation-scoped trust tokens for delegation;
- a security event log.

**Requirements:** any OS with Docker and Docker Compose v2; Python 3.12, PostgreSQL 15/16 and Redis 7 run in containers; Node.js 22.12+ to build the shell (React 19, React Router 7, TypeScript 5).

**Installation.**
- *As a module of the Smart Energy Lab shell:*
  1. Build or pull the image `dimonstelmakh/smartenergy-zt-access:latest`.
  2. Copy `frontend-obolonka/ZeroTrust_Stelmakh` into `obolonka/app/routes/`, then register the route in `routes.ts` and the module card in `kotiSivu.tsx`.
  3. Add the three `zt-*-stelmakh` services to the shell's `docker-compose.yaml` and set the `ZT_STELMAKH_*` variables in `.env`.
  4. Run `docker compose up -d zt-access-stelmakh`. The module is served at `/zero-trust-Stelmakh` and the API on port 6021.
- *Locally:*
  1. Run `cp .env.example .env` and fill in the passwords, `SECRET_KEY` and `BOOTSTRAP_ADMIN_*`.
  2. Run `docker compose up -d --build`.
  3. The API docs are at `http://localhost:8000/docs`.

**Tests:** `cd backend && pip install -r requirements.txt && pytest` → 77 passed.

**User guide** (in Ukrainian): [Instruktsiia_korystuvacha.pdf](Instruktsiia_korystuvacha.pdf).
