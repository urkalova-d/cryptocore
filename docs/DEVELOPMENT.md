# CryptoCore: руководство разработчика

## Структура проекта

```
cryptocore/               публичный API (тонкий слой над src): aes, modes, hash, mac, kdf, csprng
src/                      реализация
  main.py                 точка входа CLI, диспетчер режимов и подкоманд
  cli_parser.py           аргументы шифрования, проверка ключа/IV/AAD
  hash_cli.py             подкоманда dgst (хэши, HMAC, CMAC, --verify)
  kdf_cli.py              подкоманда derive (PBKDF2)
  file_io.py              чтение и запись файлов с понятными ошибками
  csprng.py               случайные байты из ОС
  modes/                  common (PKCS#7, XOR), ecb, cbc, cfb, ofb, ctr, gcm
  aead/                   etm (Encrypt-then-MAC), errors (AuthenticationError)
  hash/                   sha256, sha3_256, file_hash
  mac/                    hmac, cmac
  kdf/                    pbkdf2, hkdf (derive_key)
tests/
  unit/                   юнит-тесты по модулям (test_aes, test_hmac, test_gcm, ...)
  vectors/                известные ответы (KAT): NIST, FIPS, RFC
  integration/            командная строка, негативные сценарии, OpenSSL, память, примеры из docs
  benchmarks/             замеры скорости (AES, хэши, PBKDF2)
  tools/                  вспомогательное: NIST STS, эталонный GCM, измеритель покрытия
  run_tests.py            единый запуск
docs/                     API.md, USERGUIDE.md, DEVELOPMENT.md, examples/, nist_results/
```

Почему два пакета: `src` — исторически сложившаяся реализация и CLI (`cryptocore = src.main:main`),
`cryptocore` — стабильное публичное имя. Новые публичные функции сначала появляются в `src`,
затем добавляются в `__all__` нужного модуля `cryptocore.*`, в `docs/API.md` и в тест `test_public_api`.

## Окружение

```bash
python -m venv .venv && source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e .
```

## Зависимости и их версии

| Файл | Содержимое |
|---|---|
| `requirements.txt` | `pycryptodome==3.20.0` — точная версия, на которой проект проверен |
| `requirements-dev.txt` | то же + `numpy` (только для статистических тестов NIST: 1.26.4 для Python < 3.13, 2.1.3 для ≥ 3.13) |
| `setup.py` | `pycryptodome>=3.19,<4` — допустимый диапазон для установки пакета |

Правило обновления: поднимать версию в `requirements*.txt` только после полного прогона
`python tests/run_tests.py`; менять диапазон в `setup.py` только при нарушении совместимости.
Из pycryptodome используется единственная функция — `AES.new(key, AES.MODE_ECB)` для одного блока.

## Запуск тестов

```bash
python tests/run_tests.py                     # все наборы: unit, vectors, integration
python tests/run_tests.py --suite unit        # один набор
python tests/run_tests.py -k pbkdf2 -v        # по подстроке имени, подробно
python tests/run_tests.py --coverage          # построчное покрытие src/ и cryptocore/ (порог 90%)
python tests/run_tests.py --bench             # плюс короткие бенчмарки
python -m unittest tests.unit.test_aes        # отдельный модуль
```

Код возврата 0 — всё прошло. Раннер собирает и классы `unittest.TestCase`, и простые функции `test_*`
(в ранних тестах). Каждый тест CLI запускает `python -m src.main` из корня проекта; раннер сам переходит
в корень.

### Покрытие

Пакет `coverage` не используется: `tests/tools/line_coverage.py` считает покрытие стандартными средствами
(`sys.monitoring` на Python 3.12+, `sys.settrace` на более старых), в том числе в дочерних процессах CLI.
Считается **покрытие строк**, не ветвей. Исключаются строки с `# pragma: no cover` и блоки
`if __name__ == "__main__"`. Если у вас установлен `coverage`, можно использовать и его:
`coverage run tests/run_tests.py`.

Результат на момент выпуска 1.0.0 (Python 3.13, Linux): 274 теста, покрытие строк `src/` и `cryptocore/` — **98%**
(1132 из 1156 исполняемых строк). Непокрытые строки — ветки ошибок ОС, которые трудно воспроизвести переносимо
(`PermissionError` при чтении, ошибки записи файла результата), и два редких пути GCM. Порог по умолчанию — 90%.

### Необязательные проверки

| Что | Как |
|---|---|
| Сверка с OpenSSL | выполняется автоматически, если `openssl` есть в PATH; иначе тесты пропускаются |
| Файл больше 1 ГБ | `CRYPTOCORE_LARGE=1 python tests/run_tests.py -k Large` (около часа) либо `python -m tests.benchmarks.benchmark_hash --large` |
| NIST STS на 10 МБ случайных данных | `python -m tests.tools.nist_sts --help` |
| Бенчмарки | `python -m tests.benchmarks.benchmark_aes`, `benchmark_hash`, `benchmark_pbkdf2` |

## Стиль кода

- Комментарии и docstring — на русском. Идентификаторы, сообщения для пользователя (stdout/stderr) — на английском.
- Каждая публичная функция и класс имеет docstring: назначение, параметры, исключения (в `cryptocore.*` — обязательно,
  проверяется тестом `test_public_callables_have_docstrings`; для `src` — AST-проверкой в `test_sprint8.ps1`).
- Типы в сигнатурах — для публичного API; сообщения об ошибках — короткие, без секретов (ключ, пароль, открытый текст).
- Секреты сравниваются только через `secrets.compare_digest`; случайность — только из `os.urandom` (модуль `random`
  в `src` не используется).
- Ошибки пользователя в CLI: сообщение + ненулевой код возврата, без трассировки. Ошибки аутентификации не оставляют
  выходной файл.

## Как добавить новый режим или алгоритм

1. Реализация в `src/modes/<имя>.py` (или `src/hash/`, `src/mac/`) с функциями `encrypt_<имя>`, `decrypt_<имя>` и docstring.
2. Строка в таблице `MODES` в `src/main.py` и значение в `choices` у `--mode` в `src/cli_parser.py`.
3. Публичное имя в `cryptocore/modes.py` (+ `__all__`) и раздел в `docs/API.md` с исполняемым примером.
4. Тесты: известные ответы (`tests/vectors`), round-trip и ошибки (`tests/unit`), CLI (`tests/integration`),
   сверка с OpenSSL, если режим есть в `openssl enc`.
5. Запись в `CHANGELOG.md`.

## Отладка и типичные ловушки

- Тесты не видят `Crypto`? `pip install -r requirements.txt` в активном окружении.
- `python tests/run_tests.py` из другой папки работает (раннер делает `chdir`), а `python -m tests.unit.test_x` — только из корня.
- Права доступа (`chmod`) на Windows и под root не действуют — соответствующие тесты пропускаются.
- Чтобы увидеть, какие строки не покрыты, смотрите последний столбец отчёта `--coverage`.

## Выпуск версии

1. `python tests/run_tests.py --coverage` — всё зелёное, покрытие ≥ 90%.
2. Обновить версию в `cryptocore/__init__.py` и `setup.py`, добавить раздел в `CHANGELOG.md`.
3. Пройти чек-лист из [SECURITY.md](../SECURITY.md).
4. `git tag vX.Y.Z`.
