# CryptoCore: руководство пользователя

CryptoCore — учебный инструмент командной строки для шифрования файлов (AES-128), хэширования,
проверки подлинности (HMAC, CMAC), аутентифицированного шифрования (GCM, Encrypt-then-MAC) и получения
ключей из паролей (PBKDF2). Все алгоритмы, кроме одноблочной операции AES, написаны в проекте с нуля.

> **Это учебный проект.** Он не прошёл независимого аудита и написан на чистом Python (медленно, без защиты от
> атак по побочным каналам). Для защиты настоящих секретов используйте проверенные инструменты (OpenSSL,
> GnuPG, age). См. [SECURITY.md](../SECURITY.md).

## Содержание

1. [Установка](#1-установка)
2. [Быстрый старт](#2-быстрый-старт)
3. [Шифрование и расшифрование](#3-шифрование-и-расшифрование)
4. [Хэширование и проверка файлов](#4-хэширование-и-проверка-файлов)
5. [HMAC и CMAC](#5-hmac-и-cmac)
6. [Ключ из пароля (derive)](#6-ключ-из-пароля-derive)
7. [GCM и дополнительные данные (AAD)](#7-gcm-и-дополнительные-данные-aad)
8. [Использование как библиотеки](#8-использование-как-библиотеки)
9. [Решение проблем](#9-решение-проблем)
10. [Рекомендации по безопасности](#10-рекомендации-по-безопасности)
11. [Шпаргалка](#11-шпаргалка)
12. [Сравнение с OpenSSL и GPG](#12-сравнение-с-openssl-и-gpg)

## 1. Установка

Нужен Python 3.8 или новее (проверено на 3.12 и 3.13) и `pip`.

**Windows (PowerShell):**

```powershell
git clone <адрес-репозитория> cryptocore
cd cryptocore
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # если запрещены скрипты: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
pip install -e .                      # даёт команду cryptocore
```

**Linux / macOS:**

```bash
git clone <адрес-репозитория> cryptocore
cd cryptocore
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Без установки пакета все команды работают так: `python -m src.main ...` (из корня проекта). Ниже для краткости
используется `cryptocore`; если команды нет, подставляйте `python -m src.main`.

Проверка установки: `cryptocore --help` и `python tests/run_tests.py` (все тесты должны пройти).

## 2. Быстрый старт

```bash
echo "Hello, CryptoCore" > hello.txt

# ключ не указан: он генерируется случайно и печатается в консоль - СОХРАНИТЕ его
cryptocore --algorithm aes --mode cbc --encrypt --input hello.txt --output hello.enc
# [INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210

cryptocore --algorithm aes --mode cbc --decrypt --key 1a2b3c4d5e6f7890fedcba9876543210 \
           --input hello.enc --output hello.dec
```

Ключ задаётся **16 байтами в виде 32 hex-символов**. AES-256 (32 байта) не поддерживается — программа
отвергнет такой ключ с ошибкой «--key must represent exactly 16 bytes for AES-128».

## 3. Шифрование и расшифрование

Общий вид:

```
cryptocore --algorithm aes --mode РЕЖИМ (--encrypt | --decrypt) [--key HEX32] --input ФАЙЛ [--output ФАЙЛ]
```

| Режим | Что это | Когда использовать |
|---|---|---|
| `gcm` | шифрование + аутентификация | **выбор по умолчанию** для данных |
| `etm` | CTR + HMAC-SHA256 (Encrypt-then-MAC) | если нужна аутентификация без GCM |
| `ctr`, `cfb`, `ofb` | потоковые режимы без аутентификации | обучение, совместимость |
| `cbc` | блочный режим с PKCS#7 | совместимость |
| `ecb` | независимые блоки | **только для обучения** (выдаёт повторы) |

Примеры для всех режимов (ключ из примера — не для настоящих данных):

```bash
KEY=00112233445566778899aabbccddeeff

for MODE in ecb cbc cfb ofb ctr gcm etm; do
  cryptocore --algorithm aes --mode $MODE --encrypt --key $KEY --input hello.txt --output hello.$MODE
  cryptocore --algorithm aes --mode $MODE --decrypt --key $KEY --input hello.$MODE --output hello.$MODE.txt
done
```

Формат файла: для CBC/CFB/OFB/CTR первые 16 байт — случайный IV (он создаётся автоматически),
для GCM — 12 байт nonce в начале и 16 байт тега в конце, для EtM — 16 байт IV в начале и 32 байта метки в конце.
При расшифровании IV/nonce читается из файла. Если у вас «голый» шифротекст (например, от OpenSSL), укажите
`--iv HEX` при расшифровании. Если `--output` не задан, при шифровании имя будет `ФАЙЛ.enc`.

## 4. Хэширование и проверка файлов

```bash
cryptocore dgst --algorithm sha256   --input hello.txt            # SHA-256
cryptocore dgst --algorithm sha3-256 --input hello.txt            # SHA3-256
cryptocore dgst --algorithm sha256   --input hello.txt --output hello.sha256
echo -n abc | cryptocore dgst --algorithm sha256 --input -        # стандартный ввод
```

Вывод — `ХЭШ  ИМЯ_ФАЙЛА`, как у `sha256sum`. Проверить файл можно сравнением хэша с опубликованным значением.
Учтите: хэш защищает только от случайных повреждений. Если злоумышленник может подменить и файл, и хэш,
нужен HMAC (раздел 5).

## 5. HMAC и CMAC

```bash
KEY=00112233445566778899aabbccddeeff

# создать HMAC-SHA256 и сохранить
cryptocore dgst --algorithm sha256 --hmac --key $KEY --input hello.txt --output hello.hmac

# проверить: код 0 и "[OK] HMAC verification successful" либо код 1 и "[ERROR] HMAC verification failed"
cryptocore dgst --algorithm sha256 --hmac --key $KEY --input hello.txt --verify hello.hmac

# AES-CMAC (ключ ровно 16 байт)
cryptocore dgst --cmac --key $KEY --input hello.txt
```

HMAC отвечает на вопрос «этот файл не изменён **и** создан владельцем ключа?». Файл с метками может содержать
значение, за которым следует имя файла (формат `sha256sum`), регистр букв не важен.

## 6. Ключ из пароля (derive)

```bash
# ключ из пароля и соли (соль всегда в hex), 100 000 итераций
cryptocore derive --password "correct horse battery staple" --salt 00112233445566778899aabbccddeeff \
                  --iterations 100000 --length 16

# соль не указана: создаётся случайная 16-байтовая и печатается вместе с ключом
cryptocore derive --password "correct horse battery staple" --iterations 100000

# пароль не из командной строки (она видна другим пользователям через ps и в истории)
cryptocore derive --password-file pw.txt --salt 00112233445566778899aabbccddeeff
export MY_PASSWORD="..." ; cryptocore derive --password-env MY_PASSWORD --salt 00112233445566778899aabbccddeeff
```

Вывод: `КЛЮЧ_HEX СОЛЬ_HEX`. Тот же пароль, соль, число итераций и длина всегда дают тот же ключ — поэтому соль
и число итераций нужно сохранить рядом с зашифрованными данными. Чем больше итераций, тем дольше работа (на
чистом Python 100 000 итераций — около 30 с); значения меньше 10 000 дают предупреждение. Полученный ключ
(16 байт) можно передать в `--key`:

```bash
KEY=$(cryptocore derive --password "pw" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 16 | cut -d' ' -f1)
cryptocore --algorithm aes --mode gcm --encrypt --key $KEY --input hello.txt --output hello.gcm
```

## 7. GCM и дополнительные данные (AAD)

AAD — данные, которые не шифруются, но защищены тегом: заголовок, версия формата, имя владельца. Если при
расшифровании AAD не та же самая, файл отвергается.

`--aad` принимает строку: корректная hex-строка чётной длины читается как hex (`aabbccddeeff`),
любая другая — как текст UTF-8 (`"database_version_3.2"`). Чтобы текст никогда не принимался за hex (скажем,
`"abcd"` — это и текст, и hex), используйте `--aad-text`.

```bash
KEY=00112233445566778899aabbccddeeff

cryptocore --algorithm aes --mode gcm --encrypt --key $KEY --input hello.txt --output hello.gcm \
           --aad-text "database_version_3.2"

# верная AAD: [SUCCESS] Decryption completed successfully
cryptocore --algorithm aes --mode gcm --decrypt --key $KEY --input hello.gcm --output back.txt \
           --aad-text "database_version_3.2"

# неверная AAD или изменённый файл: код 1, выходной файл НЕ создаётся
cryptocore --algorithm aes --mode gcm --decrypt --key $KEY --input hello.gcm --output bad.txt \
           --aad-text "wrong"
# [ERROR] Authentication failed: AAD mismatch or ciphertext tampered
```

Правила: AAD допустима только для `gcm` и `etm`; `--aad` и `--aad-text` вместе нельзя; AAD при шифровании и
расшифровании должна быть побайтово одинаковой. Не используйте `--nonce` при шифровании: повтор nonce в GCM
разрушает защиту (параметр оставлен для проверочных векторов).

## 8. Использование как библиотеки

```python
from cryptocore.modes import gcm_encrypt, gcm_decrypt
from cryptocore.csprng import generate_random_bytes

key = generate_random_bytes(16)
nonce = generate_random_bytes(12)
blob = gcm_encrypt(key, nonce, b"secret", aad=b"v1")
assert gcm_decrypt(key, nonce, blob, aad=b"v1") == b"secret"
```

Полный справочник — [API.md](API.md). Готовые скрипты — в [docs/examples](examples/).

## 9. Решение проблем

| Сообщение / симптом | Причина и решение |
|---|---|
| `--key must represent exactly 16 bytes for AES-128 (got 32 bytes)` | Передан ключ AES-256. Поддерживается только AES-128: 32 hex-символа. |
| `--key must be a valid hexadecimal string` | В ключе есть символы вне `0-9a-f`. |
| `[ERROR] Authentication failed: ...` | Неверный ключ, AAD, либо файл изменён/обрезан. Расшифровать нельзя, и это правильно. |
| `Invalid PKCS#7 padding` (CBC/ECB) | Неверный ключ/IV или повреждён файл. Режим CBC не обнаруживает подмену надёжно. |
| `Error: input file '...' does not exist.` | Неверный путь. Пути относительно текущей папки. |
| `Error: input file '...' is not readable.` / `could not write output file` | Нет прав или нет папки для выходного файла (она не создаётся). |
| `--iv must not be provided during encryption` | IV при шифровании создаётся сам. Для расшифрования «голого» шифротекста `--iv` нужен. |
| `--aad is not applicable to mode 'cbc'` | AAD есть только у `gcm` и `etm`. |
| `ModuleNotFoundError: Crypto` | Не установлена зависимость: `pip install -r requirements.txt` (пакет `pycryptodome`, не `pycrypto`). |
| `ModuleNotFoundError: src` | Команда запущена не из корня проекта. Перейдите туда либо выполните `pip install -e .`. |
| Очень долго работает `derive` или хэширование большого файла | Всё написано на чистом Python (хэши — порядка 0,3 МБ/с, PBKDF2 — несколько тысяч итераций в секунду; цифры в README). Уменьшите `--iterations` для проверок. |
| Нехватка памяти на очень большом файле | Шифрование и расшифрование читают файл в память целиком (хэширование — порциями). Делите файл на части. |
| Кодировка в PowerShell выдаёт кракозябры | `chcp 65001` либо `$OutputEncoding = [Text.UTF8Encoding]::new()`. |

## 10. Рекомендации по безопасности

- Для данных используйте `gcm` (или `etm`). `ecb` — никогда для настоящих данных.
- Ключ — 16 случайных байт: пусть его создаст программа или `derive` с хорошим паролем. Не берите «простые»
  ключи (`000102...`, нули) — программа об этом предупреждает.
- Не храните ключ рядом с шифротекстом и не вставляйте его в историю команд на общих машинах.
- Пароль передавайте через `--password-file` или `--password-env`, а не через `--password`.
- Соль — случайная, ≥ 16 байт, уникальная для каждого пароля. Итераций — не меньше 100 000.
- Не шифруйте разные сообщения одним и тем же nonce/IV (CLI создаёт новые сам).
- Проверяйте код возврата: ненулевой — значит данные нельзя считать расшифрованными.
- Сделайте резервную копию ключа: без него данные не восстановить.

## 11. Шпаргалка

```
Шифровать        cryptocore --algorithm aes --mode gcm --encrypt --key K --input F --output F.gcm
Расшифровать     cryptocore --algorithm aes --mode gcm --decrypt --key K --input F.gcm --output F
С AAD            ... --aad-text "заголовок"          (или --aad HEX)
Новый ключ       (не указывать --key при --encrypt: ключ будет создан и напечатан)
SHA-256          cryptocore dgst --algorithm sha256 --input F
SHA3-256         cryptocore dgst --algorithm sha3-256 --input F
HMAC             cryptocore dgst --algorithm sha256 --hmac --key K --input F [--output M | --verify M]
CMAC             cryptocore dgst --cmac --key K --input F [--verify M]
Ключ из пароля   cryptocore derive --password P [--salt HEX] [--iterations N] [--length N]
Тесты            python tests/run_tests.py [--coverage] [--bench]
```

## 12. Сравнение с OpenSSL и GPG

| | CryptoCore | OpenSSL (`enc`, `dgst`, `kdf`) | GnuPG |
|---|---|---|---|
| Назначение | обучение, понимание алгоритмов | универсальная библиотека и CLI | шифрование файлов/почты, подписи, обмен ключами |
| Шифры | AES-128 | AES-128/192/256, ChaCha20 и др. | AES-256 и другие по умолчанию |
| GCM для файлов | да (`--mode gcm`) | `enc` не поддерживает AEAD | да (MDC/AEAD OCB/EAX) |
| Хэши | SHA-256, SHA3-256 | десятки | SHA-2 и др. |
| KDF | PBKDF2-HMAC-SHA256 | PBKDF2, scrypt, HKDF, Argon2 | S2K (iterated+salted), Argon2 в новых версиях |
| Ключи/сертификаты, подписи | нет | да | да, управление ключами, цифровые подписи |
| Скорость | очень низкая (чистый Python) | очень высокая (оптимизированный C, AES-NI) | высокая |
| Аудит | не проводился | широко проверяется | широко проверяется |
| Совместимость | ECB/CBC/CFB/OFB/CTR совместимы с `openssl enc` (проверено тестами) | — | собственный формат OpenPGP |

Совместимость с OpenSSL проверена в `tests/integration/test_interop_openssl.py`. Например, расшифровать
файл CBC, сделанный CryptoCore, можно так:

```bash
# первые 16 байт файла — IV
IV=$(head -c 16 hello.cbc | xxd -p)
tail -c +17 hello.cbc | openssl enc -d -aes-128-cbc -K 00112233445566778899aabbccddeeff -iv $IV
```
