# CryptoCore: справочник по API (версия 1.0.0)

Публичный интерфейс библиотеки — пакет `cryptocore`. Это тонкий слой над
реализацией в пакете `src`: имена из `cryptocore.*` стабильны между версиями,
внутренние модули `src.*` могут меняться.

Все примеры в этом файле выполняются автоматически тестом
`tests/integration/test_docs_examples.py`, поэтому они остаются рабочими.

> **Только AES-128.** Ключ шифра всегда 16 байт. Ключи AES-192/256 не
> поддерживаются (требование спринта 1, CRY-1); при другой длине бросается `ValueError`.

## Содержание

1. [Модули и граф зависимостей](#модули-и-граф-зависимостей)
2. [cryptocore.aes](#cryptocoreaes)
3. [cryptocore.modes](#cryptocoremodes)
4. [cryptocore.hash](#cryptocorehash)
5. [cryptocore.mac](#cryptocoremac)
6. [cryptocore.kdf](#cryptocorekdf)
7. [cryptocore.csprng](#cryptocorecsprng)
8. [Версии и совместимость](#версии-и-совместимость)

## Модули и граф зависимостей

| Модуль | Назначение |
|---|---|
| `cryptocore.aes` | один блок AES-128 |
| `cryptocore.modes` | ECB, CBC, CFB, OFB, CTR, GCM, Encrypt-then-MAC, PKCS#7 |
| `cryptocore.hash` | SHA-256, SHA3-256, хэширование файлов |
| `cryptocore.mac` | HMAC-SHA256 / HMAC-SHA3-256, AES-CMAC |
| `cryptocore.kdf` | PBKDF2-HMAC-SHA256, иерархия ключей |
| `cryptocore.csprng` | случайные байты из ОС |

```mermaid
graph TD
    modes --> aes_prim["AES-блок (pycryptodome)"]
    aes --> aes_prim
    mac --> hash
    mac --> aes_prim
    kdf --> mac
    modes -->|"etm"| mac
    modes -->|"gcm: случайный nonce"| csprng
    cli["CLI (src.main)"] --> modes
    cli --> hash
    cli --> mac
    cli --> kdf
    cli --> csprng
```

То же текстом:

```
CLI (src.main) ──► modes ──► AES-блок (pycryptodome)
      │              ├──► mac (HMAC для EtM) ──► hash
      │              └──► csprng (nonce для GCM)
      ├──► hash
      ├──► mac ──► hash, AES-блок (CMAC)
      ├──► kdf ──► mac ──► hash
      └──► csprng
```

Единственная внешняя зависимость — `pycryptodome`, и только ради одноблочной
операции AES-ECB. Все режимы, хэши, MAC и KDF написаны в проекте.

---

## cryptocore.aes

Один 16-байтовый блок AES-128 без режима и дополнения.

### `encrypt_block(key: bytes, block: bytes) -> bytes`

Зашифровать один блок.

- **key** — 16 байт; **block** — 16 байт (`bytes` или `bytearray`).
- **Возвращает** 16 байт шифротекста.
- **Исключения:** `ValueError` при другой длине ключа или блока; `TypeError`, если передан не `bytes`.

### `decrypt_block(key: bytes, block: bytes) -> bytes`

Обратная операция, параметры и исключения те же.

```python
from cryptocore.aes import encrypt_block, decrypt_block

key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
block = bytes.fromhex("00112233445566778899aabbccddeeff")

cipher = encrypt_block(key, block)
assert cipher.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"   # FIPS-197, приложение C.1
assert decrypt_block(key, cipher) == block

try:
    encrypt_block(b"short", block)
except ValueError as exc:
    print("ошибка:", exc)
```

**Безопасность.** Блок сам по себе — не шифрование сообщений: одинаковые блоки дают
одинаковый результат. Для данных используйте режимы из `cryptocore.modes`.

Константы: `KEY_SIZE = 16`, `BLOCK_SIZE = 16`.

---

## cryptocore.modes

Во всех функциях `key` — 16 байт, `iv` — 16 байт. **IV в результат не входит**: его
сохранение и передачу (например, приписать к началу файла, как делает CLI) выполняет
вызывающий код.

| Функции | Дополнение | Длина результата |
|---|---|---|
| `encrypt_ecb(key, plaintext)` / `decrypt_ecb(key, ciphertext)` | PKCS#7 | кратна 16, всегда ≥ len+1 |
| `encrypt_cbc(key, iv, plaintext)` / `decrypt_cbc(key, iv, ciphertext)` | PKCS#7 | кратна 16, всегда ≥ len+1 |
| `encrypt_cfb(key, iv, plaintext)` / `decrypt_cfb(...)` | нет (CFB-128) | равна входу |
| `encrypt_ofb(key, iv, plaintext)` / `decrypt_ofb(...)` | нет | равна входу |
| `encrypt_ctr(key, iv, plaintext)` / `decrypt_ctr(...)` | нет | равна входу; `iv` — начальное значение 128-битного счётчика |

**Исключения.** `decrypt_ecb`/`decrypt_cbc` бросают `ValueError`, если длина шифротекста не
кратна 16 или дополнение неверно. Остальные режимы принимают любую длину.

```python
import os
from cryptocore.modes import encrypt_cbc, decrypt_cbc

key = os.urandom(16)
iv = os.urandom(16)                      # новый IV для каждого сообщения
ct = encrypt_cbc(key, iv, b"secret message")
assert decrypt_cbc(key, iv, ct) == b"secret message"
```

**Безопасность.**
- ECB раскрывает повторяющиеся блоки. Использовать только для обучения и тестов.
- IV в CBC должен быть непредсказуемым, в CFB/OFB — не повторяться при одном ключе,
  в CTR — счётчик не должен повторяться при одном ключе вообще.
- CBC, CFB, OFB, CTR **не аутентифицируют** данные: подмену не обнаружить. Для
  защищённых данных берите GCM или Encrypt-then-MAC.
- Ошибка дополнения в CBC/ECB отличима от успешной расшифровки: не показывайте её
  удалённой стороне (padding oracle).

### `pkcs7_pad(data: bytes) -> bytes`, `pkcs7_unpad(data: bytes) -> bytes`

Дополнение до границы 16 байт. `pkcs7_unpad` бросает `ValueError`, если длина не кратна 16,
данные пустые или дополнение неверно.

```python
from cryptocore.modes import pkcs7_pad, pkcs7_unpad

padded = pkcs7_pad(b"abc")
assert padded == b"abc" + bytes([13]) * 13
assert pkcs7_unpad(padded) == b"abc"
```

### Класс `GCM(key, nonce=None)`

AES-GCM (NIST SP 800-38D). Объект привязан к ключу. Если `nonce` не задан, создаётся случайный
12-байтовый (`GCM.nonce`).

| Метод | Описание |
|---|---|
| `encrypt(plaintext, aad=b"") -> bytes` | вернуть `nonce ‖ шифротекст ‖ тег(16)` |
| `decrypt(data, aad=b"") -> bytes` | разобрать `nonce ‖ шифротекст ‖ тег`, проверить тег, вернуть текст |
| `seal(nonce, plaintext, aad=b"") -> (bytes, bytes)` | вернуть `(шифротекст, тег)` для заданного nonce |
| `unseal(nonce, ciphertext, tag, aad=b"") -> bytes` | проверить тег и расшифровать |

**Исключения:** `AuthenticationError` — тег не сошёлся (неверный ключ, AAD, подменён nonce,
шифротекст или тег); `ValueError` — пустой nonce, слишком короткие данные, превышен предел
SP 800-38D (открытый текст ≤ 2³⁶−32 байт). При ошибке аутентификации **открытый текст не
возвращается**. `aad` может быть `bytes` либо итератором порций `bytes`.

### `gcm_encrypt(key, nonce, plaintext, aad=b"") -> bytes` / `gcm_decrypt(key, nonce, data, aad=b"") -> bytes`

Функциональная форма: результат `шифротекст ‖ тег`, nonce в него не входит.

```python
from cryptocore.modes import GCM, gcm_encrypt, gcm_decrypt, AuthenticationError

key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
nonce = bytes.fromhex("cafebabefacedbaddecaf888")

blob = gcm_encrypt(key, nonce, b"data", aad=b"header")
assert gcm_decrypt(key, nonce, blob, aad=b"header") == b"data"

try:
    gcm_decrypt(key, nonce, blob, aad=b"other header")
except AuthenticationError:
    print("AAD не совпала - данные отвергнуты")

# объектная форма со случайным nonce
packed = GCM(key).encrypt(b"data", b"header")
assert GCM(key).decrypt(packed, b"header") == b"data"
```

**Безопасность.** Повторное использование пары (ключ, nonce) в GCM разрушает и
конфиденциальность, и аутентичность. Для каждого сообщения берите новый случайный
nonce (`GCM(key).encrypt` делает это сам). Сравнение тега выполняется за постоянное время.

### `etm_encrypt(key, iv, plaintext, aad=b"", cipher_mode="ctr") -> bytes` / `etm_decrypt(...)`

Encrypt-then-MAC: шифрование режимом `cipher_mode` (`ctr`, `cbc`, `cfb`, `ofb`) и HMAC-SHA256
по `IV ‖ шифротекст ‖ AAD ‖ len(AAD)`. Из одного 16-байтового `key` получаются два независимых
ключа (шифрования и MAC). Результат: `шифротекст ‖ тег(32)`; IV в него не входит, длина IV — 16.

**Исключения:** `ValueError` (длина IV, неизвестный режим, слишком короткие данные),
`AuthenticationError` (неверная метка; проверка идёт **до** расшифрования).

```python
from cryptocore.modes import etm_encrypt, etm_decrypt

key, iv = bytes(range(16)), bytes(range(16, 32))
blob = etm_encrypt(key, iv, b"payload", aad=b"ctx", cipher_mode="cbc")
assert etm_decrypt(key, iv, blob, aad=b"ctx", cipher_mode="cbc") == b"payload"
```

### `AuthenticationError`

Исключение (подкласс `Exception`), означающее провал проверки тега или метки.

---

## cryptocore.hash

### Класс `SHA256()` и `SHA3_256()`

Потоковые хэши, написанные с нуля (FIPS 180-4 и FIPS 202). Интерфейс одинаков:

| Метод | Описание |
|---|---|
| `update(message: bytes)` | подать порцию данных, можно вызывать много раз |
| `digest() -> bytes` | 32-байтовый хэш; состояние объекта не меняется |
| `hexdigest() -> str` | то же строкой из строчных hex-символов |
| `hash(message: bytes) -> str` | хэш сообщения целиком в hex (сбрасывает состояние) |
| `copy()` | независимая копия текущего состояния |

```python
from cryptocore.hash import SHA256, SHA3_256

assert SHA256().hash(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
assert SHA3_256().hash(b"abc") == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"

h = SHA256()
h.update(b"a")
h.update(b"bc")                         # порциями - тот же результат
assert h.hexdigest() == SHA256().hash(b"abc")
```

**Безопасность.** Обычный хэш не защищает от подмены: тот, кто изменил файл, пересчитает и хэш.
Для проверки подлинности нужен ключ — HMAC. Реализация на Python не рассчитана на
защиту от атак по побочным каналам.

### `hash_file(hasher, path) -> str`

Хэш файла `path` (`"-"` — стандартный ввод) для любого объекта с `update()` и `hexdigest()`
(хэши и MAC). Читает по 64 КиБ, память не зависит от размера файла.
При ошибке доступа печатает сообщение в stderr и завершает процесс (`SystemExit(1)`).

```python
import os, tempfile
from cryptocore.hash import SHA256, hash_file

with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "f.bin")
    with open(path, "wb") as f:
        f.write(b"abc")
    assert hash_file(SHA256(), path) == SHA256().hash(b"abc")
```

---

## cryptocore.mac

### Класс `HMAC(key, hash_function="sha256")`

HMAC по RFC 2104. `hash_function`: `"sha256"` или `"sha3-256"`; иначе `ValueError`.
Ключ любой длины: длиннее блока хэшируется, короче дополняется нулями.

| Метод | Описание |
|---|---|
| `update(data)` | подать порцию сообщения |
| `digest() -> bytes` / `hexdigest() -> str` | метка накопленного сообщения; состояние не меняется |
| `compute(message) -> str` / `compute_bytes(message) -> bytes` | метка сообщения целиком, независимо от `update()` |

```python
from cryptocore.mac import HMAC

key = bytes.fromhex("0b" * 20)
tag = HMAC(key).compute(b"Hi There")
assert tag == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"   # RFC 4231
```

### Класс `CMAC(key)`

AES-CMAC (NIST SP 800-38B). Ключ ровно 16 байт, иначе `ValueError`. Методы `update(data)`,
`digest() -> bytes` (16 байт), `hexdigest() -> str`.

```python
from cryptocore.mac import CMAC

mac = CMAC(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
mac.update(bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"))
assert mac.hexdigest() == "070a16b46b4d4144f79bdd9dd04a287c"        # SP 800-38B, пример 2
```

**Безопасность.** Метки сравнивайте через `secrets.compare_digest` (или `hmac.compare_digest`), а
не `==`: так время сравнения не зависит от места первого отличия. Один и тот же ключ не используйте
одновременно для шифрования и для MAC (см. `etm_encrypt`, где ключи разделяются).

---

## cryptocore.kdf

### `pbkdf2_hmac_sha256(password, salt, iterations, dklen) -> bytes`

PBKDF2 (RFC 8018) с PRF = HMAC-SHA256.

- **password** — `bytes`/`bytearray` или `str` (кодируется в UTF-8).
- **salt** — `bytes`; строка `str` трактуется как hex, если это корректный hex чётной длины, иначе как UTF-8.
- **iterations** — целое ≥ 1; **dklen** — число байт ключа, от 1 до (2³²−1)·32.
- **Исключения:** `ValueError` при `iterations < 1`, `dklen < 1` или слишком большом `dklen`.

```python
from cryptocore.kdf import pbkdf2_hmac_sha256

key = pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64)          # RFC 7914
assert key.hex().startswith("55ac046e56e3089fec1691c22544b605")
```

**Безопасность и скорость.** Чем больше итераций, тем дороже перебор пароля. Для паролей берите не
менее 100 000 итераций, соль — 16 случайных байт, уникальную для каждого пароля. Реализация на чистом Python
примерно в 1500 раз медленнее `hashlib.pbkdf2_hmac`: миллион итераций занимает минуты (см. README).

### `derive_key(master_key, context, length=32) -> bytes`

Детерминированное получение независимых ключей из мастер-ключа: `HMAC-SHA256(master, context ‖ счётчик)`.
`context` — `bytes` или `str`; разный `context` даёт независимые ключи. `length` от 0 до (2³²−1)·32,
иначе `ValueError`.

```python
from cryptocore.kdf import derive_key

master = bytes(range(16))
k_enc = derive_key(master, "encryption", 16)
k_mac = derive_key(master, "authentication", 32)
assert k_enc != k_mac[:16] and derive_key(master, "encryption", 16) == k_enc
```

---

## cryptocore.csprng

### `generate_random_bytes(num_bytes: int) -> bytes`

`num_bytes` случайных байт из `os.urandom` (источник ОС: `getrandom`/`/dev/urandom`, `BCryptGenRandom`).

- `ValueError` при отрицательном `num_bytes`; `RuntimeError`, если у платформы нет безопасного источника.
- Модуль `random` для ключей, IV и солей **не используется нигде**.

```python
from cryptocore.csprng import generate_random_bytes

key = generate_random_bytes(16)
assert len(key) == 16 and key != generate_random_bytes(16)
```

---

## Версии и совместимость

- Версия пакета: `cryptocore.__version__` (сейчас `1.0.0`), в `setup.py` указана та же.
- Нумерация семантическая: несовместимые изменения публичного API — только в новой мажорной версии.
  Подробности в [`CHANGELOG.md`](../CHANGELOG.md).
- **Форматы файлов CLI стабильны:** `IV(16) ‖ шифротекст` (CBC/CFB/OFB/CTR), `шифротекст` (ECB),
  `nonce(12) ‖ шифротекст ‖ тег(16)` (GCM), `IV(16) ‖ шифротекст ‖ тег(32)` (EtM).
- Python 3.8+; проверено на 3.12 и 3.13. Зависимость: `pycryptodome` 3.19–3.x (проверено на 3.20.0).
- Лишь `cryptocore.*` — публичный API. Модули `src.*` — реализация, на их имена опираться не следует.
