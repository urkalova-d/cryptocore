"""Подкоманда derive: получение ключа из пароля (PBKDF2), CLI-1..5 и IO-1..4."""
import argparse
import os
import sys

from src.csprng import generate_random_bytes
from src.kdf.pbkdf2 import pbkdf2_hmac_sha256

DEFAULT_ITERATIONS = 100_000    # значение по умолчанию из ТЗ
DEFAULT_LENGTH = 32             # длина ключа по умолчанию, байт
DEFAULT_SALT_SIZE = 16          # размер автоматически созданной соли, байт
MIN_SAFE_ITERATIONS = 10_000    # ниже этого порога печатаем предупреждение
MIN_SAFE_SALT_SIZE = 8          # RFC 8018 рекомендует соль не короче 64 бит


def build_derive_parser():
    # отдельный парсер, как и у dgst: аргументы шифрования здесь не объявлены
    """Собрать argparse-парсер подкоманды derive."""
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="CryptoCore - получение ключа из пароля (PBKDF2-HMAC-SHA256)",
    )
    # пароль: из аргумента, из файла или из переменной окружения (CLI-5);
    # хранить пароль в аргументах командной строки небезопасно - он виден в
    # списке процессов и в истории shell, поэтому файл и окружение предпочтительнее
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--password", help="Password string (quote it in the shell)")
    source.add_argument("--password-file", dest="password_file",
                        help="Read the password from the first line of this file")
    source.add_argument("--password-env", dest="password_env",
                        help="Read the password from this environment variable")
    parser.add_argument("--salt", default=None,
                        help="Salt as a hexadecimal string (random 16 bytes if omitted)")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                        help=f"Iteration count (default: {DEFAULT_ITERATIONS})")
    parser.add_argument("--length", type=int, default=DEFAULT_LENGTH,
                        help=f"Derived key length in bytes (default: {DEFAULT_LENGTH})")
    parser.add_argument("--algorithm", choices=["pbkdf2"], default="pbkdf2",
                        help="KDF algorithm (only pbkdf2 for now)")
    parser.add_argument("--output", dest="output_file", default=None,
                        help="Write the raw derived key bytes to this file")
    return parser


def _fail(message):
    """Вывести сообщение об ошибке в stderr и вернуть код выхода 1."""
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


def _read_password(args):
    """Пароль как bytearray (его можно затереть после использования, IO-4)."""
    if args.password is not None:
        return bytearray(args.password.encode("utf-8"))
    if args.password_file is not None:
        try:
            with open(args.password_file, "rb") as f:
                line = f.readline()
        except OSError as exc:
            _fail(f"could not read password file '{args.password_file}': {exc}")
        # убираем только перевод строки в конце, пробелы - часть пароля
        if line.endswith(b"\r\n"):
            line = line[:-2]
        elif line.endswith(b"\n"):
            line = line[:-1]
        return bytearray(line)
    value = os.environ.get(args.password_env)
    if value is None:
        _fail(f"environment variable '{args.password_env}' is not set")
    return bytearray(value.encode("utf-8"))


def _wipe(buffer):
    """Затереть пароль нулями. Это best effort: исходная строка argv и внутренние
    копии в Python неизменяемы, их затереть нельзя (см. README)."""
    for i in range(len(buffer)):
        buffer[i] = 0


def run_derive(argv):
    """Выполнить подкоманду derive (PBKDF2-HMAC-SHA256) и вернуть код выхода."""
    parser = build_derive_parser()
    args = parser.parse_args(argv)

    if args.iterations < 1:
        parser.error("--iterations must be a positive integer")
    if args.length < 1:
        parser.error("--length must be a positive integer")

    # соль: hex из аргумента либо 16 случайных байт из CSPRNG (IO-2)
    if args.salt is not None:
        try:
            salt = bytes.fromhex(args.salt)
        except ValueError:
            parser.error("--salt must be a valid hexadecimal string "
                         "(an even number of characters 0-9, a-f)")
        if len(salt) < MIN_SAFE_SALT_SIZE:
            print(f"[WARNING] Salt is shorter than {MIN_SAFE_SALT_SIZE} bytes; "
                  "use at least 16 random bytes.", file=sys.stderr)
    else:
        salt = generate_random_bytes(DEFAULT_SALT_SIZE)

    if args.iterations < MIN_SAFE_ITERATIONS:
        print(f"[WARNING] Iteration count is below {MIN_SAFE_ITERATIONS}: "
              "such a key is easy to brute-force.", file=sys.stderr)

    password = _read_password(args)
    args.password = None                 # ссылку на пароль в args больше не держим
    try:
        key = pbkdf2_hmac_sha256(password, salt, args.iterations, args.length)
    finally:
        _wipe(password)                  # IO-4: пароль затираем сразу после использования
        del password

    if args.output_file:
        # IO-3: в файл идут сырые байты ключа, соль туда не пишется
        try:
            # файл с ключом создаётся с правами 0600 (на Windows режим игнорируется)
            fd = os.open(args.output_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key)
        except OSError as exc:
            _fail(f"could not write output file '{args.output_file}': {exc}")
        # ключ в консоль не дублируем, а соль показываем: она нужна, чтобы
        # получить тот же ключ снова
        print(f"[INFO] Derived key ({len(key)} bytes) written to {args.output_file}")
        print(f"[INFO] Salt: {salt.hex()}")
    else:
        print(f"{key.hex()} {salt.hex()}")       # формат из ТЗ: KEY_HEX SALT_HEX
