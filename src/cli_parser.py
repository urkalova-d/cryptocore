"""Разбор и валидация аргументов командной строки """
import argparse
import sys

from src.modes.common import BLOCK_SIZE
MODES_WITH_IV = {"cbc", "cfb", "ofb", "ctr", "gcm", "etm"}
# режимы с аутентификацией (спринт 6): у них есть --aad, тег и случайный nonce
AEAD_MODES = {"gcm", "etm"}
# длина nonce/IV в байтах: у GCM 12 (рекомендация NIST), у остальных - блок AES
NONCE_SIZES = {"gcm": 12}


def build_parser():
    """Собрать argparse-парсер основной команды шифрования/расшифрования."""
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="CryptoCore - AES-128 encryption/decryption tool (ECB/CBC/CFB/OFB/CTR)",
    )
    parser.add_argument(
        "--algorithm", required=True, choices=["aes"],
        help="Cipher algorithm to use (only 'aes' is supported this sprint)",
    )
    parser.add_argument(
        "--mode", required=True, choices=["ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm"],
        help="Mode of operation",
    )

    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--encrypt", action="store_true", help="Encrypt the input file")
    operation.add_argument("--decrypt", action="store_true", help="Decrypt the input file")

    #--key стал необязательным на уровне argparse
    #при --decrypt проверяется отдельно в validate_args,тк argparse не умеет условную обязательность "required только если --decrypt"
    parser.add_argument(
        "--key", required=False, default=None,
        help="AES-128 key as a 32-character hexadecimal string (16 bytes). "
             "Optional for --encrypt (a random key is generated if omitted); "
             "mandatory for --decrypt.",
    )
    # --nonce - второе имя того же аргумента (для GCM говорят "nonce", а не "IV")
    parser.add_argument(
        "--iv", "--nonce", required=False, default=None, dest="iv",
        help="IV/nonce as a hexadecimal string (16 bytes; 12 bytes for gcm). "
             "Only valid with --decrypt; for --encrypt the IV is generated automatically "
             "(gcm and etm also accept it for known-answer tests, which is unsafe in real use).",
    )
    # дополнительные аутентифицируемые данные (AAD), только для gcm и etm
    parser.add_argument(
        "--aad", required=False, default=None,
        help="Associated data (gcm and etm only; empty if omitted). A valid even-length "
             "hex string is read as hex, anything else as UTF-8 text. "
             "Use --aad-text to force text.",
    )
    parser.add_argument(
        "--aad-text", required=False, default=None, dest="aad_text",
        help="Associated data as UTF-8 text, never interpreted as hex (gcm and etm only).",
    )
    parser.add_argument(
        "--input", required=True, dest="input_file",
        help="Path to the input file",
    )
    parser.add_argument(
        "--output", required=False, dest="output_file", default=None,
        help="Path to the output file (optional, a default is derived if omitted)",
    )
    return parser


def parse_args(argv=None):
    """разоборка и проверка аргументов, при ошибке завершает работу с ненулевым кодом"""
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)
    return args


def validate_args(parser, args):
    #--key стал обязательным
    # при расшифровке ключ обязателен
    """Проверить сочетания аргументов, разобрать ключ/IV/AAD и дописать в args поля *_bytes."""
    if args.decrypt and args.key is None:
        parser.error("--key is required for decryption")

    # при шифровании ключ можно не передавать — его сгенерирует main через CSPRNG
    args.key_bytes = None
    if args.key is not None:
        try:
            key_bytes = bytes.fromhex(args.key)
        except ValueError:
            parser.error("--key must be a valid hexadecimal string")
            return

        if len(key_bytes) != 16:
            parser.error(
                f"--key must represent exactly 16 bytes for AES-128 "
                f"(got {len(key_bytes)} bytes)"
            )

        args.key_bytes = key_bytes
        _warn_if_weak_key(key_bytes)

    #  валидация вектора инициализации
    mode_needs_iv = args.mode in MODES_WITH_IV

    # для AEAD-режимов явный nonce при шифровании разрешён (нужен для тестов с
    # известными ответами, как в ТЗ спринта 6), но повторное использование nonce
    # с тем же ключом ломает GCM, поэтому печатаем предупреждение
    if args.encrypt and args.iv is not None and args.mode in AEAD_MODES:
        print(
            "[WARNING] Explicit nonce given for encryption: reusing a nonce with the same "
            "key breaks the security of authenticated encryption.",
            file=sys.stderr,
        )
    elif args.encrypt and args.iv is not None:
        # при шифровании вектора инициализации генерируется автоматически, вручную задавать нельзя
        parser.error("--iv must not be provided during encryption (IV is generated automatically)")

    if not mode_needs_iv and args.iv is not None:
        parser.error(f"--iv is not applicable to mode '{args.mode}'")

    args.iv_bytes = None
    if args.iv is not None:
        try:
            iv_bytes = bytes.fromhex(args.iv)
        except ValueError:
            parser.error("--iv must be a valid hexadecimal string")
            return

        # длина зависит от режима: 12 байт у GCM, 16 у остальных
        expected_iv_size = NONCE_SIZES.get(args.mode, BLOCK_SIZE)
        if len(iv_bytes) != expected_iv_size:
            parser.error(
                f"--iv must represent exactly {expected_iv_size} bytes "
                f"(got {len(iv_bytes)} bytes)"
            )

        args.iv_bytes = iv_bytes
    # если --iv не передан при decrypt для режима с IV — это нормально,
    # IV будет прочитан из первых 16 байт входного файла

    # AAD: только для AEAD-режимов, по умолчанию пустые
    args.aad_bytes = b""
    if args.aad is not None and args.aad_text is not None:
        parser.error("--aad and --aad-text are mutually exclusive")
    if args.aad is not None or args.aad_text is not None:
        if args.mode not in AEAD_MODES:
            option = "--aad" if args.aad is not None else "--aad-text"
            parser.error(f"{option} is not applicable to mode '{args.mode}'")
        if args.aad_text is not None:
            args.aad_bytes = args.aad_text.encode("utf-8")
        else:
            args.aad_bytes = parse_aad(args.aad)

    if not args.output_file:
        args.output_file = derive_default_output(args)


def _warn_if_weak_key(key_bytes: bytes):
    """Вывести предупреждение в stderr, если байты ключа образуют простую последовательность."""
    if len(set(key_bytes)) == 1:
        print(
            f"[WARNING] Weak key detected: all bytes are the same (0x{key_bytes[0]:02x}).",
            file=sys.stderr,
        )
        return

    is_ascending = all(
        key_bytes[i] + 1 == key_bytes[i + 1] for i in range(len(key_bytes) - 1)
    )
    is_descending = all(
        key_bytes[i] - 1 == key_bytes[i + 1] for i in range(len(key_bytes) - 1)
    )
    if is_ascending or is_descending:
        print("[WARNING] Weak key detected: bytes form a sequential pattern.", file=sys.stderr)


def parse_aad(value: str) -> bytes:
    """Разобрать --aad: корректная hex-строка чётной длины - это hex, иначе UTF-8 текст.

    Правило неоднозначно для строк вроде "abcd" (это и hex, и текст), поэтому для
    однозначной передачи текста есть отдельная опция --aad-text.
    """
    try:
        return bytes.fromhex(value)
    except ValueError:
        return value.encode("utf-8")


def derive_default_output(args):
    """Вычислить имя выходного файла по умолчанию (.enc при шифровании, .dec при расшифровании)."""
    if args.encrypt:
        return f"{args.input_file}.enc"
    return "ciphertext.enc.dec"
