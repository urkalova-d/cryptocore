""" функции для ввода/вывода"""
import sys


def read_input_file(path):
    """Прочитать файл целиком в байты; при ошибке вывести сообщение и завершить процесс с кодом 1."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        print(f"Error: input file '{path}' does not exist.", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"Error: input file '{path}' is not readable.", file=sys.stderr)
        sys.exit(1)
    except IsADirectoryError:
        print(f"Error: input path '{path}' is a directory, not a file.", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"Error: could not read input file '{path}': {exc}", file=sys.stderr)
        sys.exit(1)


def write_output_file(path, data):
    """Записать байты в файл; при ошибке ввода-вывода вывести сообщение и завершить процесс с кодом 1."""
    try:
        with open(path, "wb") as f:
            f.write(data)
    except OSError as exc:
        print(f"Error: could not write output file '{path}': {exc}", file=sys.stderr)
        sys.exit(1)
