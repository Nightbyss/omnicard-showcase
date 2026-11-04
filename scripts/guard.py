#!/usr/bin/env python3
"""Статический guard публичной витрины Omnicard AI.

Проверяет файлы витрины на обобщённые запрещённые паттерны: секреты и ключи,
строки подключения, приватные и служебные хосты, внешние ресурсы, активный
контент, персональные данные, метаданные изображений и запрещённые форматы.

Внутренней лексики приватного репозитория здесь нет: имена таблиц, RPC, флаги
фич и инфраструктурные пути проверяет отдельный приватный скрипт, который
запускается вручную перед пушем в публичный репозиторий.

Зависимости — только стандартная библиотека. Код выхода 1 при любой находке.
В лог попадает только `путь:строка: правило`; содержимое найденной строки не
печатается, чтобы секрет не утёк в публичные логи CI.

Остаточный риск: guard снимает один слой кодирования — `data:`-URI, base64
(включая URL-safe) и percent-encoding. Многослойное кодирование и шифрование
он не покрывает: такие нагрузки требуют ручной проверки перед публикацией.

Использование:
    python scripts/guard.py            # исходники витрины
    python scripts/guard.py dist       # собранный артефакт (ловит __BASE_URL__)
"""

from __future__ import annotations

import base64
import codecs
import html
import os
import re
import sys
import unicodedata
import zlib
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()

PUBLISHED_DIR_NAME = "dist"
SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__"})
BINARY_SUFFIXES = frozenset(
    {".jpg", ".jpeg", ".gif", ".ico", ".webp", ".avif", ".woff", ".woff2"}
)
PNG_SUFFIX = ".png"
SVG_SUFFIX = ".svg"
PDF_SUFFIX = ".pdf"
ALLOWED_EMAILS = frozenset({"help.omnicard.ai@mail.ru"})

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_TEXT_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt"})
PNG_LENGTH_SIZE = 4
PNG_TYPE_SIZE = 4
PNG_CHUNK_HEADER = PNG_LENGTH_SIZE + PNG_TYPE_SIZE
PNG_CRC_SIZE = 4
PNG_ITXT_FIELDS = 6
PNG_ITXT_COMPRESSED = b"\x01"

BASE64_ALIGN = 4
MAX_DATA_URI_PREFIX = 200
MIN_PAYLOAD_LENGTH = 8
MAX_PAYLOAD_LENGTH = 4000
MIN_BASE64_TOKEN_LENGTH = 16
MAX_BASE64_CANDIDATES = 200
MIN_PRINTABLE_RATIO = 0.9
REPLACEMENT_CHAR = "\ufffd"

BOMS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)

EMAIL_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
DATA_URI_RE = re.compile(
    rf"data:([^,\s]{{0,{MAX_DATA_URI_PREFIX}}}),"
    rf"([^\"')\s]{{{MIN_PAYLOAD_LENGTH},{MAX_PAYLOAD_LENGTH}}})"
)
BASE64_TOKEN_RE = re.compile(rf"[A-Za-z0-9+/=_-]{{{MIN_BASE64_TOKEN_LENGTH},}}")
SVG_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

# Обобщённые правила: безопасны для публикации, внутренних имён не содержат.
BASE_RULES: tuple[tuple[str, str], ...] = (
    # Приватные ключи и токены провайдеров.
    ("secret-private-key", r"-----begin [a-z ]*private key-----"),
    ("secret-supabase-token", r"sbp_[a-z0-9]{8,}"),
    ("secret-github-pat", r"ghp_[a-z0-9]{20,}"),
    ("secret-github-fine-grained", r"github_pat_[a-z0-9_]{20,}"),
    ("secret-github-oauth", r"gh[ousr]_[a-z0-9]{20,}"),
    ("secret-openai", r"sk-[a-z0-9]{16,}"),
    ("secret-aws-access-key", r"akia[0-9a-z]{16}"),
    ("secret-google-api-key", r"aiza[0-9a-z_-]{35}"),
    ("secret-jwt", r"eyj[a-z0-9_-]{20,}"),
    # Строки подключения и имена переменных окружения.
    ("secret-postgres-url", r"postgres(?:ql)?://"),
    ("secret-redis-url", r"redis://"),
    ("secret-env-database-url", r"database_url"),
    ("secret-env-jwt", r"jwt_secret"),
    ("secret-env-telegram", r"telegram_bot_token"),
    ("secret-env-openai", r"openai_api_key"),
    ("secret-env-openrouter", r"openrouter_api_key"),
    ("secret-env-yookassa", r"yookassa_"),
    ("secret-env-webhook", r"webhook_secret"),
    ("secret-service-role", r"service_role"),
    ("secret-supabase-env", r"supabase_"),
    ("secret-supabase-host", r"(?:[a-z0-9-]+\.)?supabase\.co"),
    # Хосты и адреса.
    ("host-ipv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    ("host-loopback", r"127\.0\.0\.1"),
    ("host-localhost-port", r"localhost:\d+"),
    ("host-staging", r"staging\."),
    (
        "host-internal-subdomain",
        r"(?:^|[^a-z0-9-])(?:admin|api|dev|test|internal)\.[a-z0-9-]+\.[a-z]{2,}",
    ),
    ("host-vercel", r"[a-z0-9-]+\.vercel\.app"),
    ("host-railway", r"[a-z0-9-]+\.railway\.app"),
    ("host-fly", r"[a-z0-9-]+\.fly\.dev"),
    ("host-onrender", r"[a-z0-9-]+\.onrender\.com"),
    ("host-ngrok", r"[a-z0-9-]+\.ngrok\.io"),
    ("host-trycloudflare", r"[a-z0-9-]+\.trycloudflare\.com"),
    ("host-sentry-dsn", r"https://[0-9a-f]{16,}@[a-z0-9.-]*sentry\.io"),
    # Внешние ресурсы.
    ("external-script", r"<script[^>]+src\s*=\s*[\"']?https?://"),
    (
        "external-stylesheet",
        r"<link[^>]+rel\s*=\s*[\"']?stylesheet[^>]*href\s*=\s*[\"']?https?://",
    ),
    ("external-import", r"@import\s+(?:url\()?[\"']?https?://"),
    ("protocol-relative-url", r"(?:href|src|action)\s*=\s*[\"']//"),
    ("protocol-relative-css", r"url\(\s*[\"']?//"),
    ("external-iframe", r"<iframe"),
    ("external-object", r"<object"),
    ("external-embed", r"<embed"),
    ("form-action", r"<form[^>]+action\s*="),
    # Активный контент.
    ("network-fetch", r"\bfetch\s*\("),
    ("network-xhr", r"xmlhttprequest"),
    ("network-beacon", r"sendbeacon"),
    ("network-websocket", r"websocket"),
    ("active-eval", r"\beval\s*\("),
    ("active-innerhtml", r"innerhtml"),
    ("active-document-write", r"document\.write"),
    ("active-js-uri", r"javascript:"),
    ("active-meta-refresh", r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh"),
    # CSS-инъекции.
    ("css-behavior", r"(?<![-\w])behavior\s*:"),
    ("css-expression", r"expression\s*\("),
    ("css-moz-binding", r"-moz-binding"),
    # Персональные данные.
    ("pii-user-id", r"\buser_id\b"),
    ("pii-telegram-id", r"\btelegram_id\b"),
    ("pii-chat-id", r"\bchat_id\b"),
    (
        "pii-username",
        (
            r"(?<![a-z0-9_])@(?!media|import|supports|font-face|keyframes|charset"
            r"|namespace|page|layer|container|property|scope|context|graph|type"
            r"|starting-style)[a-z][a-z0-9_]{4,31}\b"
        ),
    ),
    (
        "pii-phone",
        (
            r"(?<!\d)(?:\+7|8)[\s\-()]{0,2}\d{3}[\s\-()]{0,2}\d{3}"
            r"[\s\-()]{0,2}\d{2}[\s\-()]{0,2}\d{2}(?!\d)"
        ),
    ),
    ("pii-inn", r"\bинн\b"),
    ("pii-ogrn", r"\bогрн\b"),
    ("pii-kpp", r"\bкпп\b"),
)

# Правила, которые действуют только на собранном артефакте: в исходниках
# подстановка ещё не выполнена, поэтому литерал там ожидаем.
PUBLISHED_RULES: tuple[tuple[str, str], ...] = (
    ("placeholder-base-url", r"__base_url__"),
)

# Правила для SVG: применяются только к файлам `.svg`.
SVG_RULES: tuple[tuple[str, str], ...] = (
    ("svg-script", r"<script"),
    ("svg-event-handler", r"\son[a-z]+\s*="),
    ("svg-xlink-href", r"xlink:href"),
    ("svg-foreign-object", r"<foreignobject"),
)


def _compile(
    rules: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Компилирует набор правил один раз на импорте модуля."""
    return tuple((name, re.compile(pattern)) for name, pattern in rules)


BASE_COMPILED = _compile(BASE_RULES)
PUBLISHED_COMPILED = _compile(BASE_RULES + PUBLISHED_RULES)
SVG_COMPILED = _compile(SVG_RULES)


def _decode_bytes(raw: bytes) -> str:
    """Декодирует байты с учётом BOM (UTF-8/16/32), иначе UTF-8 с заменой."""
    for bom, encoding in BOMS:
        if raw.startswith(bom):
            return raw[len(bom) :].decode(encoding, errors="replace")
    return raw.decode("utf-8", errors="replace")


def _normalize(text: str) -> str:
    """Приводит текст к устойчивому виду: сущности, NFKC, нижний регистр."""
    return unicodedata.normalize("NFKC", html.unescape(text)).lower()


def _decode_base64(token: str) -> str:
    """Декодирует base64-токен, включая URL-safe алфавит; иначе пустая строка."""
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized + "=" * (-len(normalized) % BASE64_ALIGN)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (ValueError, TypeError):
        return ""
    return raw.decode("utf-8", errors="replace")


def _is_printable(text: str) -> bool:
    """Проверяет, что декодированный текст похож на печатный, а не на бинарь."""
    if not text or REPLACEMENT_CHAR in text:
        return False
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return printable / len(text) >= MIN_PRINTABLE_RATIO


def _decode_payloads(text: str) -> list[str]:
    """Достаёт полезные нагрузки: `data:`-URI и голые base64-токены.

    Вызывается до нормализации: base64 регистрозависим, поэтому `lower()` до
    декодирования превращает нагрузку в мусор. Поддерживаются стандартный и
    URL-safe алфавиты. Число base64-кандидатов на файл ограничено, чтобы
    проверка не замедляла CI.
    """
    payloads: list[str] = []
    for match in DATA_URI_RE.finditer(text):
        meta, payload = match.group(1), match.group(2)
        if "base64" in meta.lower():
            decoded = _decode_base64(payload)
            if decoded:
                payloads.append(decoded)
        else:
            payloads.append(unquote(payload))
    for index, match in enumerate(BASE64_TOKEN_RE.finditer(text)):
        if index >= MAX_BASE64_CANDIDATES:
            break
        decoded = _decode_base64(match.group(0))
        if _is_printable(decoded):
            payloads.append(decoded)
    return payloads


def _line_of(corpus: str, offset: int) -> int:
    """Возвращает номер строки (с единицы) по смещению в тексте."""
    return corpus.count("\n", 0, offset) + 1


def _scan_corpus(
    relative: str,
    corpus: str,
    compiled: tuple[tuple[str, re.Pattern[str]], ...],
    *,
    line_unknown: bool,
) -> list[str]:
    """Ищет правила в одном корпусе; печатает только путь, строку и правило."""
    findings: list[str] = []
    for name, pattern in compiled:
        for match in pattern.finditer(corpus):
            line = 0 if line_unknown else _line_of(corpus, match.start())
            findings.append(f"{relative}:{line}: {name}")
    for email in EMAIL_RE.findall(corpus):
        if email in ALLOWED_EMAILS:
            continue
        line = 0 if line_unknown else _line_of(corpus, corpus.find(email))
        findings.append(f"{relative}:{line}: email-not-allowed")
    return findings


def _scan_text(relative: str, text: str, *, published: bool) -> list[str]:
    """Проверяет текст целиком: payload, нормализация, склейка без переносов."""
    compiled = PUBLISHED_COMPILED if published else BASE_COMPILED
    findings: list[str] = []
    normalized = _normalize(text)
    findings.extend(_scan_corpus(relative, normalized, compiled, line_unknown=False))
    joined = normalized.replace("\r", "").replace("\n", "")
    if joined != normalized:
        findings.extend(_scan_corpus(relative, joined, compiled, line_unknown=True))
    for payload in _decode_payloads(text):
        findings.extend(
            _scan_corpus(relative, _normalize(payload), compiled, line_unknown=True)
        )
    return findings


def _inflate(data: bytes) -> str:
    """Распаковывает zlib-поток PNG; при ошибке возвращает пустую строку."""
    try:
        return zlib.decompress(data).decode("utf-8", errors="replace")
    except zlib.error:
        return ""


def _png_text_payload(chunk_type: bytes, data: bytes) -> str:
    """Извлекает текст из чанков `tEXt`, `zTXt` и `iTXt`."""
    if chunk_type == b"tEXt":
        _, _, text = data.partition(b"\x00")
        return text.decode("latin-1", errors="replace")
    if chunk_type == b"zTXt":
        _, _, rest = data.partition(b"\x00")
        _, _, compressed = rest.partition(b"\x00")
        return _inflate(compressed)
    fields = data.split(b"\x00", PNG_ITXT_FIELDS - 1)
    if len(fields) < PNG_ITXT_FIELDS:
        return ""
    if fields[1] == PNG_ITXT_COMPRESSED:
        return _inflate(fields[PNG_ITXT_FIELDS - 1])
    return fields[PNG_ITXT_FIELDS - 1].decode("utf-8", errors="replace")


def _scan_png(relative: str, path: Path, *, published: bool) -> list[str]:
    """Проверяет метаданные PNG: текстовые чанки `tEXt`, `iTXt`, `zTXt`."""
    try:
        raw = path.read_bytes()
    except OSError:
        return [f"{relative}:0: read-error"]
    if not raw.startswith(PNG_SIGNATURE):
        return [f"{relative}:0: png-signature"]
    findings: list[str] = []
    offset = len(PNG_SIGNATURE)
    while offset + PNG_CHUNK_HEADER <= len(raw):
        length = int.from_bytes(raw[offset : offset + PNG_LENGTH_SIZE], "big")
        chunk_type = raw[offset + PNG_LENGTH_SIZE : offset + PNG_CHUNK_HEADER]
        data_start = offset + PNG_CHUNK_HEADER
        data_end = data_start + length
        if data_end > len(raw):
            findings.append(f"{relative}:0: png-truncated")
            break
        if chunk_type in PNG_TEXT_CHUNKS:
            payload = _png_text_payload(chunk_type, raw[data_start:data_end])
            findings.extend(_scan_text(relative, payload, published=published))
        offset = data_end + PNG_CRC_SIZE
    return findings


def _scan_svg(relative: str, text: str, *, published: bool) -> list[str]:
    """Проверяет SVG: активные элементы и содержимое комментариев."""
    compiled = PUBLISHED_COMPILED if published else BASE_COMPILED
    normalized = _normalize(text)
    findings = _scan_corpus(relative, normalized, SVG_COMPILED, line_unknown=False)
    for match in SVG_COMMENT_RE.finditer(normalized):
        findings.extend(
            _scan_corpus(relative, match.group(1), compiled, line_unknown=True)
        )
    return findings


def _dedupe(findings: list[str]) -> list[str]:
    """Убирает повторы одного правила в одном файле, оставляя известную строку."""
    best: dict[tuple[str, str], tuple[int, str]] = {}
    for finding in findings:
        relative, _, rest = finding.partition(":")
        line_text, _, rule = rest.partition(":")
        line = int(line_text) if line_text.isdigit() else 0
        key = (relative, rule)
        previous = best.get(key)
        if previous is None or (previous[0] == 0 and line != 0):
            best[key] = (line, finding)
    return [item[1] for item in best.values()]


def _iter_files(root: Path) -> list[Path]:
    """Обходит каталог без перехода по симлинкам и без выхода за пределы `root`."""
    files: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(current) / name
            if path.is_symlink():
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root) or resolved == SELF:
                continue
            files.append(path)
    return files


def _scan_file(path: Path, root: Path, *, published: bool) -> list[str]:
    """Проверяет один файл по его типу."""
    relative = path.relative_to(root).as_posix()
    suffix = path.suffix.lower()
    if suffix == PDF_SUFFIX:
        return [f"{relative}:0: forbidden-pdf"]
    if suffix == PNG_SUFFIX:
        return _scan_png(relative, path, published=published)
    if suffix in BINARY_SUFFIXES:
        return []
    try:
        raw = path.read_bytes()
    except OSError:
        return [f"{relative}:0: read-error"]
    text = _decode_bytes(raw)
    findings = _scan_text(relative, text, published=published)
    if suffix == SVG_SUFFIX:
        findings.extend(_scan_svg(relative, text, published=published))
    return findings


def main(argv: list[str] | None = None) -> int:
    """Запускает проверку и возвращает код выхода: 0 — чисто, 1 — есть находки."""
    arguments = sys.argv[1:] if argv is None else argv
    root = Path(arguments[0]).resolve() if arguments else ROOT
    if not root.is_dir():
        print(f"guard: каталог не найден — {root}", file=sys.stderr)
        return 1
    published = root.name == PUBLISHED_DIR_NAME
    files = _iter_files(root)
    findings: list[str] = []
    for path in files:
        findings.extend(_scan_file(path, root, published=published))
    unique = _dedupe(findings)
    if unique:
        print(f"guard: найдено {len(unique)} нарушений deny-list", file=sys.stderr)
        for finding in unique:
            print(f"  {finding}", file=sys.stderr)
        return 1
    print(f"guard: OK, проверено файлов — {len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
