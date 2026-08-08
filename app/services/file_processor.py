"""
Servicio de procesamiento de archivos de referencia.

Idea: el usuario sube un documento (ej: un CV, una biografía, notas
personales) y el sistema extrae "tokens" (palabras, fechas, nombres
propios) de ese texto. Esos tokens se usan para:

  a) Comprobar si una contraseña propia coincide con datos fácilmente
     deducibles a partir de ese documento (simula lo primero que
     probaría alguien que te conoce o encontró tus datos).
  b) Sugerir contraseñas MÁS SEGURAS que combinen esas palabras con
     transformaciones (mayúsculas, números, símbolos) — no contraseñas
     débiles basadas en datos obvios.

Nunca se usa esto para atacar cuentas de terceros: es un análisis
sobre el propio archivo/contraseña que aporta el usuario.
"""
import io
import re
import secrets
import string
from typing import BinaryIO

from docx import Document
from pypdf import PdfReader

STOPWORDS_ES = {
    "de", "la", "que", "el", "en", "y", "a", "los", "del", "se", "las",
    "por", "un", "para", "con", "no", "una", "su", "al", "lo", "como",
    "más", "pero", "sus", "le", "ya", "o", "este", "sí", "porque", "esta",
    "entre", "cuando", "muy", "sin", "sobre", "también", "me", "hasta",
    "hay", "donde", "quien", "desde", "todo", "nos", "durante", "todos",
    "uno", "les", "ni", "contra", "otros", "ese", "eso", "ante", "ellos",
    "e", "esto", "mí", "antes", "algunos", "qué", "unos", "yo", "otro",
    "otras", "otra", "él", "tanto", "esa", "estos", "mucho", "quienes",
    "nada", "muchos", "cual", "poco", "ella", "estar", "estas", "algunas",
    "algo", "nosotros",
}

MIN_TOKEN_LEN = 3
MAX_TOKENS_RETURNED = 500


def extract_text(filename: str, file_bytes: bytes) -> str:
    lower_name = filename.lower()

    if lower_name.endswith(".txt"):
        return file_bytes.decode("utf-8", errors="ignore")

    if lower_name.endswith(".docx"):
        doc = Document(io.BytesIO(file_bytes))
        return "\n".join(p.text for p in doc.paragraphs)

    if lower_name.endswith(".pdf"):
        reader = PdfReader(io.BytesIO(file_bytes))
        return "\n".join((page.extract_text() or "") for page in reader.pages)

    raise ValueError("Formato no soportado. Usa .txt, .docx o .pdf")


def extract_tokens(text: str) -> list[str]:
    """Extrae palabras y números relevantes (nombres, fechas, términos)
    ignorando conectores comunes."""
    raw_tokens = re.findall(r"[A-Za-zÁÉÍÓÚÑáéíóúñ0-9]+", text)

    tokens = []
    seen = set()
    for tok in raw_tokens:
        low = tok.lower()
        if len(tok) < MIN_TOKEN_LEN:
            continue
        if low in STOPWORDS_ES:
            continue
        if low in seen:
            continue
        seen.add(low)
        tokens.append(tok)
        if len(tokens) >= MAX_TOKENS_RETURNED:
            break

    return tokens


def find_matches_in_password(password: str, tokens: list[str]) -> list[str]:
    """Revisa si algún token del documento aparece dentro de la contraseña
    (comparación case-insensitive, substring)."""
    low_password = password.lower()
    matches = []
    for tok in tokens:
        if len(tok) >= MIN_TOKEN_LEN and tok.lower() in low_password:
            matches.append(tok)
    return matches


MIN_ALLOWED_LENGTH = 8
MAX_ALLOWED_LENGTH = 64
DEFAULT_MIN_LENGTH = 14
DEFAULT_MAX_LENGTH = 22

_SYMBOLS = "!@#$%&*-_+"


def _pad_to_min_length(chars: list[str], min_length: int) -> list[str]:
    """Si la combinación de palabras quedó corta, rellena con caracteres
    aleatorios (letras/dígitos/símbolos) hasta cumplir la longitud mínima,
    en vez de dejar una contraseña débil por ser demasiado corta."""
    pool = string.ascii_letters + string.digits + _SYMBOLS
    while len(chars) < min_length:
        chars.insert(secrets.randbelow(len(chars) + 1), secrets.choice(pool))
    return chars


def _trim_to_max_length(word1: str, word2: str, number: str, symbol: str, max_length: int) -> str:
    """Si la combinación es más larga que el máximo permitido, recorta
    las palabras (nunca el número ni el símbolo, que aportan la mayor
    variedad de charset) empezando por la más larga, en vez de cortar
    el resultado final a lo bruto y perder el símbolo o el dígito."""
    fixed_len = len(number) + len(symbol)
    budget = max(4, max_length - fixed_len)  # al menos 4 caracteres para las 2 palabras

    w1, w2 = word1, word2
    while len(w1) + len(w2) > budget:
        if len(w1) >= len(w2) and len(w1) > 2:
            w1 = w1[:-1]
        elif len(w2) > 2:
            w2 = w2[:-1]
        else:
            break

    parts = [w1, w2, number, symbol]
    for i in range(len(parts) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        parts[i], parts[j] = parts[j], parts[i]
    return "".join(parts)


def suggest_passwords_from_tokens(
    tokens: list[str],
    amount: int = 5,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_length: int = DEFAULT_MAX_LENGTH,
) -> tuple[list[str], list[str]]:
    """Genera sugerencias de contraseñas MÁS SEGURAS combinando 2 tokens
    del documento + número + símbolo, con mayúsculas/minúsculas mezcladas,
    respetando una longitud mínima y máxima estrictas (nunca se entrega
    una contraseña más corta que min_length ni más larga que max_length)."""
    min_length = max(MIN_ALLOWED_LENGTH, min(min_length, MAX_ALLOWED_LENGTH))
    max_length = max(min_length, min(max_length, MAX_ALLOWED_LENGTH))

    usable = [t for t in tokens if t.isalpha() and len(t) >= 3]
    if len(usable) < 2:
        return [], []

    suggestions = []
    used_tokens = set()

    for _ in range(amount):
        if len(usable) < 2:
            break
        w1, w2 = secrets.choice(usable), secrets.choice(usable)
        while w2 == w1 and len(usable) > 1:
            w2 = secrets.choice(usable)

        # Garantiza mayúscula Y minúscula presentes en el resultado
        w1 = w1.lower()
        w2 = w2.capitalize()

        number = "".join(secrets.choice(string.digits) for _ in range(2))
        symbol = secrets.choice(_SYMBOLS)

        password = _trim_to_max_length(w1, w2, number, symbol, max_length)

        if len(password) < min_length:
            password = "".join(_pad_to_min_length(list(password), min_length))

        suggestions.append(password)
        used_tokens.update([w1, w2])

    return suggestions, list(used_tokens)
