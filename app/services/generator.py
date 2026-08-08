"""
Servicio de generación de contraseñas.

Usa `secrets` (no `random`) porque es criptográficamente seguro:
es la diferencia entre una contraseña generada de forma predecible
y una que realmente resiste ataques.
"""
import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"

AMBIGUOUS = set("0O1lI|")

# Sílabas simples para el modo "pronunciable" (más fácil de recordar,
# pero igual reforzado con números/símbolos para no perder demasiada entropía)
_CONSONANTS = "bcdfghjklmnpqrstvwxyz"
_VOWELS = "aeiou"


class PasswordGenerationError(Exception):
    pass


def _build_charset(use_upper: bool, use_lower: bool, use_digits: bool,
                    use_symbols: bool, avoid_ambiguous: bool) -> str:
    charset = ""
    if use_lower:
        charset += LOWER
    if use_upper:
        charset += UPPER
    if use_digits:
        charset += DIGITS
    if use_symbols:
        charset += SYMBOLS

    if not charset:
        raise PasswordGenerationError(
            "Debes habilitar al menos un tipo de carácter (mayúsculas, minúsculas, números o símbolos)."
        )

    if avoid_ambiguous:
        charset = "".join(c for c in charset if c not in AMBIGUOUS)

    return charset


def generate_random_password(length: int, use_upper: bool, use_lower: bool,
                              use_digits: bool, use_symbols: bool,
                              avoid_ambiguous: bool) -> str:
    """Genera una contraseña aleatoria uniforme, garantizando al menos
    un carácter de cada categoría habilitada (para que no dependa solo
    del azar tener, por ejemplo, cero símbolos)."""
    charset = _build_charset(use_upper, use_lower, use_digits, use_symbols, avoid_ambiguous)

    categories = []
    if use_lower:
        categories.append([c for c in LOWER if not avoid_ambiguous or c not in AMBIGUOUS])
    if use_upper:
        categories.append([c for c in UPPER if not avoid_ambiguous or c not in AMBIGUOUS])
    if use_digits:
        categories.append([c for c in DIGITS if not avoid_ambiguous or c not in AMBIGUOUS])
    if use_symbols:
        categories.append([c for c in SYMBOLS if not avoid_ambiguous or c not in AMBIGUOUS])

    if length < len(categories):
        raise PasswordGenerationError(
            f"La longitud ({length}) es menor que la cantidad de tipos de carácter obligatorios ({len(categories)})."
        )

    # 1 carácter garantizado por categoría
    password_chars = [secrets.choice(cat) for cat in categories]
    # el resto, aleatorio del charset completo
    password_chars += [secrets.choice(charset) for _ in range(length - len(categories))]

    # Mezclar con secrets (Fisher-Yates) para no dejar los caracteres
    # "garantizados" siempre al principio
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


def generate_pronounceable_password(length: int, use_symbols: bool, use_digits: bool) -> str:
    """Genera algo tipo 'Xelona47!' — alterna consonante/vocal para que
    sea pronunciable y más fácil de memorizar, y le agrega números/símbolo
    al final para no sacrificar toda la entropía."""
    core_len = max(4, length - (2 if use_digits else 0) - (1 if use_symbols else 0))

    core = []
    for i in range(core_len):
        pool = _CONSONANTS if i % 2 == 0 else _VOWELS
        core.append(secrets.choice(pool))

    core[0] = core[0].upper()
    password = "".join(core)

    if use_digits:
        password += f"{secrets.randbelow(90) + 10}"  # 2 dígitos, 10-99
    if use_symbols:
        password += secrets.choice(SYMBOLS)

    return password


def generate_passwords(length: int, use_upper: bool, use_lower: bool, use_digits: bool,
                        use_symbols: bool, avoid_ambiguous: bool, pronounceable: bool,
                        amount: int) -> list[str]:
    result = []
    for _ in range(amount):
        if pronounceable:
            result.append(generate_pronounceable_password(length, use_symbols, use_digits))
        else:
            result.append(generate_random_password(
                length, use_upper, use_lower, use_digits, use_symbols, avoid_ambiguous
            ))
    return result
