"""
Servicio de análisis de fortaleza de contraseñas.

Enfoque:
1. Entropía teórica = length * log2(tamaño_del_alfabeto_usado)
2. Detección de patrones débiles que REDUCEN la entropía real
   (fechas, secuencias, repeticiones, palabras de diccionario comunes)
3. Estimación de tiempo de crackeo contra distintos escenarios de ataque
   realistas (basados en órdenes de magnitud públicamente conocidos,
   no en técnicas de ataque específicas).
"""
import math
import re
from app.models.schemas import CrackTimeEstimate

# Escenarios de velocidad de intento (guesses/segundo). Son órdenes de
# magnitud ampliamente publicados en literatura de seguridad, no una
# guía de cómo montar un ataque.
ATTACK_SCENARIOS = {
    "Login online con límite de intentos": 1 / 30,       # 1 intento cada 30s (bloqueo/captcha)
    "Login online sin límite de intentos": 10,
    "Hash lento offline (bcrypt/argon2)": 1_000,
    "Hash rápido offline (MD5/SHA1, GPU)": 10_000_000_000,
}

COMMON_WEAK_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "abc123", "111111",
    "123123", "letmein", "iloveyou", "admin", "welcome", "monkey",
    "contraseña", "clave123", "password1",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def _charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        size += 33  # aprox. símbolos imprimibles comunes
    return size or 1


def calculate_entropy(password: str) -> float:
    charset = _charset_size(password)
    return round(len(password) * math.log2(charset), 2)


def _detect_patterns(password: str) -> list[str]:
    warnings = []
    lower = password.lower()

    if lower in COMMON_WEAK_PASSWORDS:
        warnings.append("Es una de las contraseñas más comunes del mundo — se prueba en segundos.")

    if re.fullmatch(r"\d+", password):
        warnings.append("Está compuesta solo por números.")

    if re.search(r"(.)\1{2,}", password):
        warnings.append("Contiene un carácter repetido 3+ veces seguidas (ej: 'aaa').")

    # Secuencias tipo 1234, abcd
    for i in range(len(lower) - 2):
        chunk = lower[i:i + 3]
        if len(chunk) == 3 and (
            (chunk.isdigit() and int(chunk[1]) == int(chunk[0]) + 1 and int(chunk[2]) == int(chunk[1]) + 1)
            or (chunk.isalpha() and ord(chunk[1]) == ord(chunk[0]) + 1 and ord(chunk[2]) == ord(chunk[1]) + 1)
        ):
            warnings.append("Contiene una secuencia obvia (ej: '123', 'abc').")
            break

    # Patrones de teclado
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 2):
            if row[i:i + 3] in lower:
                warnings.append("Contiene un patrón de teclado (ej: 'qwe', 'asd').")
                break

    # Fechas tipo 19xx/20xx
    if re.search(r"(19|20)\d{2}", password):
        warnings.append("Contiene lo que parece ser un año — fácil de asociar a ti (nacimiento, aniversario).")

    if len(password) < 8:
        warnings.append("Es muy corta (menos de 8 caracteres).")

    return warnings


def _score_from_entropy(entropy: float, warning_count: int) -> tuple[int, str]:
    # Penaliza la entropía "teórica" según patrones detectados
    effective = entropy - (warning_count * 8)

    if effective < 28:
        return 0, "Muy débil"
    elif effective < 40:
        return 1, "Débil"
    elif effective < 60:
        return 2, "Aceptable"
    elif effective < 80:
        return 3, "Fuerte"
    else:
        return 4, "Muy fuerte"


def _human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantáneo"
    units = [
        ("siglos", 60 * 60 * 24 * 365 * 100),
        ("años", 60 * 60 * 24 * 365),
        ("días", 60 * 60 * 24),
        ("horas", 60 * 60),
        ("minutos", 60),
        ("segundos", 1),
    ]
    for name, unit_seconds in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value > 1e6:
                return f"más de un millón de {name}"
            return f"~{value:,.1f} {name}"
    return "instantáneo"


def estimate_crack_times(password: str) -> list[CrackTimeEstimate]:
    charset = _charset_size(password)
    combinations = charset ** len(password)
    # Se asume que en promedio se prueba la mitad del espacio de búsqueda
    avg_guesses = combinations / 2

    estimates = []
    for scenario, rate in ATTACK_SCENARIOS.items():
        seconds = avg_guesses / rate
        estimates.append(CrackTimeEstimate(
            scenario=scenario,
            guesses_per_second=rate,
            estimated_time_human=_human_time(seconds),
            estimated_seconds=seconds,
        ))
    return estimates


def _suggestions_from_warnings(warnings: list[str], password: str) -> list[str]:
    suggestions = []
    if len(password) < 12:
        suggestions.append("Usa al menos 12-16 caracteres; la longitud pesa más que la complejidad.")
    if not re.search(r"[^a-zA-Z0-9]", password):
        suggestions.append("Agrega símbolos (!@#$...) para ampliar el conjunto de caracteres.")
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        suggestions.append("Combina mayúsculas y minúsculas.")
    if warnings:
        suggestions.append("Evita patrones reconocibles (fechas, secuencias, palabras comunes).")
    suggestions.append("Considera usar una frase-contraseña larga y aleatoria (varias palabras sin relación).")
    return suggestions


def analyze_password(password: str) -> dict:
    entropy = calculate_entropy(password)
    warnings = _detect_patterns(password)
    score, label = _score_from_entropy(entropy, len(warnings))
    crack_times = estimate_crack_times(password)
    suggestions = _suggestions_from_warnings(warnings, password)

    return {
        "password_length": len(password),
        "charset_size": _charset_size(password),
        "entropy_bits": entropy,
        "score": score,
        "score_label": label,
        "warnings": warnings,
        "suggestions": suggestions,
        "crack_time_estimates": crack_times,
    }
