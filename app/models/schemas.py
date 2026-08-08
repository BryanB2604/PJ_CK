"""
Esquemas Pydantic: definen la forma de los datos que entran y salen de la API.
"""
from pydantic import BaseModel, Field
from typing import List, Optional


# ---------- Generación ----------

class GenerateRequest(BaseModel):
    length: int = Field(16, ge=4, le=128, description="Longitud de la contraseña")
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    avoid_ambiguous: bool = False  # excluye caracteres como 0/O, 1/l/I
    pronounceable: bool = False    # genera algo tipo "silabas + numero + simbolo"
    amount: int = Field(1, ge=1, le=20, description="Cuántas contraseñas generar")


class GenerateResponse(BaseModel):
    passwords: List[str]


# ---------- Análisis de fortaleza ----------

class AnalyzeRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class CrackTimeEstimate(BaseModel):
    scenario: str
    guesses_per_second: float
    estimated_time_human: str
    estimated_seconds: float


class AnalyzeResponse(BaseModel):
    password_length: int
    charset_size: int
    entropy_bits: float
    score: int                 # 0 a 4 (muy débil -> muy fuerte)
    score_label: str
    warnings: List[str]
    suggestions: List[str]
    crack_time_estimates: List[CrackTimeEstimate]


# ---------- Análisis con archivo de referencia ----------

class FileAnalyzeResponse(BaseModel):
    password_length: int
    entropy_bits: float
    score: int
    score_label: str
    found_in_document: bool
    matched_tokens: List[str]
    document_tokens_extracted: int
    warnings: List[str]
    suggestions: List[str]
    crack_time_estimates: List[CrackTimeEstimate]


class SuggestFromFileResponse(BaseModel):
    passwords: List[str]
    source_tokens_used: List[str]
    min_length_applied: int
    max_length_applied: int
