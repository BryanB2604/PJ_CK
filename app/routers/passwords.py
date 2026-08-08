from fastapi import APIRouter, HTTPException, UploadFile, File, Form

from app.models.schemas import (
    GenerateRequest, GenerateResponse,
    AnalyzeRequest, AnalyzeResponse,
    FileAnalyzeResponse, SuggestFromFileResponse,
)
from app.services.generator import generate_passwords, PasswordGenerationError
from app.services.analyzer import analyze_password
from app.services.file_processor import (
    extract_text, extract_tokens, find_matches_in_password, suggest_passwords_from_tokens,
    DEFAULT_MIN_LENGTH, DEFAULT_MAX_LENGTH,
)

router = APIRouter(prefix="/api/passwords", tags=["passwords"])

MAX_FILE_SIZE_MB = 5


@router.post("/generate", response_model=GenerateResponse)
def generate(req: GenerateRequest):
    try:
        passwords = generate_passwords(
            length=req.length,
            use_upper=req.use_upper,
            use_lower=req.use_lower,
            use_digits=req.use_digits,
            use_symbols=req.use_symbols,
            avoid_ambiguous=req.avoid_ambiguous,
            pronounceable=req.pronounceable,
            amount=req.amount,
        )
    except PasswordGenerationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return GenerateResponse(passwords=passwords)


@router.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest):
    result = analyze_password(req.password)
    return AnalyzeResponse(**result)


@router.post("/analyze-with-file", response_model=FileAnalyzeResponse)
async def analyze_with_file(password: str = Form(...), file: UploadFile = File(...)):
    contents = await file.read()
    if len(contents) > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=400, detail=f"El archivo supera los {MAX_FILE_SIZE_MB}MB.")

    try:
        text = extract_text(file.filename, contents)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    tokens = extract_tokens(text)
    matches = find_matches_in_password(password, tokens)

    base_analysis = analyze_password(password)

    warnings = list(base_analysis["warnings"])
    suggestions = list(base_analysis["suggestions"])
    if matches:
        warnings.insert(
            0,
            f"Tu contraseña contiene {len(matches)} palabra(s) que aparecen en el documento "
            f"que subiste: {', '.join(matches[:5])}. Esto la hace fácil de adivinar para alguien "
            "que tenga acceso a ese documento o te conozca."
        )
        suggestions.insert(0, "Evita usar nombres, fechas o palabras de tus propios documentos personales.")

    return FileAnalyzeResponse(
        password_length=base_analysis["password_length"],
        entropy_bits=base_analysis["entropy_bits"],
        score=base_analysis["score"],
        score_label=base_analysis["score_label"],
        found_in_document=bool(matches),
        matched_tokens=matches,
        document_tokens_extracted=len(tokens),
        warnings=warnings,
        suggestions=suggestions,
        crack_time_estimates=base_analysis["crack_time_estimates"],
    )


@router.post("/suggest-from-file", response_model=SuggestFromFileResponse)
async def suggest_from_file(
    amount: int = Form(5),
    min_length: int = Form(DEFAULT_MIN_LENGTH),
    max_length: int = Form(DEFAULT_MAX_LENGTH),
    file: UploadFile = File(...),
):
    contents = await file.read()
    if len(contents) > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=400, detail=f"El archivo supera los {MAX_FILE_SIZE_MB}MB.")

    if min_length > max_length:
        raise HTTPException(status_code=400, detail="min_length no puede ser mayor que max_length.")

    try:
        text = extract_text(file.filename, contents)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    tokens = extract_tokens(text)
    if len(tokens) < 2:
        raise HTTPException(
            status_code=400,
            detail="El documento no tiene suficiente contenido de texto para generar sugerencias."
        )

    passwords, used_tokens = suggest_passwords_from_tokens(
        tokens, amount=amount, min_length=min_length, max_length=max_length
    )
    return SuggestFromFileResponse(
        passwords=passwords,
        source_tokens_used=used_tokens,
        min_length_applied=min_length,
        max_length_applied=max_length,
    )
