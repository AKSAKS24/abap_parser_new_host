from typing import List

from fastapi import FastAPI

from app.models import ParseRequest, ParseResponseItem
from app.parser import ABAPBlockParser


app = FastAPI(
    title="ABAP Parser API",
    version="1.0.0",
    description="ABAP source parser with stable non-overlapping output.",
)

parser = ABAPBlockParser()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/parse_abap", response_model=List[ParseResponseItem])
def parse_abap(payload: ParseRequest) -> List[ParseResponseItem]:
    result = parser.parse(
        pgm_name=payload.pgm_name,
        inc_name=payload.inc_name,
        code=payload.code,
    )
    return [ParseResponseItem(**item) for item in result]