from fastapi import FastAPI

from .models import HealthResponse, ParseRequest, ParseResponse
from .parser import ABAPParser

app = FastAPI(title="ABAP Parser API", version="1.0.0")
parser = ABAPParser()


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@app.post("/parse_abap", response_model=ParseResponse)
def parse_abap(payload: ParseRequest):
    return parser.parse(
        pgm_name=payload.pgm_name,
        inc_name=payload.inc_name,
        code=payload.code,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
