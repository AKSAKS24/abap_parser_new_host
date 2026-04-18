from pydantic import BaseModel, Field
from typing import List


class ParseRequest(BaseModel):
    pgm_name: str = Field(..., description="ABAP program or object name")
    inc_name: str = Field(..., description="ABAP include/source unit name")
    code: str = Field(..., description="Raw ABAP source code")


class ParseBlock(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: str
    start_line: int
    end_line: int
    code: str


class HealthResponse(BaseModel):
    status: str


ParseResponse = List[ParseBlock]
