from pydantic import BaseModel, Field


class ParseRequest(BaseModel):
    pgm_name: str = Field(..., description="Program/object name")
    inc_name: str = Field(..., description="Include/source unit name")
    code: str = Field(..., description="Full ABAP source code")


class ParseResponseItem(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: str
    start_line: int
    end_line: int
    code: str