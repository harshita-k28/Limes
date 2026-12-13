"""Tool definitions and the model's requests to call them.

The model may *ask* for a tool. Whether the call happens is decided by
the firewall's toolauth layer, using the guards declared here.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    create_model,
    model_validator,
)

_ARG_TYPES: dict[str, type] = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
}


class Effect(StrEnum):
    READ = "read"
    WRITE = "write"
    SEND = "send"
    EXECUTE = "execute"
    PAYMENT = "payment"
    DELETE = "delete"


class Guard(StrEnum):
    NO_UNTRUSTED_INFLUENCE = "no_untrusted_influence"
    USER_CONFIRMED = "user_confirmed"
    ARGS_ALLOWLISTED = "args_allowlisted"


class Tool(BaseModel):
    """A tool the application exposes.

    ``arg_schema`` is a pydantic model the arguments must validate
    against. From YAML, ``arg_types`` ({"to": "str"}) builds one.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    name: str
    effect: Effect
    guards: frozenset[Guard] = frozenset()
    permitted_args: frozenset[str] = frozenset()
    required_args: frozenset[str] = frozenset()
    arg_types: dict[str, str] = Field(default_factory=dict)
    arg_schema: type[BaseModel] | None = None

    @model_validator(mode="after")
    def _check(self) -> Tool:
        missing = self.required_args - self.permitted_args
        if Guard.ARGS_ALLOWLISTED in self.guards and missing:
            raise ValueError(f"required args not in permitted_args: {sorted(missing)}")
        if self.arg_types and self.arg_schema is None:
            fields: dict[str, Any] = {}
            for arg, type_name in self.arg_types.items():
                if type_name not in _ARG_TYPES:
                    raise ValueError(f"unknown arg type {type_name!r}")
                py_type = _ARG_TYPES[type_name]
                if arg in self.required_args:
                    fields[arg] = (py_type, ...)
                else:
                    fields[arg] = (py_type | None, None)
            schema = create_model(
                f"{self.name}_args",
                __config__=ConfigDict(strict=True, extra="ignore"),
                **fields,
            )
            object.__setattr__(self, "arg_schema", schema)
        return self


class ToolCallRequest(BaseModel):
    """What the model asked for. It carries no authority of its own."""

    model_config = ConfigDict(frozen=True)

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class AgentReply(BaseModel):
    model_config = ConfigDict(frozen=True)

    text: str = ""
    tool_calls: tuple[ToolCallRequest, ...] = ()
