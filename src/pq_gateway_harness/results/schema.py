"""Manifest schema loading and validation."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import jsonschema


@lru_cache(maxsize=1)
def load_schema() -> dict[str, Any]:
    text = resources.files("pq_gateway_harness.results").joinpath("manifest.schema.json").read_text("utf-8")
    schema: dict[str, Any] = json.loads(text)
    return schema


@lru_cache(maxsize=1)
def load_coverage_schema() -> dict[str, Any]:
    text = resources.files("pq_gateway_harness.results").joinpath("coverage.schema.json").read_text("utf-8")
    schema: dict[str, Any] = json.loads(text)
    return schema


def load_policies_schema() -> dict[str, Any]:
    text = resources.files("pq_gateway_harness.results").joinpath("policies.schema.json").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def validate_policies(doc: dict[str, Any]) -> None:
    """Raise jsonschema.ValidationError if the policy-results document does not match its schema."""
    jsonschema.validate(doc, load_policies_schema())


def validate_coverage(doc: dict[str, Any]) -> None:
    """Raise jsonschema.ValidationError if the coverage document does not match its schema."""
    jsonschema.validate(doc, load_coverage_schema())


def validate_manifest(doc: dict[str, Any]) -> None:
    """Raise jsonschema.ValidationError if the manifest does not match the published schema."""
    jsonschema.validate(doc, load_schema())
