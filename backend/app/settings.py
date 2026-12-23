"""Validated configuration from environment variables. See .env.example for every setting.

Secrets are never read from plain environment variables. The database password comes from a
file (DB_PASSWORD_FILE), which on EC2 is a root-written, read-only tmpfs file.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from .scanner.authentication import Authenticator
from .scanner.rules import DEFAULT_CONFIG, Limits, RuleConfig

CsvList = Annotated[tuple[str, ...], NoDecode]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    # --- Scanner ---
    max_upload_bytes: int = Field(2 * 1024 * 1024, ge=1024, le=10 * 1024 * 1024)
    trusted_domains: CsvList = DEFAULT_CONFIG.trusted_domains
    unusual_hosts: CsvList = DEFAULT_CONFIG.unusual_hosts
    reply_to_allowlist: CsvList = DEFAULT_CONFIG.reply_to_allowlist
    trusted_senders: CsvList = DEFAULT_CONFIG.trusted_senders
    trusted_authserv_ids: CsvList = DEFAULT_CONFIG.trusted_authserv_ids

    # --- Sender authentication (DKIM). 'dns' fetches signing keys with one bounded DNS query per
    # signature; 'off' keeps scans fully offline. Compose and AWS set 'dns'. ---
    sender_auth: Literal["off", "dns"] = "off"
    sender_auth_budget_s: float = Field(2.0, gt=0, le=10)
    # Synthetic test keys for the reserved-domain samples. Local only; never set on AWS.
    dkim_test_keys_file: Path | None = None

    # --- Reputation (off by default; see docs/detection.md before enabling) ---
    reputation_mode: Literal["off", "fake", "virustotal"] = "off"
    reputation_approved_hosts: CsvList = ()
    reputation_allow_hashes: bool = False
    virustotal_api_key_file: Path | None = None

    # --- Database ---
    db_host: str | None = None  # unset = history disabled (CLI-only use)
    db_port: int = 5432
    db_name: str = "phishing"
    db_user: str = "phishing_app"
    db_password_file: Path | None = None
    db_sslmode: Literal["disable", "prefer", "require", "verify-ca", "verify-full"] = "prefer"
    db_sslrootcert: Path | None = None
    db_pool_min: int = Field(1, ge=0, le=4)
    db_pool_max: int = Field(4, ge=1, le=10)
    db_connect_timeout_s: int = Field(3, ge=1, le=30)
    db_statement_timeout_ms: int = Field(2000, ge=100, le=30000)
    db_pool_timeout_s: float = Field(2.0, gt=0, le=30)

    # --- Identity for logs and the demo header ---
    node_id: str = "local"
    release: str = "dev"
    demo_node_header: bool = True
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    static_dir: Path | None = None

    @field_validator(
        "trusted_domains",
        "unusual_hosts",
        "reply_to_allowlist",
        "trusted_senders",
        "trusted_authserv_ids",
        "reputation_approved_hosts",
        mode="before",
    )
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(item.strip().lower() for item in value.split(",") if item.strip())
        return value

    @field_validator("node_id", "release")
    @classmethod
    def _short_label(cls, value: str) -> str:
        cleaned = "".join(ch for ch in value if ch.isalnum() or ch in "-_.:")[:64]
        return cleaned or "unknown"

    def rule_config(self) -> RuleConfig:
        return RuleConfig(
            trusted_domains=self.trusted_domains,
            unusual_hosts=self.unusual_hosts,
            reply_to_allowlist=self.reply_to_allowlist,
            trusted_senders=self.trusted_senders,
            trusted_authserv_ids=self.trusted_authserv_ids,
            limits=Limits(max_bytes=self.max_upload_bytes),
        )

    def authenticator(self) -> Authenticator | None:
        return Authenticator.from_settings(self.sender_auth, self.dkim_test_keys_file, self.sender_auth_budget_s)

    def read_secret_file(self, path: Path | None) -> str:
        if path is None:
            return ""
        return path.read_text(encoding="utf-8").strip()

    @property
    def history_enabled(self) -> bool:
        return bool(self.db_host)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
