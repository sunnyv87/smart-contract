"""Configuration management for the Smart Contract Auditor."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Anthropic
    anthropic_api_key: str = ""
    ai_model: str = "claude-opus-4-6"
    ai_max_tokens: int = 8192

    # App
    app_env: str = "development"
    app_debug: bool = False
    app_host: str = "0.0.0.0"
    app_port: int = 8000

    # RPC Endpoints
    eth_rpc_url: str = "https://eth-mainnet.g.alchemy.com/v2/demo"
    bnb_rpc_url: str = "https://bsc-dataseed.binance.org/"
    polygon_rpc_url: str = "https://polygon-rpc.com"
    arbitrum_rpc_url: str = "https://arb1.arbitrum.io/rpc"
    optimism_rpc_url: str = "https://mainnet.optimism.io"
    avalanche_rpc_url: str = "https://api.avax.network/ext/bc/C/rpc"

    # GitHub
    github_token: str = ""

    # Reports
    report_output_dir: str = "./reports"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
