from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # PostgreSQL (required; must be set via .env or environment)
    database_url: str = ""

    @model_validator(mode="after")
    def _require_database_url(self) -> "Settings":
        if not self.database_url.strip():
            raise ValueError(
                "DATABASE_URL is required (e.g. postgresql://user:password@localhost:5432/finguard). "
                "Set it in .env or your environment."
            )
        return self

    # Qdrant
    qdrant_url: str = "http://localhost:6333"
    qdrant_collection: str = "finguard_policies"

    # LLM (OpenAI-compatible)
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"

    # Local FastEmbed models
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    reranker_model: str = "Xenova/ms-marco-MiniLM-L-6-v2"


settings = Settings()
