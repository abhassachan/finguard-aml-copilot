from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # PostgreSQL
    database_url: str = "postgresql://finguard:finguard_secret@localhost:5432/finguard"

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

    # Per-officer API keys for POST /cases/{case_id}/decide (comma-separated token=officer_id)
    officer_api_keys: str = ""


settings = Settings()
