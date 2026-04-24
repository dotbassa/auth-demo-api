from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    db_url: str
    jwt_secret_key: str
    access_token_expire_minutes: int = 10
    algorithm: str = "HS256"

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
    }


settings = Settings()
