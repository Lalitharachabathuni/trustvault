import os

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import create_engine, pool

from trustvault.config import database_url
from trustvault.models import Base

load_dotenv()
url = database_url(os.environ["MIGRATION_DATABASE_URL"])

if context.is_offline_mode():
    context.configure(url=url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()
