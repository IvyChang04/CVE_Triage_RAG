"""MongoDB Atlas client and collection handles."""
from __future__ import annotations

from functools import lru_cache

from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.database import Database

from app import config


@lru_cache(maxsize=1)
def get_client() -> MongoClient:
    if not config.MONGODB_URI:
        raise RuntimeError("MONGODB_URI is not set. Add it to your .env file.")
    return MongoClient(config.MONGODB_URI)


def get_db() -> Database:
    return get_client()[config.MONGODB_DB]


def docs() -> Collection:
    """The single collection holding both cve and technique documents."""
    return get_db()[config.DOCS_COLLECTION]


def sync_state() -> Collection:
    return get_db()[config.SYNC_STATE_COLLECTION]
