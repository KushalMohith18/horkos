"""Record writer service: copies the Redis event stream into PostgreSQL and the audit log into a copy file.

Run: python -m writer. Several copies may run; only one holds the lock and writes (see admin/store.py lead).
"""
