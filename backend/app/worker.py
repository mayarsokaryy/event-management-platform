"""Simple transactional-outbox worker. In this prototype it logs a test notification."""
import os, time
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from .main import Base, Outbox

engine=create_engine(os.getenv("DATABASE_URL","postgresql+psycopg://emp:emp@db:5432/emp"),pool_pre_ping=True)
Session=sessionmaker(bind=engine,expire_on_commit=False)

def run():
    # The backend owns schema migrations. Wait for its tables to be ready before polling.
    # create_all is safe here as a defensive no-op for already-created tables.
    for attempt in range(60):
        try:
            Base.metadata.create_all(engine)
            with engine.connect() as conn:
                conn.exec_driver_sql("SELECT 1 FROM notification_outbox LIMIT 1")
            break
        except Exception as exc:
            print(f"[worker] Waiting for database schema ({attempt + 1}/60): {exc}", flush=True)
            time.sleep(2)
    else:
        raise RuntimeError("Database schema did not become ready for notification worker")
    while True:
        with Session() as db:
            item=db.scalar(select(Outbox).where(Outbox.status=="PENDING").order_by(Outbox.id).with_for_update(skip_locked=True).limit(1))
            if item:
                try:
                    print(f"[TEST EMAIL] {item.topic}: {item.payload}",flush=True)
                    item.status="SENT"; item.attempts+=1; db.commit()
                except Exception:
                    item.attempts+=1; item.status="FAILED" if item.attempts>=5 else "PENDING"; db.commit()
            else:
                db.rollback(); time.sleep(2)

if __name__=="__main__": run()
