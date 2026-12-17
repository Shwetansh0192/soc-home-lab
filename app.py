from contextlib import closing, asynccontextmanager
from pathlib import Path
import sqlite3
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from events import normalize, fixtures

ROOT = Path(__file__).parent
DB = ROOT / 'watchtower.sqlite'


def connect():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


INSERT = '''INSERT OR IGNORE INTO alerts
    (digest, timestamp, source, title, severity, host, reference, technique, demo, status)
    VALUES (?,?,?,?,?,?,?,?,?,?)'''


@asynccontextmanager
async def lifespan(app):
    with closing(connect()) as db, db:
        db.execute('''CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY, digest TEXT UNIQUE, timestamp INTEGER, source TEXT,
            title TEXT, severity TEXT, host TEXT, reference TEXT, technique TEXT,
            demo INTEGER, status TEXT, note TEXT DEFAULT '')''')
        if not db.execute('SELECT 1 FROM alerts WHERE demo=1').fetchone():
            db.executemany(INSERT, [(*item, 1, 'New' if i < 8 or i % 4 == 0 else
                                    'In review' if i % 4 == 1 else 'Resolved')
                                   for i, item in enumerate(fixtures())])
    yield


app = FastAPI(title='Watchtower SOC', lifespan=lifespan)


@app.get('/api/alerts')
def alerts(demo: bool | None = None):
    with closing(connect()) as db:
        where, args = ('WHERE demo=?', (demo,)) if demo is not None else ('', ())
        return [dict(row) for row in db.execute(f'''SELECT id,timestamp,source,title,severity,host,
            reference,technique,status,note,demo FROM alerts {where} ORDER BY timestamp DESC,id DESC''', args)]


class Review(BaseModel):
    status: Literal['New', 'In review', 'Resolved']
    note: str = Field(max_length=2000)


@app.patch('/api/alerts/{alert_id}')
def update(alert_id: int, review: Review):
    with closing(connect()) as db, db:
        if not db.execute('UPDATE alerts SET status=?,note=? WHERE id=?',
                          (review.status, review.note, alert_id)).rowcount:
            raise HTTPException(404, 'Alert not found')
    return {'id': alert_id, **review.model_dump()}


class Import(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=2000)


@app.post('/api/import')
def ingest(batch: Import):
    rows = []
    for i, item in enumerate(batch.events, 1):
        try:
            rows.append((*normalize(item), 0, 'New'))
        except (AttributeError, TypeError, ValueError, OverflowError, OSError):
            raise HTTPException(422, f'Unsupported or incomplete event at record {i}. No changes made.')
    with closing(connect()) as db, db:
        count = db.executemany(INSERT, rows).rowcount
    return {'imported': count, 'duplicates': len(rows)-count}


if (ROOT / 'web/dist').exists():
    app.mount('/', StaticFiles(directory=ROOT / 'web/dist', html=True))
