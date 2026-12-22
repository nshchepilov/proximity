import os
import json
import sys
import time
import shutil
import hashlib
import sqlite3
import threading
import mimetypes
from bisect import bisect_left
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel
import uvicorn

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "scan_cache.db"
STATIC_DIR = BASE_DIR / "static"

# Лог-файл: при запуске через pythonw (без консоли) весь вывод приложения
# пишется сюда. Ротация: когда файл растёт сверх LOG_MAX_BYTES, он становится
# proximity.log.1 (единственный бэкап) и начинается новый.
LOG_PATH = BASE_DIR / "proximity.log"
LOG_MAX_BYTES = 1024 * 1024   # 1 МБ на файл


def _load_dotenv():
    """Загружает переменные из .env (если файл есть). Уже заданные не переопределяет."""
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


def _open_log():
    """Открывает proximity.log на дозапись с ротацией: если файл вырос сверх
    LOG_MAX_BYTES, старый становится proximity.log.1 (один бэкап), начинается
    новый. При сбое ротации просто дописываем в существующий файл."""
    try:
        if LOG_PATH.exists() and LOG_PATH.stat().st_size >= LOG_MAX_BYTES:
            backup = LOG_PATH.with_name(LOG_PATH.name + ".1")
            backup.unlink(missing_ok=True)
            LOG_PATH.replace(backup)
    except OSError:
        pass
    return open(LOG_PATH, "a", encoding="utf-8")


# При запуске через pythonw (без консоли) stdout/stderr равны None — весь
# вывод приложения направляем в лог-файл, иначе print() падает.
_NO_CONSOLE = sys.stdout is None or sys.stderr is None
if _NO_CONSOLE:
    _log_fh = _open_log()
    if sys.stdout is None:
        sys.stdout = _log_fh
    if sys.stderr is None:
        sys.stderr = _log_fh


_load_dotenv()

DEFAULT_ROOT = os.environ.get("PHOTO_ROOT") or os.path.expanduser("~/Pictures")
APP_VERSION = "0.8"       # версия приложения: GUI, /api/status, тег git v0.8
CHUNK = 8 * 1024 * 1024
HASH_RETRIES = 5          # попыток прочитать файл для хеширования
HASH_RETRY_DELAY = 5.0    # пауза между попытками, секунд
HASH_BATCH = 500          # размер пачки записи хешей в БД (один commit на пачку)
MAX_PAIRS_STORED = 5000
ALIVE_TIMEOUT = 90        # секунд без «пульса» браузера — сервер гаснет
ALIVE_CHECK = 15          # период проверки watchdog'а и пауза двойной проверки

app = FastAPI(title="proximity", version=APP_VERSION)


@app.middleware("http")
async def _localhost_only(request, call_next):
    """Сервер слушает только 127.0.0.1, но при DNS-rebinding чужой домен
    может резолвиться на localhost и браузер отправит запросы как «свой».
    Разрешаем только локальные Host-заголовки."""
    host = (request.headers.get("host") or "").strip().lower()
    if host.startswith("["):  # IPv6-литерал вида [::1]:8765
        host = host.split("]", 1)[0].lstrip("[")
    else:
        host = host.split(":", 1)[0]
    if host not in ("127.0.0.1", "localhost", "::1"):
        return JSONResponse({"detail": "Недопустимый заголовок Host"}, status_code=400)
    if request.method != "GET":
        # CSRF: страница с другого сайта не сможет отправить POST на локальный
        # сервер — браузер всегда проставляет Sec-Fetch-Site (у нашего GUI это
        # same-origin). Локальные инструменты (curl) заголовок не шлют — им можно.
        sfs = (request.headers.get("sec-fetch-site") or "").lower()
        if sfs not in ("", "same-origin", "none"):
            return JSONResponse({"detail": "Cross-site запросы не допускаются"}, status_code=403)
    return await call_next(request)


_state_lock = threading.Lock()
_state = {
    "phase": "idle",
    "progress": None,
    "message": "",
    "file_count": 0,
    "folder_count": 0,
    "last_scan": None,
    "hash_errors": 0,
    "last_alive": time.time(),  # пульс браузера: сбрасывает POST /api/alive
}


def set_state(phase=None, progress=None, message=None):
    with _state_lock:
        if phase is not None:
            _state["phase"] = phase
        if progress is not None:
            _state["progress"] = progress
        if message is not None:
            _state["message"] = message


def get_state():
    with _state_lock:
        return dict(_state)


# read-эндпоинты по данным скана нельзя отдавать во время скана: до конца
# фазы hash в таблицах «полуданные» (hash ещё NULL, folder_pairs не перестроены)
def _guard_scan():
    if get_state()["phase"] in ("scan", "hash", "folders"):
        raise HTTPException(
            409, "Сканирование идёт — результаты будут готовы по его завершении"
        )


# перестройку списка дублей папок выполняет один поток (иначе параллельные GET
# строят его заново несколько раз и мешают чтению)
_dup_build_lock = threading.Lock()


def db_connect():
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = db_connect()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files(
                id INTEGER PRIMARY KEY,
                path TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime INTEGER NOT NULL,
                hash TEXT,
                scan_id INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_files_size ON files(size);
            CREATE TABLE IF NOT EXISTS folders(
                path TEXT PRIMARY KEY,
                parent TEXT,
                scan_id INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS folder_pairs(
                a TEXT, b TEXT, common INTEGER, files_json TEXT, scan_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS folder_stats(path TEXT, count INTEGER, scan_id INTEGER);
            CREATE TABLE IF NOT EXISTS expanded_cache(
                a TEXT, b TEXT, threshold REAL, min_common INTEGER,
                scan_id INTEGER, result_json TEXT,
                PRIMARY KEY(a, b, scan_id, threshold, min_common)
            );
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS dup_groups(
                scan_id INTEGER, keep TEXT, dups_json TEXT, count INTEGER, name TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_dup_groups_scan ON dup_groups(scan_id);
            CREATE TABLE IF NOT EXISTS hash_cache(
                path TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                mtime INTEGER NOT NULL,
                hash TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


init_db()


def get_root():
    # канонический вид: абсолютный путь (abspath снимает и завершающий
    # разделитель) — иначе сравнение префиксов ломается на корневых папках
    # вроде «E:\» и на относительных PHOTO_ROOT из .env
    return os.path.abspath(_get_root_raw())


def _get_root_raw():
    conn = db_connect()
    try:
        row = conn.execute("SELECT value FROM meta WHERE key='root'").fetchone()
        return row["value"] if row else DEFAULT_ROOT
    finally:
        conn.close()


class RootModel(BaseModel):
    root: str


class OpenFolderModel(BaseModel):
    path: str


@app.post("/api/open-folder")
def api_open_folder(m: OpenFolderModel):
    """Открывает папку в проводнике. Разрешены только пути внутри корня сканирования.

    Если папки больше нет на диске, её путь автоматически удаляется из кэша
    скана, чтобы устаревшая пара не появлялась в выдаче снова.
    """
    p = os.path.abspath(os.path.expandvars(m.path.strip()))
    root_nc = os.path.normcase(get_root())
    p_nc = os.path.normcase(p)
    if not (p_nc == root_nc or p_nc.startswith(_pref(root_nc))):
        raise HTTPException(400, "Путь вне корня сканирования")
    if not os.path.isdir(p):
        drop, files = _purge_paths_from_cache([p], latest_scan_id())
        msg = f"Папка не найдена: {p}"
        if drop:
            msg += f". Удалено из кэша: папок {len(drop)}, файлов {files}"
        raise HTTPException(404, msg)
    if hasattr(os, "startfile"):
        os.startfile(p)  # noqa: S606 — открытие папки в проводнике Windows
    else:
        import subprocess  # noqa: PLC0415 — резерв для не-Windows
        subprocess.Popen(["xdg-open", p])
    return {"opened": True}


def set_root(path):
    _guard_scan()  # менять корень прямо во время скана нельзя
    p = os.path.abspath(os.path.expandvars(path.strip()))
    if not os.path.isdir(p):
        raise HTTPException(400, f"Папка не найдена: {p}")
    conn = db_connect()
    try:
        conn.execute(
            "INSERT INTO meta(key,value) VALUES('root',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (p,),
        )
        conn.commit()
    finally:
        conn.close()
    return p


def latest_scan_id():
    conn = db_connect()
    try:
        row = conn.execute("SELECT MAX(scan_id) FROM files").fetchone()
        return row[0] or 0
    finally:
        conn.close()


def _get_meta(key, default=None):
    conn = db_connect()
    try:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def _set_meta(key, value):
    conn = db_connect()
    try:
        conn.execute(
            "INSERT INTO meta(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------- folder composition

FOLDER_LOGIC_VERSION = "direct-v2"


def rebuild_folder_composition(scan_id):
    """Строит folder_pairs и folder_stats для заданного скана.

    В сравнениях участвуют только папки, где файлы лежат НЕПОСРЕДСТВЕННО:
    состав папки — это файлы прямо в ней; содержимое вложенных папок
    наверх не поднимается, а папки без файлов ни в каком сравнении не участвуют.
    Пары «родитель ↔ вложенная папка» не создаются.
    """
    set_state("folders", 0.0, "Сравнение составов папок...")
    conn = db_connect()
    try:
        file_rows = conn.execute(
            "SELECT path, name, size FROM files WHERE scan_id=?", (scan_id,)
        ).fetchall()
        folder_paths = [
            r["path"] for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,))
        ]
    finally:
        conn.close()

    folder_set = set(folder_paths)
    sets = {}
    for r in file_rows:
        sig = r["name"].lower() + "|" + str(r["size"])
        cur = os.path.dirname(r["path"])
        if cur not in folder_set:
            continue
        s = sets.get(cur)
        if s is None:
            s = sets[cur] = set()
        s.add(sig)

    sig_map = defaultdict(list)
    for f, s in sets.items():
        for sig in s:
            sig_map[sig].append(f)

    common = {}
    for fl in sig_map.values():
        if len(fl) < 2:
            continue
        fl.sort()
        for i in range(len(fl)):
            a = fl[i]
            na = os.path.normcase(a)
            for j in range(i + 1, len(fl)):
                b = fl[j]
                nb = os.path.normcase(b)
                if nb.startswith(_pref(na)) or na.startswith(_pref(nb)):
                    continue  # вложенные папки между собой не сравниваются
                key = (a, b)
                common[key] = common.get(key, 0) + 1

    items = sorted(common.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_PAIRS_STORED]
    pair_rows = []
    for (a, b), c in items:
        shared = sorted(sets[a] & sets[b])[:200]
        pair_rows.append((a, b, c, json.dumps(shared), scan_id))

    conn = db_connect()
    try:
        conn.execute("BEGIN")
        conn.execute("DELETE FROM folder_pairs WHERE scan_id=?", (scan_id,))
        conn.executemany(
            "INSERT INTO folder_pairs(a,b,common,files_json,scan_id) VALUES(?,?,?,?,?)", pair_rows
        )
        conn.execute("DELETE FROM folder_stats WHERE scan_id=?", (scan_id,))
        conn.executemany(
            "INSERT INTO folder_stats(path,count,scan_id) VALUES(?,?,?)",
            [(f, len(s), scan_id) for f, s in sets.items() if s],
        )
        conn.commit()
    finally:
        conn.close()

    set_state("folders", None, f"Состав папок пересчитан: {len(items):,} пар")
    return len(items)


def ensure_folder_composition():
    """При старте пересобирает состав папок, если он был сохранён старой логикой
    (файлы размазывались по всем родительским папкам)."""
    try:
        if _get_meta("folder_logic") == FOLDER_LOGIC_VERSION:
            return
        sid = latest_scan_id()
        if not sid:
            _set_meta("folder_logic", FOLDER_LOGIC_VERSION)
            return
        if get_state()["phase"] in ("scan", "hash", "folders"):
            return  # идёт полный скан — он пересоберёт состав сам
        rebuild_folder_composition(sid)
        set_state("idle", 1.0, "Состав папок пересчитан: кэш соответствует прямой иерархии")
        _set_meta("folder_logic", FOLDER_LOGIC_VERSION)
    except Exception as e:  # noqa: BLE001
        set_state("error", None, f"Ошибка пересчёта состава папок: {e}")


# ---------------------------------------------------------------- scan

# Пересобираем состав папок (см. комментарий в ensure_folder_composition),
# если в кэше данные прежней логики — без полного перескана, из таблицы files.
threading.Thread(target=ensure_folder_composition, daemon=True).start()

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _sha256_file_retry(path):
    """Читает файл и считает SHA-256 с повторами: файл может быть временно
    заблокирован другим процессом. После исчерпания повторов бросает последний OSError."""
    last_err = None
    for attempt in range(HASH_RETRIES):
        try:
            return _sha256_file(path)
        except OSError as e:
            last_err = e
            if attempt < HASH_RETRIES - 1:
                time.sleep(HASH_RETRY_DELAY)
    raise last_err


def run_scan():
    scan_id = int(time.time() * 1000)
    with _state_lock:
        _state["hash_errors"] = 0
    try:
        root = get_root()
        if not os.path.isdir(root):
            set_state("error", None, f"Корневая папка не найдена: {root}")
            return

        # ---- phase 1: walk -------------------------------------------------
        set_state("scan", 0.0, "Обход файловой системы...")
        # Корзину не сканируем, даже если она лежит внутри корня.
        trash_now = get_trash()
        trash_nc = os.path.normcase(os.path.abspath(trash_now)) if trash_now else ""
        files = []
        folders = {}
        err_dirs = set()  # папки, которые не удалось прочитать (см. build_dup_groups)

        def _walk_error(e):
            if e.filename:
                err_dirs.add(os.path.normcase(e.filename))
            print(f"[walk] пропуск каталога: {e}", file=sys.stderr)

        for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=_walk_error
        ):
            if trash_nc:
                dirnames[:] = [
                    d for d in dirnames
                    if os.path.normcase(os.path.join(dirpath, d)) != trash_nc
                ]
            parent = os.path.dirname(dirpath) if os.path.normcase(os.path.abspath(dirpath)) != os.path.normcase(root) else None
            folders[dirpath] = parent
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    st = os.stat(p)
                except OSError:
                    # файл недоступен — помечаем его папку: содержимое дерева
                    # неполное, такие папки нельзя объявлять дублями
                    err_dirs.add(os.path.normcase(dirpath))
                    print(f"[walk] stat не удался: {p}", file=sys.stderr)
                    continue
                files.append((p, fn, int(st.st_size), st.st_mtime_ns))

        if err_dirs:
            _set_meta("walk_errors", json.dumps(sorted(err_dirs)))
        else:
            _set_meta("walk_errors", "")
        set_state(
            "scan", 1.0,
            f"Найдено файлов: {len(files):,}, папок: {len(folders):,}"
            + (f" ; не прочитано папок: {len(err_dirs):,}" if err_dirs else ""),
        )

        conn = db_connect()
        try:
            conn.execute("BEGIN")
            conn.executemany(
                "INSERT OR REPLACE INTO files(path,name,size,mtime,hash,scan_id) VALUES(?,?,?,?,NULL,?)",
                [(p, n, s, m, scan_id) for (p, n, s, m) in files],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO folders(path,parent,scan_id) VALUES(?,?,?)",
                [(d, par, scan_id) for d, par in folders.items()],
            )
            conn.execute("DELETE FROM files WHERE scan_id != ?", (scan_id,))
            conn.execute("DELETE FROM folders WHERE scan_id != ?", (scan_id,))
            conn.commit()
        finally:
            conn.close()

        # ---- phase 2: hash candidates --------------------------------------
        set_state("hash", 0.0, "Поиск кандидатов по размеру...")
        conn = db_connect()
        try:
            rows = conn.execute(
                """SELECT id, path, size, mtime FROM files WHERE scan_id=? AND size IN (
                       SELECT size FROM files WHERE scan_id=? GROUP BY size HAVING COUNT(*) > 1)""",
                (scan_id, scan_id),
            ).fetchall()
            # Кэш хешей между сканами: если путь+размер+mtime файла не менялись,
            # его хеш переиспользуется — файл не нужно перечитывать с диска.
            cached = {
                r["path"]: (r["size"], r["mtime"], r["hash"])
                for r in conn.execute("SELECT path, size, mtime, hash FROM hash_cache")
            }
        finally:
            conn.close()

        total = len(rows)
        done = 0
        failed = []
        if total:
            reused, to_hash = [], []
            for r in rows:
                c = cached.get(r["path"])
                if c and c[0] == r["size"] and c[1] == r["mtime"] and c[2]:
                    reused.append((c[2], r["id"]))  # (hash, id) — как в UPDATE ниже
                else:
                    to_hash.append(r)
            done = len(reused)  # переиспользованные хеши уже «готовы»
            set_state(
                "hash", round(done / total, 4),
                f"Хеширование {len(to_hash):,} файлов (из кэша: {done:,})...",
            )

            # Пакетная запись результатов: одно соединение и один commit на пачку
            # вместо «соединение+commit на каждый файл» — экономит десятки минут
            # на больших сканах
            hconn = db_connect()
            try:
                if reused:
                    hconn.executemany("UPDATE files SET hash=? WHERE id=?", reused)
                    hconn.commit()

                def flush(batch_rows):
                    """Пишет пачку (id, hash, path, size, mtime) в files и hash_cache."""
                    if not batch_rows:
                        return
                    hconn.executemany(
                        "UPDATE files SET hash=? WHERE id=?",
                        [(b[1], b[0]) for b in batch_rows],
                    )
                    hconn.executemany(
                        "INSERT OR REPLACE INTO hash_cache(path,size,mtime,hash) VALUES(?,?,?,?)",
                        [(b[2], b[3], b[4], b[1]) for b in batch_rows],
                    )
                    hconn.commit()

                batch = []
                with ThreadPoolExecutor(max_workers=8) as ex:
                    futs = {ex.submit(_sha256_file_retry, r["path"]): r for r in to_hash}
                    for fut in as_completed(futs):
                        r = futs[fut]
                        try:
                            h = fut.result()
                        except OSError as e:
                            failed.append(r["path"])
                            print(
                                f"[hash] файл не прочитан после {HASH_RETRIES} попыток: "
                                f"{r['path']}: {e}",
                                file=sys.stderr,
                            )
                        else:
                            batch.append((r["id"], h, r["path"], r["size"], r["mtime"]))
                            if len(batch) >= HASH_BATCH:
                                flush(batch)
                                batch = []
                        done += 1
                        if done % 25 == 0 or done == total:
                            set_state(
                                "hash", round(done / total, 4),
                                f"Хеширование: {done:,}/{total:,} (из кэша: {len(reused):,})",
                            )
                flush(batch)
                # чистим записи кэша о файлах, которых в скане больше нет
                hconn.execute(
                    "DELETE FROM hash_cache WHERE path NOT IN "
                    "(SELECT path FROM files WHERE scan_id=?)",
                    (scan_id,),
                )
                hconn.commit()
            finally:
                hconn.close()
            if failed:
                with _state_lock:
                    _state["hash_errors"] = len(failed)

        # ---- phase 3: folder composition ------------------------------------
        rebuild_folder_composition(scan_id)

        with _state_lock:
            _state["file_count"] = len(files)
            _state["folder_count"] = len(folders)
            _state["last_scan"] = int(time.time())
        _set_meta("scan_root", root)  # скан привязан к корню: смена корня = нужен перескан
        if failed:
            set_state(
                "done", 1.0,
                f"Готово — предупреждение: {len(failed)} файл(ов) не прочитан(ы) для хеша "
                f"(папки с ними исключены из дублей); детали в консоли сервера",
            )
        elif err_dirs:
            set_state(
                "done", 1.0,
                f"Готово — предупреждение: {len(err_dirs)} папка(ов) не удалось прочитать "
                "при обходе; папки с таким содержимым исключены из дублей",
            )
        else:
            set_state("done", 1.0, "Готово")

    except Exception as e:  # noqa: BLE001
        set_state("error", None, f"Ошибка скана: {e}")
    finally:
        # поток может оборваться и не исключением (жесткое прерывание) —
        # фаза не должна оставаться «идёт»: иначе /api/scan вечно отдаёт 409,
        # а watchdog отказывается гасить сервер
        with _state_lock:
            if _state["phase"] in ("scan", "hash", "folders"):
                _state["phase"] = "error"
                _state["message"] = "Скан прерван"


# ---------------------------------------------------------------- api

@app.get("/api/status")
def api_status():
    st = get_state()
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT COUNT(*) c, MAX(scan_id) ms FROM files WHERE scan_id=(SELECT MAX(scan_id) FROM files)"
        ).fetchone()
        st["db_file_count"] = row["c"]
        # scan_id — это unix-время в мс, по нему восстанавливаем время прошлого скана
        if st.get("last_scan") is None and row["ms"]:
            st["last_scan"] = int(row["ms"] // 1000)
    finally:
        conn.close()
    st["root"] = get_root()
    # скан «принадлежит» корню, записанному при его завершении: если корень
    # сменили, кэш устарел — просим пересканировать (базы старых версий без
    # метки scan_root не дёргаем: там корень мог сменяться, а перескан один раз
    # сам всё исправит)
    scan_root_meta = _get_meta("scan_root")
    st["scan_required"] = st["db_file_count"] == 0 or (
        bool(scan_root_meta)
        and os.path.normcase(get_root()) != os.path.normcase(scan_root_meta)
    )
    st["version"] = APP_VERSION
    return st


@app.post("/api/alive")
def api_alive():
    """Пульс открытого браузера (фронтенд шлёт каждые 30 с). Сбрасывает таймер
    автозавершения: если пульса нет дольше ALIVE_TIMEOUT секунд и скан не идёт,
    watchdog гасит сервер."""
    with _state_lock:
        _state["last_alive"] = time.time()
    return {"ok": True}


@app.post("/api/scan")
def api_scan():
    # проверка и резервирование фазы под одним замком: два быстрых запроса
    # не должны запустить два скана одновременно
    with _state_lock:
        if _state["phase"] in ("scan", "hash", "folders"):
            raise HTTPException(409, "Скан уже выполняется")
        _state["phase"] = "scan"
    threading.Thread(target=run_scan, daemon=True).start()
    return {"started": True}


@app.get("/api/config")
def api_config():
    return {"root": get_root()}


@app.post("/api/config")
def api_config_set(m: RootModel):
    return {"root": set_root(m.root)}


def _like_escape(v):
    """Строка поиска в LIKE используется как литерал: маскирующие символы
    («%», «_», «\») экранируются, иначе запрос «100%» искал бы всё подряд."""
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _csv_cell(s):
    """Кавычки CSV-строки + защита от формул: ячейки, начинающиеся с =, +, -
    или @, Excel попытался бы вычислить (в файл-список смотрят и другие люди)."""
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return '"' + s.replace('"', '""') + '"'


def _dup_where(mode, min_size, ext, q):
    where = ["scan_id=?", "size>=?"]
    args = [latest_scan_id(), int(min_size)]
    if mode == "hash":
        where.append("hash IS NOT NULL")
    e = (ext or "").strip().lower().lstrip(".")
    if e:
        where.append("lower(name) LIKE ? ESCAPE '\\'")
        args.append("%." + _like_escape(e))
    qq = (q or "").strip().lower()
    if qq:
        where.append("(lower(name) LIKE ? ESCAPE '\\' OR lower(path) LIKE ? ESCAPE '\\')")
        args += ["%" + _like_escape(qq) + "%", "%" + _like_escape(qq) + "%"]
    return " AND ".join(where), args


def _dup_groups(mode, min_size, ext, q, limit):
    where, args = _dup_where(mode, min_size, ext, q)
    conn = db_connect()
    try:
        if mode == "hash":
            sql = (
                f"SELECT hash AS key, COUNT(*) c, MIN(size) size FROM files WHERE {where} "
                "GROUP BY hash HAVING COUNT(*)>1 ORDER BY c*size DESC LIMIT ?"
            )
            groups = conn.execute(sql, args + [limit]).fetchall()
        else:
            sql = (
                f"SELECT size, mtime, COUNT(*) c FROM files WHERE {where} "
                "GROUP BY size, mtime HAVING COUNT(*)>1 ORDER BY c*size DESC LIMIT ?"
            )
            groups = conn.execute(sql, args + [limit]).fetchall()

        out = []
        for g in groups:
            if mode == "hash":
                members = conn.execute(
                    f"SELECT id,path,name,size,mtime FROM files WHERE {where} AND hash=? ORDER BY path",
                    args + [g["key"]],
                ).fetchall()
                key = str(g["key"])
            else:
                members = conn.execute(
                    f"SELECT id,path,name,size,mtime FROM files WHERE {where} AND size=? AND mtime=? ORDER BY path",
                    args + [g["size"], g["mtime"]],
                ).fetchall()
                key = f"{g['size']}|{g['mtime']}"
            out.append(
                {
                    "key": key,
                    "count": len(members),
                    "size": g["size"] if mode == "hash" else g["size"],
                    "waste": (len(members) - 1) * (g["size"]),
                    "files": [dict(r) for r in members],
                }
            )
        return out
    finally:
        conn.close()


def _dup_totals(mode, min_size, ext, q):
    where, args = _dup_where(mode, min_size, ext, q)
    conn = db_connect()
    try:
        if mode == "hash":
            inner = f"SELECT hash k, MIN(size) size, COUNT(*) c FROM files WHERE {where} GROUP BY hash HAVING COUNT(*)>1"
        else:
            inner = f"SELECT size, mtime, COUNT(*) c FROM files WHERE {where} GROUP BY size, mtime HAVING COUNT(*)>1"
        row = conn.execute(
            f"SELECT COALESCE(SUM((c-1)*size),0) waste, COALESCE(SUM(c),0) files FROM ({inner})",
            args,
        ).fetchone()
        return {"waste": row["waste"], "files": row["files"]}
    finally:
        conn.close()


@app.get("/api/duplicates")
def api_duplicates(mode: str = "hash", min_size: int = 0, ext: str = "", q: str = "", limit: int = 200):
    _guard_scan()
    if mode not in ("hash", "meta"):
        raise HTTPException(400, "mode должен быть hash или meta")
    groups = _dup_groups(mode, min_size, ext, q, max(1, min(int(limit), 5000)))
    totals = _dup_totals(mode, min_size, ext, q)
    return {"mode": mode, "groups": groups, **totals}


class ExportModel(BaseModel):
    mode: str = "hash"
    min_size: int = 0
    ext: str = ""
    q: str = ""
    keep: list[int] = []


@app.post("/api/export/duplicates")
def api_export_duplicates(m: ExportModel):
    _guard_scan()
    if m.mode not in ("hash", "meta"):
        raise HTTPException(400, "mode должен быть hash или meta")
    groups = _dup_groups(m.mode, m.min_size, m.ext, m.q, 100000)
    keep = set(m.keep)

    def gen():
        yield "\ufeff"
        yield "group_key,mode,file_count,single_size,waste_bytes,keep,path\n"
        for g in groups:
            for f in g["files"]:
                k = 1 if f["id"] in keep else 0
                yield f'"{g["key"]}",{m.mode},{g["count"]},{g["size"]},{g["waste"]},{k},{_csv_cell(f["path"])}\n'

    return StreamingResponse(
        gen(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="duplicates.csv"'},
    )


@app.get("/api/folders")
def api_folders(threshold: float = 0.5, min_common: int = 1, limit: int = 300):
    _guard_scan()
    sid = latest_scan_id()
    conn = db_connect()
    try:
        rows = conn.execute(
            """SELECT p.a, p.b, p.common, p.files_json, sa.count ca, sb.count cb
               FROM folder_pairs p
               JOIN folder_stats sa ON sa.path=p.a AND sa.scan_id=p.scan_id
               JOIN folder_stats sb ON sb.path=p.b AND sb.scan_id=p.scan_id
               WHERE p.scan_id=?""",
            (sid,),
        ).fetchall()
    finally:
        conn.close()

    out = []
    for r in rows:
        mn = min(r["ca"], r["cb"])
        if mn <= 0 or r["common"] < int(min_common):
            continue
        # страховка от устаревших строк кэша: вложенные папки не сравниваются
        na, nb = os.path.normcase(r["a"]), os.path.normcase(r["b"])
        if nb.startswith(_pref(na)) or na.startswith(_pref(nb)):
            continue
        sim = r["common"] / mn
        if not (sim > threshold - 1e-9):
            continue
        out.append(
            {
                "a": r["a"],
                "b": r["b"],
                "similarity": round(sim, 4),
                "common": r["common"],
                "count_a": r["ca"],
                "count_b": r["cb"],
                "only_in_a": r["ca"] - r["common"],
                "only_in_b": r["cb"] - r["common"],
                "files": json.loads(r["files_json"] or "[]"),
            }
        )
    out.sort(key=lambda x: (-x["similarity"], -x["common"]))
    # верхний предел limit: параметр из URL не должен собрать весь кэш в один ответ
    return {"pairs": out[: max(1, min(int(limit), 5000))], "total_pairs": len(out)}


@app.get("/api/export/folders")
def api_export_folders(threshold: float = 0.5, min_common: int = 1):
    data = api_folders(threshold=threshold, min_common=min_common, limit=100000)

    def gen():
        yield "\ufeff"
        yield "folder_a,folder_b,similarity_pct,common_files,files_in_a,files_in_b,only_in_a,only_in_b\n"
        for p in data["pairs"]:
            yield (
                f'{_csv_cell(p["a"])},{_csv_cell(p["b"])},{int(round(p["similarity"] * 100))},{p["common"]},'
                f'{p["count_a"]},{p["count_b"]},{p["only_in_a"]},{p["only_in_b"]}\n'
            )

    return StreamingResponse(
        gen(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="similar_folders.csv"'},
    )


class ExpandModel(BaseModel):
    a: str
    b: str
    threshold: float = 0.5
    min_common: int = 1


class DiffModel(BaseModel):
    a: str
    b: str


class CheckFolderModel(BaseModel):
    path: str


class CompareModel(BaseModel):
    a: str
    b: str


MAX_EXPAND_GROUPS = 500
MAX_EXPAND_CHIPS = 200

MAX_DIFF_FOLDERS = 500
MAX_DIFF_FILE_FOLDERS = 300
MAX_DIFF_FILES_PER_FOLDER = 200

# сравнение двух папок: список файлов ограничиваем, счётчики всегда точные
MAX_COMPARE_FILES = 20000
MAX_COMPARE_CANDIDATES = 10


def _pref(p):
    """Префикс для сравнения «путь внутри папки»: normcase + разделитель,
    без двойного разделителя на корневых папках дисков вида «E:\\ »."""
    pc = os.path.normcase(p)
    return pc if pc.endswith(os.sep) else pc + os.sep


def _inside_root(p, root):
    pn = os.path.normcase(os.path.abspath(p))
    rn = os.path.normcase(os.path.abspath(root))
    return pn == rn or pn.startswith(_pref(rn))


def _purge_paths_from_cache(paths, scan_id):
    """Удаляет из кэша скана папки (вместе с подпапками) и их файлы.

    Возвращает (список удалённых папок, число удалённых файлов).
    """
    if not scan_id or not paths:
        return [], 0
    conn = db_connect()
    try:
        folder_paths = [
            r["path"] for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,))
        ]
        drop = set()
        for x in paths:
            xn = os.path.normcase(x)
            for fp in folder_paths:
                pn = os.path.normcase(fp)
                if pn == xn or pn.startswith(_pref(x)):
                    drop.add(fp)
        if not drop:
            return [], 0

        prefixes = [_pref(x) for x in drop]
        file_ids = [
            r["id"]
            for r in conn.execute("SELECT id, path FROM files WHERE scan_id=?", (scan_id,))
            if any(os.path.normcase(r["path"]).startswith(pref) for pref in prefixes)
        ]

        def chunks(seq, size):
            seq = list(seq)
            for i in range(0, len(seq), size):
                yield seq[i:i + size]

        conn.execute("BEGIN")
        for chunk in chunks(file_ids, 500):
            conn.execute(
                f"DELETE FROM files WHERE id IN ({','.join('?' * len(chunk))})", chunk
            )
        for chunk in chunks(drop, 500):
            marks = ",".join("?" * len(chunk))
            conn.execute(f"DELETE FROM folders WHERE path IN ({marks})", chunk)
            conn.execute(
                f"DELETE FROM folder_stats WHERE scan_id=? AND path IN ({marks})", [scan_id] + chunk
            )
            conn.execute(
                f"DELETE FROM folder_pairs WHERE scan_id=? AND (a IN ({marks}) OR b IN ({marks}))",
                [scan_id] + chunk + chunk,
            )
        conn.execute("DELETE FROM expanded_cache WHERE scan_id=?", (scan_id,))
        # список дублей папок мог ссылаться на вычищенные пути — перестроим по запросу
        conn.execute("DELETE FROM dup_groups WHERE scan_id=?", (scan_id,))
        conn.commit()
    finally:
        conn.close()
    _set_meta("dup_built", "")
    return sorted(drop), len(file_ids)


def _subtree_pair_analysis(pa, pb, threshold, min_common, scan_id):
    """Рекурсивное сравнение двух папок «с учётом всех подпапок».

    Помимо сравнения самих деревьев (pa целиком ↔ pb целиком) собирает
    пары похожих подпапок между двумя деревьями — так на уровень выше
    могут проявиться целые группы схожих папок.
    """
    conn = db_connect()
    try:
        folder_set = {
            r["path"] for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,))
        }
        file_rows = conn.execute(
            "SELECT path, name, size FROM files WHERE scan_id=?", (scan_id,)
        ).fetchall()
    finally:
        conn.close()

    na, nb = os.path.normcase(pa), os.path.normcase(pb)
    pa_pref, pb_pref = _pref(na), _pref(nb)

    leaf = {}
    tree_a, tree_b = set(), set()
    for r in file_rows:
        cur = os.path.dirname(r["path"])
        if cur not in folder_set:
            continue
        cn = os.path.normcase(cur)
        in_a = cn == na or cn.startswith(pa_pref)
        in_b = cn == nb or cn.startswith(pb_pref)
        if not (in_a or in_b):
            continue
        sig = r["name"].lower() + "|" + str(r["size"])
        leaf.setdefault(cur, set()).add(sig)
        if in_a:
            tree_a.add(sig)
        if in_b:
            tree_b.add(sig)

    common = tree_a & tree_b
    mn = min(len(tree_a), len(tree_b))
    result = {
        "a": pa,
        "b": pb,
        "similarity": round(len(common) / mn, 4) if mn else 0.0,
        "common": len(common),
        "count_a": len(tree_a),
        "count_b": len(tree_b),
        "only_in_a": len(tree_a) - len(common),
        "only_in_b": len(tree_b) - len(common),
        "common_files": [
            {"name": s.rsplit("|", 1)[0], "size": int(s.rsplit("|", 1)[1])}
            for s in sorted(common)[:MAX_EXPAND_CHIPS]
        ],
        "groups": [],
    }

    sig_owners = defaultdict(list)
    for f, s in leaf.items():
        cn = os.path.normcase(f)
        tree = 1 if (cn == na or cn.startswith(pa_pref)) else 2
        for sig in s:
            sig_owners[sig].append((tree, f))

    pair_common = defaultdict(int)
    for sig, owners in sig_owners.items():
        ones = [f for t, f in owners if t == 1]
        twos = [f for t, f in owners if t == 2]
        if not ones or not twos:
            continue
        if len(ones) * len(twos) > 100000:
            continue
        for a in ones:
            for b in twos:
                pair_common[(a, b)] += 1

    groups = []
    for (a, b), cnt in pair_common.items():
        if cnt < min_common:
            continue
        sa, sb = leaf[a], leaf[b]
        mn = min(len(sa), len(sb))
        if mn <= 0:
            continue
        sim = cnt / mn
        if not (sim > threshold - 1e-9):
            continue
        groups.append(
            {
                "a": a,
                "b": b,
                "similarity": round(sim, 4),
                "common": cnt,
                "count_a": len(sa),
                "count_b": len(sb),
                "only_in_a": len(sa) - cnt,
                "only_in_b": len(sb) - cnt,
                "files": sorted(sa & sb)[:MAX_EXPAND_CHIPS],
            }
        )
    groups.sort(key=lambda x: (-x["similarity"], -x["common"]))
    result["groups"] = groups[:MAX_EXPAND_GROUPS]
    return result


@app.post("/api/folders/expand")
def api_folders_expand(m: ExpandModel):
    """Анализ пары «на уровень выше»: сравниваются родительские папки A и B
    рекурсивно — каждая со всеми своими подпапками."""
    _guard_scan()
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    root = get_root()
    pa = os.path.dirname(os.path.abspath(m.a))
    pb = os.path.dirname(os.path.abspath(m.b))
    for p, label in ((pa, "A"), (pb, "B")):
        if not _inside_root(p, root):
            raise HTTPException(
                400, f"Папка {label} уже на верхнем уровне — выше только корень сканирования"
            )
    # Сравнение идёт по кэшу скана, поэтому папки-родители могут уже
    # отсутствовать на диске (переименованы/удалены после скана). Это не
    # мешает подъёму, но результат основан на данных кэша — предупредим.
    missing = [p for p in (pa, pb) if not os.path.isdir(p)]
    na, nb = os.path.normcase(pa), os.path.normcase(pb)
    if na == nb:
        raise HTTPException(
            400, "У обеих папок общий родитель — сравнивать его с самим собой бессмысленно"
        )
    if nb.startswith(_pref(na)) or na.startswith(_pref(nb)):
        raise HTTPException(400, "Один из родителей вложен в другой — такое сравнение некорректно")
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT result_json FROM expanded_cache WHERE a=? AND b=? AND scan_id=? AND threshold=? AND min_common=?",
            (pa, pb, sid, m.threshold, int(m.min_common)),
        ).fetchone()
    finally:
        conn.close()
    if row:
        result = json.loads(row["result_json"])
    else:
        result = _subtree_pair_analysis(pa, pb, m.threshold, int(m.min_common), sid)
        payload = json.dumps(result, ensure_ascii=False)
        conn = db_connect()
        try:
            conn.execute("BEGIN")
            conn.execute("DELETE FROM expanded_cache WHERE scan_id != ?", (sid,))
            conn.execute(
                "INSERT OR REPLACE INTO expanded_cache(a,b,threshold,min_common,scan_id,result_json) VALUES(?,?,?,?,?,?)",
                (pa, pb, m.threshold, int(m.min_common), sid, payload),
            )
            conn.commit()
        finally:
            conn.close()
    if missing:
        result["missing"] = missing
    return result


def _tree_relative_folders(root, folder_paths):
    """Собирает подпапки дерева: {относительный путь: абсолютный путь}."""
    root = os.path.abspath(root)
    root_nc = os.path.normcase(root)
    prefix = _pref(root_nc)
    rels = {}
    for p in folder_paths:
        pn = os.path.normcase(p)
        if pn == root_nc:
            rels[""] = p
        elif pn.startswith(prefix):
            rels[os.path.relpath(p, root)] = p
    return rels


def _direct_files_by_rel(file_rows, rels):
    """Файлы, лежащие непосредственно в папках дерева: {относ. путь: {sig: файл}}."""
    rel_by_norm = {os.path.normcase(p): rel for rel, p in rels.items()}
    out = defaultdict(dict)
    for r in file_rows:
        rel = rel_by_norm.get(os.path.normcase(os.path.dirname(r["path"])))
        if rel is None:
            continue
        sig = r["name"].lower() + "|" + str(r["size"])
        out[rel][sig] = {"name": r["name"], "size": r["size"]}
    return out


def _top_most_rel(rels):
    """Оставляет только самые верхние отсутствующие папки.

    Если целой папки нет с одной стороны, её подпапки отдельно не
    перечисляются — достаточно показать саму отсутствующую папку.
    """
    return sorted(
        (r for r in rels if not os.path.dirname(r) or os.path.dirname(r) not in rels),
        key=str.lower,
    )


def _folder_diff(a, b, scan_id):
    """Diff двух папок по данным скана.

    - сравниваются наборы подпапок (по относительным путям);
    - файлы сравниваются только в папках, которые есть с обеих сторон;
    - для папки, отсутствующей на одной стороне, возвращается только путь,
      без содержимого.
    """
    a = os.path.abspath(a)
    b = os.path.abspath(b)
    conn = db_connect()
    try:
        folder_paths = [
            r["path"] for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,))
        ]
        file_rows = conn.execute(
            "SELECT path, name, size FROM files WHERE scan_id=?", (scan_id,)
        ).fetchall()
    finally:
        conn.close()

    rels_a = _tree_relative_folders(a, folder_paths)
    rels_b = _tree_relative_folders(b, folder_paths)
    result = {"a": a, "b": b, "exists_a": "" in rels_a, "exists_b": "" in rels_b}
    if not (result["exists_a"] and result["exists_b"]):
        return result

    common = set(rels_a) & set(rels_b)
    only_a = _top_most_rel(set(rels_a) - set(rels_b))
    only_b = _top_most_rel(set(rels_b) - set(rels_a))

    files_a = _direct_files_by_rel(file_rows, rels_a)
    files_b = _direct_files_by_rel(file_rows, rels_b)

    file_diffs = []
    diff_folder_total = 0
    total_only_a = total_only_b = 0
    for rel in sorted(common, key=str.lower):
        sa = files_a.get(rel, {})
        sb = files_b.get(rel, {})
        oa = [sa[s] for s in sorted(set(sa) - set(sb), key=str.lower)]
        ob = [sb[s] for s in sorted(set(sb) - set(sa), key=str.lower)]
        if not oa and not ob:
            continue
        diff_folder_total += 1
        total_only_a += len(oa)
        total_only_b += len(ob)
        if len(file_diffs) < MAX_DIFF_FILE_FOLDERS:
            file_diffs.append(
                {
                    "rel": rel,
                    "path_a": rels_a[rel],
                    "path_b": rels_b[rel],
                    "only_in_a": oa[:MAX_DIFF_FILES_PER_FOLDER],
                    "only_in_b": ob[:MAX_DIFF_FILES_PER_FOLDER],
                    "count_a": len(oa),
                    "count_b": len(ob),
                }
            )

    result.update(
        {
            "folder_totals": {
                "only_a": len(only_a),
                "only_b": len(only_b),
                "common": len(common),
            },
            "only_in_a": [{"rel": r, "path": rels_a[r]} for r in only_a[:MAX_DIFF_FOLDERS]],
            "only_in_b": [{"rel": r, "path": rels_b[r]} for r in only_b[:MAX_DIFF_FOLDERS]],
            "folder_truncated": len(only_a) > MAX_DIFF_FOLDERS
            or len(only_b) > MAX_DIFF_FOLDERS,
            "file_totals": {
                "only_a": total_only_a,
                "only_b": total_only_b,
                "folders": diff_folder_total,
            },
            "file_diffs": file_diffs,
            "file_truncated": diff_folder_total > MAX_DIFF_FILE_FOLDERS,
        }
    )
    missing = [p for p in (a, b) if not os.path.isdir(p)]
    if missing:
        result["missing"] = missing
    return result


@app.post("/api/folders/diff")
def api_folders_diff(m: DiffModel):
    """Diff двух папок по кэшу последнего скана (список папок и файлов).

    Файлы внутри папки, которой нет с одной стороны, не сравниваются:
    в выдаче остаётся только сама отсутствующая папка.
    """
    _guard_scan()
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    root = get_root()
    for p, label in ((m.a, "A"), (m.b, "B")):
        if not _inside_root(p, root):
            raise HTTPException(400, f"Папка {label} вне корня сканирования")
    return _folder_diff(m.a, m.b, sid)


def _cache_folder_map(conn, scan_id):
    """Папка-кэша: нормализованный (регистр/разделители) путь → исходный путь."""
    return {
        os.path.normcase(r["path"]): r["path"]
        for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,))
    }


def _folder_candidates(folder_map, query, limit=MAX_COMPARE_CANDIDATES):
    """Подсказки при опечатке: папки кэша, чей путь содержит введённую строку
    (приоритет) или её последний сегмент."""
    q = os.path.normcase(query.strip().strip('"').rstrip("\\/"))
    if not q:
        return []
    last = q.rsplit(os.sep, 1)[-1]
    hits = []
    for nk, path in folder_map.items():
        if q in nk:
            hits.append((0, len(path), path))
        elif last and last in nk.rsplit(os.sep, 1)[-1]:
            hits.append((1, len(path), path))
    hits.sort()
    return [p for _, _, p in hits[:limit]]


def _folder_check_info(canon, scan_id):
    """Сводка по папке из кэша: файлов (здесь и рекурсивно), подпапок."""
    prefix = _pref(canon)
    files_direct = files_recursive = subfolders = 0
    conn = db_connect()
    try:
        for r in conn.execute("SELECT path FROM files WHERE scan_id=?", (scan_id,)):
            nk = os.path.normcase(r["path"])
            if nk.startswith(prefix):
                files_recursive += 1
                if os.sep not in nk[len(prefix):]:
                    files_direct += 1
        for r in conn.execute("SELECT path FROM folders WHERE scan_id=?", (scan_id,)):
            nk = os.path.normcase(r["path"])
            if nk.startswith(prefix) and os.sep not in nk[len(prefix):]:
                subfolders += 1
    finally:
        conn.close()
    return {
        "found": True,
        "path": canon,
        "files_direct": files_direct,
        "files_recursive": files_recursive,
        "subfolders": subfolders,
    }


@app.post("/api/folders/check")
def api_folders_check(m: CheckFolderModel):
    """Проверка вручную введённого пути папки по кэшу последнего скана.

    Совпадение без учёта регистра (как в проводнике); если папки нет —
    возвращает варианты путей из кэша (в GUI они кликабельны).
    """
    _guard_scan()
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    conn = db_connect()
    try:
        folder_map = _cache_folder_map(conn, sid)
    finally:
        conn.close()
    canon = folder_map.get(os.path.normcase(os.path.abspath(m.path.strip().strip('"'))))
    if canon:
        return _folder_check_info(canon, sid)
    return {"found": False, "candidates": _folder_candidates(folder_map, m.path)}


def _compare_folder_trees(ca, cb, file_rows):
    """Строгое сравнение двух поддеревьев из кэша.

    Файл одинаков, если совпали относительный путь (без учёта регистра),
    размер и SHA-256; если с одной из сторон хеша нет — файл попадает в
    «нельзя сравнить» и различающимся не считается (как в правиле корзины
    папок). Счётчики по папкам — рекурсивно до корня; список файлов
    ограничивается MAX_COMPARE_FILES, счётчики всегда точные.
    """
    def subtree(base):
        # нормализованный относительный путь → (строка файла,rel в исходном регистре)
        prefix = _pref(base)
        out = {}
        for r in file_rows:
            nk = os.path.normcase(r["path"])
            if nk.startswith(prefix):
                out[nk[len(prefix):]] = (r, r["path"][len(prefix):])
        return out

    fa, fb = subtree(ca), subtree(cb)

    def rel_dir(drel):
        return drel.rsplit(os.sep, 1)[0] if os.sep in drel else ""

    # отображаемые относительные пути папок (приоритет — написание со стороны A)
    disp = {}
    for _, (_, drel) in fa.items():
        disp.setdefault(os.path.normcase(rel_dir(drel)), rel_dir(drel))
    for _, (_, drel) in fb.items():
        disp.setdefault(os.path.normcase(rel_dir(drel)), rel_dir(drel))

    cats = {"same": 0, "diff": 0, "only_a": 0, "only_b": 0, "unknown": 0}
    per_folder = {}
    files_out = []

    def bump(rel_dir_norm, key):
        node = rel_dir_norm
        while True:
            d = per_folder.setdefault(
                node, {"same": 0, "diff": 0, "only_a": 0, "only_b": 0, "unknown": 0}
            )
            d[key] += 1
            if not node:
                break
            node = node.rsplit(os.sep, 1)[0] if os.sep in node else ""

    def add_file(k, status, ra, rb, name):
        cats[status] += 1
        rel_dir_norm = k.rsplit(os.sep, 1)[0] if os.sep in k else ""
        bump(rel_dir_norm, status)
        if len(files_out) < MAX_COMPARE_FILES:
            files_out.append({
                "rel": disp.get(rel_dir_norm, rel_dir_norm),
                "name": name,
                "status": status,
                "size_a": ra["size"] if ra else None,
                "size_b": rb["size"] if rb else None,
                "hash_a": (ra["hash"] or "")[:12] if ra else None,
                "hash_b": (rb["hash"] or "")[:12] if rb else None,
            })

    for k, (ra, _) in fa.items():
        entry_b = fb.get(k)
        if entry_b is None:
            add_file(k, "only_a", ra, None, ra["name"])
            continue
        rb = entry_b[0]
        if ra["size"] != rb["size"]:
            status = "diff"
        elif ra["hash"] and rb["hash"]:
            status = "same" if ra["hash"] == rb["hash"] else "diff"
        else:
            status = "unknown"
        add_file(k, status, ra, rb, ra["name"])
    for k, (rb, _) in fb.items():
        if k not in fa:
            add_file(k, "only_b", None, rb, rb["name"])

    folders = []
    for nrel in sorted(per_folder):
        d = per_folder[nrel]
        folders.append(
            {
                "rel": disp.get(nrel, nrel),
                "depth": nrel.count(os.sep),
                "same": d["same"], "diff": d["diff"],
                "only_a": d["only_a"], "only_b": d["only_b"], "unknown": d["unknown"],
            }
        )
    return {
        "a": ca,
        "b": cb,
        "totals": cats,
        "folders": folders,
        "files": files_out,
        "files_truncated": sum(cats.values()) > MAX_COMPARE_FILES,
    }


@app.post("/api/folders/compare")
def api_folders_compare(m: CompareModel):
    """Сравнение двух папок из кэша (вкладка «Сравнение папок»).

    Только данные последнего скана; папки должны быть в кэше (иначе 400 с
    вариантами путей). Сравнение файлов строгое: относительный путь +
    размер + SHA-256.
    """
    _guard_scan()
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    conn = db_connect()
    try:
        folder_map = _cache_folder_map(conn, sid)
        na = os.path.normcase(os.path.abspath(m.a.strip().strip('"')))
        nb = os.path.normcase(os.path.abspath(m.b.strip().strip('"')))
        ca, cb = folder_map.get(na), folder_map.get(nb)
        if not ca or not cb:
            which, query = ("A", m.a) if not ca else ("B", m.b)
            raise HTTPException(400, {
                "error": f"Папка {which} не найдена в кэше последнего скана",
                "which": which,
                "candidates": _folder_candidates(folder_map, query),
            })
        if na == nb:
            raise HTTPException(400, "Папки A и B — одна и та же папка")
        if nb.startswith(_pref(na)) or na.startswith(_pref(nb)):
            raise HTTPException(
                400, "Одна из папок вложена в другую — сравнение вложенных папок "
                     "дублировало бы файлы в обоих деревьях"
            )
        file_rows = conn.execute(
            "SELECT path, name, size, hash FROM files WHERE scan_id=?", (sid,)
        ).fetchall()
    finally:
        conn.close()
    return _compare_folder_trees(ca, cb, file_rows)


@app.get("/api/file/{fid}/raw")
def api_file_raw(fid: int):
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT path,name FROM files WHERE id=? ORDER BY scan_id DESC LIMIT 1", (fid,)
        ).fetchone()
    finally:
        conn.close()
    if not row or not os.path.isfile(row["path"]):
        raise HTTPException(404, "Файл не найден")
    media = mimetypes.guess_type(row["name"])[0] or "application/octet-stream"
    return FileResponse(row["path"], media_type=media, filename=row["name"])


# ---------------------------------------------------------------- корзина папок

MAX_DUP_GROUPS = 1000
TRASH_DEFAULT = os.environ.get("TRASH_ROOT") or ""


def get_trash():
    """Папка «корзины» для перемещения папок-дублей."""
    return _get_meta("trash", TRASH_DEFAULT) or ""


class TrashModel(BaseModel):
    trash: str


@app.get("/api/trash")
def api_trash_get():
    return {"trash": get_trash()}


@app.post("/api/trash")
def api_trash_set(m: TrashModel):
    _guard_scan()  # корзина участвует в обходе и в правиле дублей — менять только вне скана
    t = os.path.abspath(os.path.expandvars(m.trash.strip()))
    if not t:
        raise HTTPException(400, "Путь к корзине не задан")
    try:
        os.makedirs(t, exist_ok=True)
    except OSError as e:  # noqa: TRY004
        raise HTTPException(400, f"Не удалось создать папку корзины: {e}") from e
    _set_meta("trash", t)
    return {"trash": t}


def _recursive_folder_sets(folders, rows, file_norm, size_count):
    """Для каждой папки — подпись рекурсивного содержимого (со всеми подпапками).

    Файл участвует в подписи как (относительный путь нижним регистром, размер,
    хеш). ДВА правила строгого сравнения:
    - если размер файла уникален во всём скане, хеш для него не считался и не
      нужен: одинаковой копии такого файла в другой папке не существует,
      поэтому размер безопасен как подпись;
    - если размер встречается в скане чаще одного раза, а хеша нет (файл не
      читнулся при скане даже с повторами), папка целиком исключается из
      дублей — сравнивать её только по имени+размеру нельзя.
    """
    out = {}
    for folder in folders:
        pref = _pref(folder)
        i = bisect_left(file_norm, pref)
        s = set()
        base_len = len(folder) + 1
        usable = True
        while i < len(file_norm) and file_norm[i].startswith(pref):
            r = rows[i]
            rel = r["path"][base_len:].lower()
            if r["hash"]:
                sig = (rel, r["size"], r["hash"])
            elif size_count.get(r["size"], 0) <= 1:
                sig = (rel, r["size"], "size:" + str(r["size"]))
            else:
                usable = False  # нечитанный файл с неуникальным размером
                break
            s.add(sig)
            i += 1
        if usable and s:
            out[folder] = s
    return out


def build_dup_groups(scan_id):
    """Ищет папки с 100% совпадением имени и полностью идентичным рекурсивным
    содержимым (строгое равенство наборов файлов). Результат — в таблице dup_groups.
    """
    conn = db_connect()
    try:
        folders = [r["path"] for r in conn.execute(
            "SELECT path FROM folders WHERE scan_id=?", (scan_id,))]
        rows = conn.execute(
            "SELECT path, size, hash FROM files WHERE scan_id=?", (scan_id,)
        ).fetchall()
    finally:
        conn.close()

    # Корзину и сам корень скана дублями быть не может: если корзина попала
    # в кэш (была задана уже после скана), её содержимое игнорируем; корень
    # переносить нельзя ни при каком совпадении.
    root_nc = os.path.normcase(get_root())
    trash_now = get_trash()
    trash_nc = os.path.normcase(os.path.abspath(trash_now)) if trash_now else ""

    def _excluded(p):
        pn = os.path.normcase(p)
        if pn == root_nc:
            return True
        return bool(trash_nc) and (pn == trash_nc or pn.startswith(_pref(trash_nc)))

    folders = [f for f in folders if not _excluded(f)]

    # папки, внутри которых при обходе были нечитаемые файлы/каталоги, дублями
    # не объявляем: их содержимое известно не полностью (см. run_scan / walk_errors)
    try:
        bad_dirs = set(json.loads(_get_meta("walk_errors") or "[]"))
    except ValueError:
        bad_dirs = set()
    if bad_dirs:
        def _has_bad(p):
            pn = os.path.normcase(p)
            return any(b == pn or b.startswith(_pref(pn)) for b in bad_dirs)

        folders = [f for f in folders if not _has_bad(f)]

    by_name = defaultdict(list)
    for f in folders:
        by_name[os.path.basename(f).lower()].append(f)

    order = sorted(range(len(rows)), key=lambda i: os.path.normcase(rows[i]["path"]))
    rows = [rows[i] for i in order]
    file_norm = [os.path.normcase(r["path"]) for r in rows]
    size_count = Counter(r["size"] for r in rows)
    sets = _recursive_folder_sets(folders, rows, file_norm, size_count)

    group_rows = []
    for name in sorted(by_name):
        paths = [p for p in by_name[name] if p in sets]
        if len(paths) < 2:
            continue
        by_set = defaultdict(list)
        for p in paths:
            by_set[frozenset(sets[p])].append(p)
        for members in by_set.values():
            if len(members) < 2:
                continue
            # хранить оставляем папку с самым коротким полным путём;
            # при равной длине — по алфавиту
            members.sort(key=lambda p: (len(p), p.lower()))
            keep, dups = members[0], members[1:]
            group_rows.append((
                scan_id, keep, json.dumps(dups, ensure_ascii=False),
                len(sets[keep]), name,
            ))
    # если групп больше лимита, сохраняем самые «жирные» (по числу файлов),
    # а не первые по алфавиту
    group_rows.sort(key=lambda r: (-r[3], r[1].lower()))
    group_rows = group_rows[:MAX_DUP_GROUPS]

    conn = db_connect()
    try:
        conn.execute("BEGIN")
        conn.execute("DELETE FROM dup_groups")  # группы старых сканов не нужны
        conn.executemany(
            "INSERT INTO dup_groups(scan_id,keep,dups_json,count,name) VALUES(?,?,?,?,?)",
            group_rows,
        )
        conn.commit()
    finally:
        conn.close()
    # маркер: для этого скана группы уже построены (даже если их ноль) —
    # иначе список с нулём дублей пересчитывался бы на каждом запросе
    _set_meta("dup_built", scan_id)
    return len(group_rows)


def _ancestor_is_dup(path, dup_norm):
    """True, если строгий предок папки тоже помечен на перенос —
    тогда переносить её отдельно не нужно: она уедет вместе с предком."""
    cur = os.path.dirname(os.path.normcase(path))
    while cur:
        if cur in dup_norm:
            return True
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    return False


def _dup_groups_view(scan_id, min_files, limit):
    conn = db_connect()
    try:
        rows = conn.execute(
            "SELECT keep, dups_json, count FROM dup_groups "
            "WHERE scan_id=? AND count>=? ORDER BY count DESC, keep LIMIT ?",
            (scan_id, min_files, MAX_DUP_GROUPS),
        ).fetchall()
    finally:
        conn.close()

    groups = [
        {"keep": r["keep"], "dups": json.loads(r["dups_json"]), "count": r["count"]}
        for r in rows
    ]
    # убираем вложенные уровни: если предок тоже переносится,
    # папки внутри уедут вместе с ним — отдельно их удалять не надо
    dup_norm = {os.path.normcase(d) for g in groups for d in g["dups"]}
    result = []
    for g in groups:
        if _ancestor_is_dup(g["keep"], dup_norm):
            continue
        dups = [d for d in g["dups"] if not _ancestor_is_dup(d, dup_norm)]
        if dups:
            result.append({**g, "dups": dups})
        if len(result) >= limit:
            break
    return result


@app.get("/api/dup-folders")
def api_dup_folders(min_files: int = 1, limit: int = 300):
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    if _get_meta("dup_built") != str(sid):
        # строить по halfway-данным нельзя: дождёмся конца скана
        if get_state()["phase"] in ("scan", "hash", "folders"):
            raise HTTPException(409, "Идёт сканирование — список дублей папок будет готов по его завершении")
        with _dup_build_lock:
            # повторная проверка под замком: параллельный запрос мог уже построить
            if _get_meta("dup_built") != str(sid):
                build_dup_groups(sid)
    groups = _dup_groups_view(sid, max(1, min_files), max(1, min(limit, MAX_DUP_GROUPS)))
    return {"trash": get_trash(), "groups": groups}


class MoveDupsModel(BaseModel):
    paths: list


@app.post("/api/dup-folders/move")
def api_dup_folders_move(m: MoveDupsModel):
    """Переносит выбранные папки-дубли в корзину (это ЕДИНСТВЕННАЯ write-операция
    приложения: файлы с диска не удаляются, а перемещаются).

    Имена в корзине: del_00_имя, del_01_имя… (номер по порядку; при коллизии
    существующего имени — следующий свободный номер). Если переносится больше
    одной папки за раз, создаётся подпапка корзины с префиксом grp_del_.
    """
    sid = latest_scan_id()
    if not sid:
        raise HTTPException(400, "Нет данных скана — сначала запустите скан")
    if get_state()["phase"] in ("scan", "hash", "folders"):
        raise HTTPException(409, "Сейчас идёт сканирование — дождитесь его завершения")
    trash = get_trash()
    if not trash:
        raise HTTPException(400, "Папка корзины не задана — укажите её на вкладке «Корзина папок»")
    try:
        os.makedirs(trash, exist_ok=True)
    except OSError as e:  # noqa: TRY004
        raise HTTPException(400, f"Не удалось создать папку корзины: {e}") from e

    conn = db_connect()
    try:
        allowed = set()
        for r in conn.execute("SELECT dups_json FROM dup_groups WHERE scan_id=?", (sid,)):
            allowed.update(json.loads(r["dups_json"]))
    finally:
        conn.close()
    allowed_norm = {os.path.normcase(p) for p in allowed}

    root = get_root()
    root_nc = os.path.normcase(root)
    targets = []
    for p in m.paths:
        p = os.path.abspath(os.path.expandvars(str(p).strip()))
        if os.path.normcase(p) == root_nc:
            raise HTTPException(400, "Нельзя переносить корневую папку сканирования")
        if not _inside_root(p, root):
            raise HTTPException(400, f"Папка вне корня сканирования: {p}")
        if os.path.normcase(p) not in allowed_norm:
            raise HTTPException(400, f"Папка не в списке дублей текущего скана: {p}")
        if not os.path.isdir(p):
            raise HTTPException(400, f"Папки больше нет на диске: {p}")
        targets.append(p)
    if not targets:
        raise HTTPException(400, "Не выбрано ни одной папки")

    dest_root = trash
    if len(targets) > 1:
        grp = os.path.join(trash, "grp_del_" + time.strftime("%Y%m%d_%H%M%S"))
        os.makedirs(grp, exist_ok=True)
        dest_root = grp

    moved, errors = [], []
    for i, src in enumerate(targets):
        base = os.path.basename(src)
        # защита от абсурдной конфигурации: корзина внутри переносимой папки
        if os.path.normcase(dest_root).startswith(_pref(src)):
            errors.append({"path": src, "error": "Папка корзины лежит внутри переносимой папки"})
            continue
        dst = None
        n = i
        while n <= 999:
            cand = os.path.join(dest_root, f"del_{n:02d}_{base}")
            if not os.path.exists(cand):
                dst = cand
                break
            n += 1
        if dst is None:
            errors.append({"path": src, "error": "Не удалось подобрать уникальное имя в корзине"})
            continue
        try:
            shutil.move(src, dst)
            moved.append({"from": src, "to": dst})
        except (OSError, shutil.Error) as e:  # noqa: TRY004
            errors.append({"path": src, "error": str(e)})

    if not moved and dest_root != trash:
        # вся пачка упала — не оставляем пустую временную подпапку в корзине
        try:
            os.rmdir(dest_root)
        except OSError:
            pass

    if moved:
        _purge_paths_from_cache([x["from"] for x in moved], sid)
        conn = db_connect()
        try:
            conn.execute("DELETE FROM dup_groups WHERE scan_id=?", (sid,))
            conn.commit()
        finally:
            conn.close()
        # список устарел — при следующем запросе группы перестроятся по свежему кэшу
        _set_meta("dup_built", "")
    return {"moved": moved, "errors": errors, "trash": trash}


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# ---------------------------------------------------------------- запуск


def _port_in_use(port: int = 8765) -> bool:
    """Есть ли уже сервер на порту — чтобы не поднимать дубликат."""
    import socket  # noqa: PLC0415 — нужен только при запуске

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _alive_watchdog(server):
    """Гасит сервер, если браузер давно не подаёт признаков жизни.

    Фронтенд шлёт POST /api/alive каждые 30 секунд. Если пульса нет дольше
    ALIVE_TIMEOUT секунд — перепроверяем ещё раз через ALIVE_CHECK секунд
    (двойная проверка прикрывает фоновые вкладки и сон), и если в этот момент
    скан не идёт, просим uvicorn завершиться. Скан не прерываем никогда."""
    while True:
        time.sleep(ALIVE_CHECK)
        with _state_lock:
            last = _state["last_alive"]
        if time.time() - last < ALIVE_TIMEOUT:
            continue
        time.sleep(ALIVE_CHECK)  # двойная проверка
        with _state_lock:
            last = _state["last_alive"]
        if time.time() - last < ALIVE_TIMEOUT:
            continue
        if get_state()["phase"] in ("scan", "hash", "folders"):
            continue  # идёт скан — сервер не выходим
        print(
            f"Браузер не отвечает более {ALIVE_TIMEOUT} с — сервер завершает работу",
            flush=True,
        )
        server.should_exit = True
        return


if __name__ == "__main__":
    import webbrowser

    if _port_in_use():
        # сервер уже запущен — дубликат не поднимаем, просто открываем интерфейс
        webbrowser.open("http://127.0.0.1:8765")
    else:
        # ярлык запуска (run.bat) выставляет этот флаг; в безконсольном режиме
        # (pythonw) интерфейс тоже открываем сами — иначе старт ничем не виден
        if os.environ.get("PROXIMITY_OPEN_BROWSER") == "1" or _NO_CONSOLE:
            threading.Timer(1.5, lambda: webbrowser.open("http://127.0.0.1:8765")).start()
        config = uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="info")
        server = uvicorn.Server(config)
        threading.Thread(target=_alive_watchdog, args=(server,), daemon=True).start()
        try:
            server.run()
        except OSError:
            # порт успели занять между проверкой и стартом — открываем чужой сервер
            webbrowser.open("http://127.0.0.1:8765")
