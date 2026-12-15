"""Optional, personal add-on: put the AI scores on the public job board, locked with a passphrase.

After the morning run, the scores, notes and locally scanned jobs are compressed, encrypted with
AES-256-GCM (seal.mjs, run by Node.js) and uploaded as one file to a separate `scores` branch. The page
reads it from there, so the daily scan neither publishes nor overwrites it. Only the encrypted file is
ever uploaded.

    python -m jobscout scores-passphrase    choose the passphrase (opens a small window)
    python -m jobscout scores-publish       encrypt and upload the latest scores now
    python -m jobscout scores-publish --dry-run    same, but only write output/scores.enc.json

The passphrase itself is never stored. The key made from it is saved outside the repo, in
~/.careersignal/, encrypted by Windows (DPAPI) so only this Windows account can read it.
Enable the morning upload with `[private_scores] enabled = true` in config.toml.
"""

import base64
import ctypes
import getpass
import gzip
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import unicodedata
from ctypes import wintypes
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "output"
KEY_FILE = Path.home() / ".careersignal" / "scores_key.json"
SNAPSHOT = OUT / "private_jobs.json"  # locally scanned jobs, and when scoring last ran
SEALED = OUT / "scores.enc.json"
BRANCH = "scores"
ITERATIONS = 1_000_000
AAD = "careersignal-scores-v1"  # keep in sync with web/index.html
MIN_LENGTH = 20
KEEP_DAYS = 45  # jobs leave the board after 14 days; older scores have nothing to attach to
MAX_DESC = 15_000

b64 = lambda b: base64.b64encode(b).decode("ascii")


class PrivateScoresError(Exception):
    pass


# ---------------------------------------------------------------- key

class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(name, data):
    """Encrypt or decrypt bytes with the current Windows account (CryptProtectData / CryptUnprotectData)."""
    if os.name != "nt":
        raise PrivateScoresError("the key store uses Windows data protection, so this only runs on Windows")
    buf = ctypes.create_string_buffer(data, len(data))
    src, out = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
    fn = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):  # 1 = never show a prompt
        raise PrivateScoresError(f"Windows couldn't read or save the key (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        free = ctypes.WinDLL("kernel32").LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(out.data)


def derive(passphrase, salt, iterations=ITERATIONS):
    """PBKDF2-SHA256. The page repeats exactly this, including the trim and Unicode normalizing."""
    text = unicodedata.normalize("NFKC", passphrase.strip())
    return hashlib.pbkdf2_hmac("sha256", text.encode("utf-8"), salt, iterations, 32)


def save_key(passphrase):
    salt = secrets.token_bytes(16)
    key = derive(passphrase, salt)
    KEY_FILE.parent.mkdir(exist_ok=True)
    KEY_FILE.write_text(json.dumps({"salt": b64(salt), "iterations": ITERATIONS,
                                    "key": b64(_dpapi("CryptProtectData", key))}), encoding="utf-8")


def load_key():
    if not KEY_FILE.exists():
        raise PrivateScoresError("no passphrase set yet; run: py -3 -m jobscout scores-passphrase")
    k = json.loads(KEY_FILE.read_text(encoding="utf-8"))
    return _dpapi("CryptUnprotectData", base64.b64decode(k["key"])), k["salt"], k["iterations"]


def passphrase_problem(first, second):
    """What's wrong with the two entries, or None if they're fine."""
    first = first.strip()
    if any(unicodedata.category(ch) == "Cc" for ch in first):
        return "That paste didn't come through cleanly. Please try again."
    if len(first) < MIN_LENGTH or len(set(first.lower().replace("-", " ").split())) < 4:
        return f"Too easy to guess: use at least four different words and {MIN_LENGTH} characters."
    if first != second.strip():
        return "The two boxes don't match."
    return None


def set_passphrase():
    """Ask in a small window (pasting into a hidden terminal prompt is unreliable), or in the terminal."""
    try:
        import tkinter as tk
        root = tk.Tk()
    except Exception:
        return _ask_in_terminal()
    saved = []
    root.title("CareerSignal passphrase")
    root.resizable(False, False)
    box = tk.Frame(root, padx=22, pady=18)
    box.pack()
    font = ("Segoe UI", 11)
    intro = "Enter the passphrase that will unlock your scores on the job board.\nYou can paste it with Ctrl+V."
    if KEY_FILE.exists():
        intro += "\nThis replaces the current one, and every browser will ask for it again."
    tk.Label(box, text=intro, font=font, justify="left").pack(anchor="w", pady=(0, 12))
    entries = []
    for label in ("Passphrase", "Same again"):
        tk.Label(box, text=label, font=font).pack(anchor="w")
        entry = tk.Entry(box, show="\u2022", width=46, font=font)
        entry.pack(anchor="w", pady=(2, 10), ipady=4)
        entries.append(entry)
    show = tk.BooleanVar(value=False)
    tk.Checkbutton(box, text="Show what I typed", font=font, variable=show,
                   command=lambda: [e.config(show="" if show.get() else "\u2022") for e in entries]).pack(anchor="w")
    message = tk.Label(box, text="", font=font, fg="#b03a3a", justify="left", wraplength=400)
    message.pack(anchor="w", pady=6)

    def submit(_event=None):
        first, second = (e.get() for e in entries)
        problem = passphrase_problem(first, second)
        if problem:
            message.config(text=problem)
            return
        try:
            save_key(first)
            load_key()
        except Exception as e:
            message.config(text=f"Couldn't save it: {e}")
            return
        saved.append(True)
        for w in box.winfo_children():
            w.destroy()
        tk.Label(box, text="Saved. You can close this window.", font=("Segoe UI", 13)).pack(padx=30, pady=20)
        root.after(6000, root.destroy)

    tk.Button(box, text="Save", font=font, width=12, command=submit).pack(anchor="e")
    root.bind("<Return>", submit)
    root.update_idletasks()
    root.geometry(f"+{(root.winfo_screenwidth() - root.winfo_width()) // 2}+{root.winfo_screenheight() // 4}")
    root.attributes("-topmost", True)
    root.lift()
    entries[0].focus_force()
    root.mainloop()
    print("Saved. The passphrase itself isn't stored on this PC by CareerSignal." if saved else "Closed without saving.")


def _ask_in_terminal():
    print("Choose the passphrase that unlocks your scores: five or six random words. Nothing shows while you type.\n")
    while True:
        first = getpass.getpass("Passphrase: ")
        problem = passphrase_problem(first, getpass.getpass("Same again:  "))
        if not problem:
            break
        print(problem + "\n")
    save_key(first)
    print("\nSaved. The passphrase itself isn't stored on this PC by CareerSignal.")


# ---------------------------------------------------------------- encrypt

def _seal_js(message):
    node = shutil.which("node")
    if not node:
        raise PrivateScoresError("Node.js isn't on PATH")
    proc = subprocess.run([node, str(Path(__file__).with_name("seal.mjs"))], input=json.dumps(message),
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    if proc.returncode != 0:
        raise PrivateScoresError(f"encryption step failed: {proc.stderr.strip()[:200]}")
    return json.loads(proc.stdout)


def seal(payload, key, salt, iterations):
    data = gzip.compress(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    box = _seal_js({"op": "seal", "key": b64(key), "aad": AAD, "data": b64(data)})
    sealed = {"v": 1, "kdf": "PBKDF2-SHA256", "iterations": iterations, "salt": salt, **box}
    if unseal(sealed, key) != payload:  # never upload something that can't be opened again
        raise PrivateScoresError("the encrypted file didn't open again correctly")
    return sealed


def unseal(sealed, key):
    out = _seal_js({"op": "open", "key": b64(key), "aad": AAD, "iv": sealed["iv"], "ct": sealed["ct"]})
    return json.loads(gzip.decompress(base64.b64decode(out["data"])))


# ---------------------------------------------------------------- what goes in the file

def load_snapshot():
    try:
        return json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"updated": None, "jobs": []}


def save_snapshot(local_jobs, first_seen, failed_boards, cutoff, scored):
    """Remember this run's locally scanned matches, in the page's job format.

    Boards that failed this morning keep their earlier jobs. `updated` only moves when scoring worked.
    """
    old = load_snapshot()
    jobs = [{"key": j["key"], "id": j["id"], "company": j["company"], "ats": j["ats"], "slug": j["slug"],
             "title": j["title"], "loc": j["location"], "remote": bool(j["remote"]), "work": j["work"] or "",
             "smin": j["salary_min"], "smax": j["salary_max"], "posted": j["posted"],
             "seen": first_seen.get(j["key"]) or j["seen"], "url": j["url"], "apply": j["apply_url"],
             "desc": (j.get("description") or "")[:MAX_DESC]} for j in local_jobs]
    have = {j["key"] for j in jobs}
    jobs += [j for j in old["jobs"] if j["key"] not in have and f'{j["ats"]}:{j["slug"]}' in failed_boards
             and (j["posted"] or j["seen"]) >= cutoff]
    updated = datetime.now().astimezone().isoformat(timespec="seconds") if scored else old["updated"]
    OUT.mkdir(exist_ok=True)
    SNAPSHOT.write_text(json.dumps({"updated": updated, "jobs": jobs}, ensure_ascii=False), encoding="utf-8")


def build_payload():
    snap = load_snapshot()
    if not snap["updated"]:
        raise PrivateScoresError("no scored run to publish yet")
    cache = json.loads((OUT / "scores_cache.json").read_text(encoding="utf-8"))
    oldest = (date.today() - timedelta(days=KEEP_DAYS)).isoformat()
    scores = {k: [s["score"], s["reason"], s["flags"]] for k, s in cache.items() if s["date"] >= oldest}
    return {"updated": snap["updated"], "scores": scores, "jobs": snap["jobs"]}


# ---------------------------------------------------------------- upload

def _git(*args, data=None, env=None, timeout=60):
    proc = subprocess.run(["git", *args], cwd=ROOT, input=data, capture_output=True, timeout=timeout,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", **(env or {})})
    if proc.returncode != 0:
        raise PrivateScoresError(f"git {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return proc.stdout.decode("utf-8").strip()


def upload(remote="origin"):
    """Replace the `scores` branch with one commit that holds only the encrypted file.

    Built from git objects directly, so the checked-out files, the index and `main` are never touched.
    The commit has no parent (old versions don't pile up) and a neutral author (no personal email).
    """
    blob = _git("hash-object", "-w", "--stdin", data=SEALED.read_bytes())
    tree = _git("mktree", data=f"100644 blob {blob}\tscores.enc.json\n".encode())
    who = {"GIT_AUTHOR_NAME": "CareerSignal", "GIT_AUTHOR_EMAIL": "careersignal@example.invalid",
           "GIT_COMMITTER_NAME": "CareerSignal", "GIT_COMMITTER_EMAIL": "careersignal@example.invalid"}
    commit = _git("commit-tree", tree, "-m", "Encrypted scores", env=who)
    _git("push", "--force", "--quiet", remote, f"{commit}:refs/heads/{BRANCH}", timeout=180)


def publish_scores(dry_run=False, remote="origin"):
    key, salt, iterations = load_key()
    payload = build_payload()
    SEALED.write_text(json.dumps(seal(payload, key, salt, iterations)), encoding="utf-8")
    size = f"{len(payload['scores'])} scores, {len(payload['jobs'])} local jobs, {SEALED.stat().st_size / 1024:.0f} KB encrypted"
    if dry_run:
        print(f"Locked scores written, not uploaded: {size}\n  {SEALED}")
        return
    upload(remote)
    print(f"Locked scores uploaded: {size}")


def publish_after_run():
    """Morning-run version: a failure is logged and never costs the report."""
    try:
        publish_scores()
    except Exception as e:
        print(f"Locked scores not uploaded (the last ones stay up): {str(e)[:300]}")
