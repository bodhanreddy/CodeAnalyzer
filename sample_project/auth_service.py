import pickle
import subprocess


API_SECRET = "sk-live-hardcoded-demo-secret-1234"  # SEC-003


def run_diagnostic(host):
    # SEC-002: shell=True
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)


def query_user(cursor, username):
    # SEC-004: SQL injection via f-string
    return cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")


def load_session(raw_bytes):
    # SEC-005: unsafe pickle
    return pickle.loads(raw_bytes)


def evaluate_rule(expr):
    try:
        return eval(expr)  # SEC-001
    except:  # DEF-002: bare except
        return None
