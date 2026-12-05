import hashlib
import os
import pickle
import subprocess
import tempfile

import requests
import yaml


def run_user_code(code):
    return eval(code)  # expect: SEC-001


def shell(cmd):
    os.system(cmd)  # expect: SEC-002


def shell_true(cmd):
    subprocess.run(cmd, shell=True)  # expect: SEC-002


def lookup(cur, name):
    cur.execute(f"select * from t where n = '{name}'")  # expect: SEC-004


def load(blob):
    return pickle.loads(blob)  # expect: SEC-005


def digest(data):
    return hashlib.md5(data).hexdigest()  # expect: SEC-006


def read_config(text):
    return yaml.load(text)  # expect: SEC-007


def fetch(url):
    return requests.get(url, verify=False)  # expect: SEC-008


def scratch():
    return tempfile.mktemp()  # expect: SEC-009
