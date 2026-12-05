import os


def run(request):
    cmd = request.args["cmd"]
    os.system(cmd)  # expect: SEC-002


def read_named():
    name = input()
    return open(name)  # expect: TAINT-004


def find_user(cur):
    who = input()
    query = "select * from users where name = '" + who + "'"
    cur.execute(query)  # expect: TAINT-001


def read_path(path):
    return open(path)  # expect: TAINT-004


def entry():
    return read_path(input())


def lookup(cur, name):
    query = "select * from t where n = '" + name + "'"
    cur.execute(query)  # expect: TAINT-001


def get_path():
    return input()


def via_return():
    return open(get_path())  # expect: TAINT-004
