import os


def read_path(path):
    return open(path)


def load_defaults():
    return read_path("defaults.json")


def sanitized_name():
    name = os.path.basename(input())
    return open(name)


def numeric_id(cur):
    row_id = int(input())
    query = "select * from t where id = " + str(row_id)
    cur.execute(query)


def overwritten():
    value = input()
    value = "fixed.txt"
    return open(value)


def constant_command_helper(mode):
    return mode.upper()


def uses_helper():
    return constant_command_helper("fast")


def parameterized(cur):
    name = input()
    cur.execute("select * from t where n = ?", (name,))
