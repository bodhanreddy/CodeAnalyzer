def add_header(out):
    out.append("HEADER")


def add_rows(out, rows):
    for r in rows:
        out.append(str(r))


def send_metrics(n):
    print("metrics", n)
