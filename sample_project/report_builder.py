from .data_processor import total_positive_squares


def format_row(row):
    return f"{row['id']},{row['name']},{row['score']}\n"


def build_csv_report(rows):
    output = ""
    for row in rows:
        output += format_row(row)  # OPT-001: string concatenation in loop
    return output


def summarize_scores(rows):
    scores = [r["score"] for r in rows]
    return total_positive_squares(scores)
