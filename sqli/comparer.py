def is_error_based(response_text):
    sql_errors = [
        "SQL syntax",
        "mysql_fetch",
        "ORA-",
        "syntax error",
        "unclosed quotation"
    ]
    return any(err.lower() in response_text.lower() for err in sql_errors)


def is_boolean_based(resp_true, resp_false):
    return abs(len(resp_true) - len(resp_false)) > 50


def is_time_based(response_time):
    return response_time >= 5
