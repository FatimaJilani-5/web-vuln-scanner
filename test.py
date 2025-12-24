from tabulate import tabulate

data = [["Module", "URL", "Severity"],
        ["SQLi", "/product?id=1", "High"]]

print(tabulate(data, headers="firstrow"))
